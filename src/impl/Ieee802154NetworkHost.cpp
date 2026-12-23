// Copyright (c) Johan Böhlin
// SPDX-License-Identifier: GPL-3.0-or-later

#include "Ieee802154NetworkHost.h"
#include <Ieee802154NetworkShared.h>
#include <algorithm>
#include <cinttypes>
#include <cstring>
#include <esp_log.h>
#include <esp_random.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

namespace {
// Deliveries that can wait while another node is being sent to. When full, data is sent from the receive task instead.
constexpr UBaseType_t DELIVERY_QUEUE_SIZE = 8;
constexpr uint32_t DELIVERY_TASK_STACK_SIZE = 6144;
// Below the radio receive task (20), so receiving is not held up by sending.
constexpr UBaseType_t DELIVERY_TASK_PRIORITY = 18;
// Time to wait after a data request before sending, so the node is ready to receive.
constexpr TickType_t DELIVERY_DELAY_TICKS = pdMS_TO_TICKS(20);
// Most firmware chunks to send for one FirmwareChunkRequestV1, so one node cannot hold up the others for long.
constexpr uint8_t MAX_FIRMWARE_CHUNKS_PER_REQUEST = 32;
} // namespace

Ieee802154NetworkHost::Ieee802154NetworkHost(Configuration configuration, OnNodeMessage on_node_message,
                                             OnNodeDataRequest on_node_data_request,
                                             OnPromiscuousFrame on_promiscuous_frame)
    : _ieee802154({.channel = configuration.channel,
                   .pan_id = configuration.pan_id,
                   .tx_power = configuration.tx_power,
                   .promiscuous_mode = configuration.promiscuous_mode,
                   .receive_queue_size = configuration.receive_queue_size},
                  std::bind(&Ieee802154NetworkHost::onMessage, this, std::placeholders::_1),
                  std::bind(&Ieee802154NetworkHost::onDataRequest, this, std::placeholders::_1)),
      _configuration(configuration),
      _gcm_encryption(configuration.gcm_encryption_key, configuration.gcm_encryption_secret, false),
      _on_node_message(on_node_message), _on_node_data_request(on_node_data_request) {
  if (on_promiscuous_frame != nullptr) {
    _ieee802154.receivePromiscuous(on_promiscuous_frame);
  }
}

Ieee802154NetworkHost::~Ieee802154NetworkHost() { teardown(); }

bool Ieee802154NetworkHost::start() {
  if (_initialized) {
    ESP_LOGW(Ieee802154NetworkHostLog::TAG, "Already started");
    return true;
  }

  if (!_ieee802154.initialize()) {
    ESP_LOGE(Ieee802154NetworkHostLog::TAG, "Failed to initialize 802.15.4 radio");
    return false;
  }

  startDeliveryTask();

  _initialized = true;
  return true;
}

void Ieee802154NetworkHost::teardown() {
  if (!_initialized) {
    return;
  }

  // Stop the radio first: no more data requests are received, and any send in progress fails fast.
  _ieee802154.teardown();
  stopDeliveryTask();

  {
    std::scoped_lock lock(_pending_mutex);
    _have_pending_data.clear();
    _pending_firmware_wifi.clear();
    _pending_firmware_ieee802154.clear();
    _pending_payload.clear();
    _pending_timestamp.clear();
    _pending_forget_host.clear();
    _pending_device_info_request.clear();
  }

  _initialized = false;
}

void Ieee802154NetworkHost::onMessage(Ieee802154::Message message) {
  auto decrypted = _gcm_encryption.decrypt(
      message.payload, std::min(static_cast<size_t>(message.payload_size), sizeof(message.payload)));

  // A node asks for firmware chunks hundreds of times during a firmware update, so only log those at debug level.
  auto log_level =
      (!decrypted.empty() && decrypted.data()[0] == Ieee802154NetworkShared::MESSAGE_ID_FIRMWARE_CHUNK_REQUEST_V1)
          ? ESP_LOG_DEBUG
          : ESP_LOG_INFO;
  ESP_LOG_LEVEL_LOCAL(log_level, Ieee802154NetworkHostLog::TAG, "Got Message");
  ESP_LOG_LEVEL_LOCAL(log_level, Ieee802154NetworkHostLog::TAG, " -- source MAC: 0x%llx", message.source_address);
  ESP_LOG_LEVEL_LOCAL(log_level, Ieee802154NetworkHostLog::TAG, " -- destination MAC: 0x%llx",
                      message.destination_address);
  ESP_LOG_LEVEL_LOCAL(log_level, Ieee802154NetworkHostLog::TAG, " -- RSSI: %d, LQI: %u", message.rssi, message.lqi);
  ESP_LOG_LEVEL_LOCAL(log_level, Ieee802154NetworkHostLog::TAG, " -- wire payload size: %d", message.payload_size);
  ESP_LOG_LEVEL_LOCAL(log_level, Ieee802154NetworkHostLog::TAG, " -- decrypted size: %d", decrypted.size());

  if (decrypted.empty()) {
    return;
  }

  uint8_t message_id = decrypted.data()[0];

  switch (message_id) {

  case Ieee802154NetworkShared::MESSAGE_ID_MESSAGE: {
    ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- Got MessageV1");
    if (decrypted.size() < sizeof(Ieee802154NetworkShared::MessageV1)) {
      ESP_LOGW(Ieee802154NetworkHostLog::TAG, " -- Message packet too small: %d bytes", decrypted.size());
      break;
    }
    Ieee802154NetworkShared::MessageV1 *messagev1 =
        reinterpret_cast<Ieee802154NetworkShared::MessageV1 *>(decrypted.data());
    ESP_LOGI(Ieee802154NetworkHostLog::TAG, "   -- Firmware version: %" PRIu32, messagev1->firmware_version);
    onNodeFirmwareVersion(message.source_address, messagev1->firmware_version);

    if (_on_node_message) {
      Ieee802154NetworkHost::NodeMessage node_message = {
          .host = *this,
          .source_address = message.source_address,
          .firmware_version = messagev1->firmware_version,
          .rssi = message.rssi,
          .lqi = message.lqi,
          .payload =
              std::vector<uint8_t>(decrypted.begin() + sizeof(Ieee802154NetworkShared::MessageV1), decrypted.end()),
      };

      _on_node_message(node_message);
    }
    break;
  }

  case Ieee802154NetworkShared::MESSAGE_ID_DISCOVERY_REQUEST_V1: {
    ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- Got DiscoveryRequestV1");
    if (decrypted.size() < sizeof(Ieee802154NetworkShared::DiscoveryRequestV1)) {
      ESP_LOGW(Ieee802154NetworkHostLog::TAG, " -- Discovery request packet too small: %d bytes", decrypted.size());
      break;
    }
    Ieee802154NetworkShared::DiscoveryResponseV1 response = {
        .channel = _configuration.channel,
    };
    auto encrypted = _gcm_encryption.encrypt(&response, sizeof(response));
    if (encrypted.empty()) {
      ESP_LOGE(Ieee802154NetworkHostLog::TAG, " -- Failed to encrypt discovery response");
      break;
    }
    auto result = _ieee802154.transmit(message.source_address, encrypted.data(), encrypted.size(),
                                       _configuration.discovery_response_retries);
    if (result == Ieee802154::TransmitResult::Failure) {
      ESP_LOGW(Ieee802154NetworkHostLog::TAG, " -- failed to send discovery response (last_error: %d)",
               result.last_error);
    }
    break;
  }

  case Ieee802154NetworkShared::MESSAGE_ID_FIRMWARE_CHUNK_REQUEST_V1: {
    ESP_LOGD(Ieee802154NetworkHostLog::TAG, " -- Got FirmwareChunkRequestV1");
    if (decrypted.size() < sizeof(Ieee802154NetworkShared::FirmwareChunkRequestV1)) {
      ESP_LOGW(Ieee802154NetworkHostLog::TAG, " -- Firmware chunk request packet too small: %d bytes",
               decrypted.size());
      break;
    }
    Ieee802154NetworkShared::FirmwareChunkRequestV1 *request =
        reinterpret_cast<Ieee802154NetworkShared::FirmwareChunkRequestV1 *>(decrypted.data());
    PendingDelivery delivery;
    delivery.address = message.source_address;
    // The node is already listening, so send right away.
    delivery.requested_at = xTaskGetTickCount() - DELIVERY_DELAY_TICKS;
    delivery.firmware_chunk_request = FirmwareChunkRequest{
        .identifier = request->identifier,
        .offset = request->offset,
        .count = request->count,
    };
    queueDelivery(std::move(delivery));
    break;
  }

  case Ieee802154NetworkShared::MESSAGE_ID_FIRMWARE_OTA_RESULT_V1: {
    ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- Got FirmwareOtaResultV1");
    if (decrypted.size() < sizeof(Ieee802154NetworkShared::FirmwareOtaResultV1)) {
      ESP_LOGW(Ieee802154NetworkHostLog::TAG, " -- Firmware update result packet too small: %d bytes",
               decrypted.size());
      break;
    }
    Ieee802154NetworkShared::FirmwareOtaResultV1 *result =
        reinterpret_cast<Ieee802154NetworkShared::FirmwareOtaResultV1 *>(decrypted.data());
    onFirmwareUpdateResult(message.source_address, result->identifier, result->result);
    break;
  }

  case Ieee802154NetworkShared::MESSAGE_ID_DEVICE_INFO_V1: {
    ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- Got DeviceInfoV1");
    if (decrypted.size() < sizeof(Ieee802154NetworkShared::DeviceInfoV1)) {
      ESP_LOGW(Ieee802154NetworkHostLog::TAG, " -- Device info packet too small: %d bytes", decrypted.size());
      break;
    }
    Ieee802154NetworkShared::DeviceInfoV1 *device_info =
        reinterpret_cast<Ieee802154NetworkShared::DeviceInfoV1 *>(decrypted.data());
    if (device_info->parts == 0 || device_info->part >= device_info->parts) {
      ESP_LOGW(Ieee802154NetworkHostLog::TAG, " -- Device info has invalid part %u of %u", device_info->part,
               device_info->parts);
      break;
    }
    ESP_LOGI(Ieee802154NetworkHostLog::TAG, "   -- Part %u of %u, %d bytes of fields", device_info->part + 1,
             device_info->parts, decrypted.size() - sizeof(Ieee802154NetworkShared::DeviceInfoV1));

    if (_on_node_device_info) {
      _on_node_device_info({
          .host = *this,
          .source_address = message.source_address,
          .rssi = message.rssi,
          .lqi = message.lqi,
          .part = device_info->part,
          .parts = device_info->parts,
          .fields =
              std::vector<uint8_t>(decrypted.begin() + sizeof(Ieee802154NetworkShared::DeviceInfoV1), decrypted.end()),
      });
    }
    break;
  }

  default:
    ESP_LOGW(Ieee802154NetworkHostLog::TAG, " -- Got unhandled message %d", message_id);
    break;
  }
}

void Ieee802154NetworkHost::onDataRequest(Ieee802154::DataRequest request) {
  ESP_LOGI(Ieee802154NetworkHostLog::TAG, "Got Data Request");
  ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- source MAC: 0x%llx", request.source_address);
  ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- RSSI: %d, LQI: %u", request.rssi, request.lqi);

  PendingDelivery delivery;
  delivery.address = request.source_address;
  delivery.requested_at = xTaskGetTickCount();

  bool has_pending = false;
  bool has_firmware = false;
  bool has_forget_host = false;
  bool has_payload = false;
  bool has_timestamp = false;
  bool has_device_info_request = false;

  {
    std::scoped_lock lock(_pending_mutex);
    has_pending = (_have_pending_data.find(request.source_address) != _have_pending_data.end());
    if (has_pending) {
      auto timestamp_opt = _pending_timestamp.find(request.source_address);
      if (timestamp_opt != _pending_timestamp.end()) {
        has_timestamp = true;
        delivery.timestamp = timestamp_opt->second;
        _pending_timestamp.erase(timestamp_opt);
      }

      auto payload = _pending_payload.find(request.source_address);
      if (payload != _pending_payload.end()) {
        has_payload = true;
        delivery.payload = std::move(payload->second);
        _pending_payload.erase(payload);
      }

      auto device_info_it = _pending_device_info_request.find(request.source_address);
      if (device_info_it != _pending_device_info_request.end()) {
        has_device_info_request = true;
        delivery.device_info_request = true;
        _pending_device_info_request.erase(device_info_it);
      }

      auto forget_it = _pending_forget_host.find(request.source_address);
      if (forget_it != _pending_forget_host.end()) {
        has_forget_host = true;
        delivery.forget_host = true;
        _pending_forget_host.erase(forget_it);
      }

      auto firmware_wifi = _pending_firmware_wifi.find(request.source_address);
      if (firmware_wifi != _pending_firmware_wifi.end()) {
        has_firmware = true;
        delivery.firmware_wifi = firmware_wifi->second;
        _pending_firmware_wifi.erase(firmware_wifi);
      }

      // Kept after the offer, to serve the firmware chunks.
      auto firmware_ieee802154 = _pending_firmware_ieee802154.find(request.source_address);
      if (firmware_ieee802154 != _pending_firmware_ieee802154.end() && firmware_ieee802154->second.offer_pending) {
        has_firmware = true;
        firmware_ieee802154->second.offer_pending = false;
        if (firmware_ieee802154->second.offers_left > 0) {
          firmware_ieee802154->second.offers_left--;
        }
        delivery.firmware_ieee802154 = firmware_ieee802154->second;
      }

      _have_pending_data.erase(request.source_address);
    } else {
      // Nothing to send. Make sure the radio does not keep telling this node there is data, or it would ask on every
      // message.
      _ieee802154.clearPending(request.source_address);
    }
  }

  if (_on_node_data_request) {
    _on_node_data_request({
        .host = *this,
        .source_address = request.source_address,
        .rssi = request.rssi,
        .lqi = request.lqi,
        .has_pending_data = has_pending,
        .has_firmware_update = has_firmware,
        .has_forget_host = has_forget_host,
        .has_payload = has_payload,
        .has_timestamp = has_timestamp,
        .has_device_info_request = has_device_info_request,
    });
  }

  if (!has_pending) {
    ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- No pending bit set.");
    return;
  }

  queueDelivery(std::move(delivery));
}

void Ieee802154NetworkHost::queueDelivery(PendingDelivery &&delivery) {
  // Send from the delivery task, so frames from other nodes can be handled meanwhile.
  if (_delivery_queue != nullptr) {
    auto queued = new (std::nothrow) PendingDelivery(std::move(delivery));
    if (queued != nullptr && xQueueSend(_delivery_queue, &queued, 0) == pdTRUE) {
      return;
    }
    if (queued != nullptr) {
      delivery = std::move(*queued);
      delete queued;
    }
    ESP_LOGW(Ieee802154NetworkHostLog::TAG, " -- delivery queue full, sending from receive task");
  }

  // Upon receiving data request, and we did indicate that we had data, we should wait a bit then start sending our
  // data.
  auto elapsed = xTaskGetTickCount() - delivery.requested_at;
  if (elapsed < DELIVERY_DELAY_TICKS) {
    vTaskDelay(DELIVERY_DELAY_TICKS - elapsed);
  }
  deliver(delivery);
}

void Ieee802154NetworkHost::deliver(const PendingDelivery &delivery) {
  // Firmware chunks asked for by the node. Not pending data, so nothing else to send.
  if (delivery.firmware_chunk_request.has_value()) {
    deliverFirmwareChunks(delivery.address, *delivery.firmware_chunk_request);
    return;
  }

  // Timestamp
  if (delivery.timestamp.has_value()) {
    uint64_t timestamp = 0;
    if (delivery.timestamp.value()) {
      timestamp = delivery.timestamp.value().value();
    } else {
      // Timestamp in UTC.
      time_t now = time(nullptr);
      struct tm *utc_time = gmtime(&now);
      timestamp = static_cast<uint64_t>(mktime(utc_time));
    }

    ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- got timestamp %lld to send to node", timestamp);
    Ieee802154NetworkShared::PendingTimestampResponseV1 response = {
        .timestamp = timestamp,
    };
    auto encrypted = _gcm_encryption.encrypt(&response, sizeof(response));
    if (encrypted.empty()) {
      ESP_LOGE(Ieee802154NetworkHostLog::TAG, " -- failed to encrypt timestamp");
    } else {
      auto result =
          _ieee802154.transmit(delivery.address, encrypted.data(), encrypted.size(), _configuration.data_frame_retries);
      if (result == Ieee802154::TransmitResult::Failure) {
        ESP_LOGW(Ieee802154NetworkHostLog::TAG,
                 " -- failed to send timestamp to node (attempts: %u, errors: %u, last_error: %d)", result.attempts,
                 result.errors, result.last_error);
      } else {
        ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- sent timestamp to node (attempts: %u, ACK RSSI: %d, LQI: %u)",
                 result.attempts, result.ack_rssi, result.ack_lqi);
      }
    }
  }

  // Payload
  if (delivery.payload.has_value()) {
    ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- got payload with size %d to send to node", delivery.payload->size());

    auto wire_message_size = sizeof(Ieee802154NetworkShared::PendingPayloadResponseV1) + delivery.payload->size();
    std::unique_ptr<uint8_t[]> buffer(new (std::nothrow) uint8_t[wire_message_size]);
    if (!buffer) {
      ESP_LOGE(Ieee802154NetworkHostLog::TAG, " -- failed to allocate memory for payload response");
    } else {
      Ieee802154NetworkShared::PendingPayloadResponseV1 *wire_message =
          reinterpret_cast<Ieee802154NetworkShared::PendingPayloadResponseV1 *>(buffer.get());
      wire_message->id = Ieee802154NetworkShared::MESSAGE_ID_PENDING_PAYLOAD_RESPONSE_V1;
      if (!delivery.payload->empty()) {
        memcpy(wire_message->payload, delivery.payload->data(), delivery.payload->size());
      }

      auto encrypted = _gcm_encryption.encrypt(wire_message, wire_message_size);
      if (encrypted.empty()) {
        ESP_LOGE(Ieee802154NetworkHostLog::TAG, " -- failed to encrypt payload");
      } else {
        auto result = _ieee802154.transmit(delivery.address, encrypted.data(), encrypted.size(),
                                           _configuration.data_frame_retries);
        if (result == Ieee802154::TransmitResult::Failure) {
          ESP_LOGW(Ieee802154NetworkHostLog::TAG,
                   " -- failed to send payload to node (attempts: %u, errors: %u, last_error: %d)", result.attempts,
                   result.errors, result.last_error);
        } else {
          ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- sent payload to node (attempts: %u, ACK RSSI: %d, LQI: %u)",
                   result.attempts, result.ack_rssi, result.ack_lqi);
        }
      }
    }
  }

  // Device info request. Before forget host, as the node stops listening after that.
  if (delivery.device_info_request) {
    Ieee802154NetworkShared::SendDeviceInfoResponseV1 response;
    auto encrypted = _gcm_encryption.encrypt(&response, sizeof(response));
    if (encrypted.empty()) {
      ESP_LOGE(Ieee802154NetworkHostLog::TAG, " -- failed to encrypt device info request");
    } else {
      auto result =
          _ieee802154.transmit(delivery.address, encrypted.data(), encrypted.size(), _configuration.data_frame_retries);
      if (result == Ieee802154::TransmitResult::Failure) {
        ESP_LOGW(Ieee802154NetworkHostLog::TAG,
                 " -- failed to send device info request to node (attempts: %u, errors: %u, last_error: %d)",
                 result.attempts, result.errors, result.last_error);
      } else {
        ESP_LOGI(Ieee802154NetworkHostLog::TAG,
                 " -- sent device info request to node (attempts: %u, ACK RSSI: %d, LQI: %u)", result.attempts,
                 result.ack_rssi, result.ack_lqi);
      }
    }
  }

  // Forget host
  if (delivery.forget_host) {
    Ieee802154NetworkShared::ForgetHostResponseV1 response;
    auto encrypted = _gcm_encryption.encrypt(&response, sizeof(response));
    if (encrypted.empty()) {
      ESP_LOGE(Ieee802154NetworkHostLog::TAG, " -- failed to encrypt forget host response");
    } else {
      auto result =
          _ieee802154.transmit(delivery.address, encrypted.data(), encrypted.size(), _configuration.data_frame_retries);
      if (result == Ieee802154::TransmitResult::Failure) {
        ESP_LOGW(Ieee802154NetworkHostLog::TAG,
                 " -- failed to send forget host to node (attempts: %u, errors: %u, last_error: %d)", result.attempts,
                 result.errors, result.last_error);
      } else {
        ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- sent forget host to node (attempts: %u, ACK RSSI: %d, LQI: %u)",
                 result.attempts, result.ack_rssi, result.ack_lqi);
      }
    }

    // Node will restart and reset its sequence number
    _ieee802154.clearLastKnownSequenceNumberFor(delivery.address);
  }

  // Firmware
  if (delivery.firmware_wifi.has_value()) {
    // Set same unique identifier for all firmware packages.
    uint32_t identifier = esp_random();

    // Update via WIFI
    // Need to send three packages here.

    Ieee802154NetworkShared::PendingFirmwareWifiCredentialsResponseV1 wifi_response = {};
    strncpy(wifi_response.wifi_ssid, delivery.firmware_wifi->wifi_ssid, sizeof(wifi_response.wifi_ssid));
    strncpy(wifi_response.wifi_password, delivery.firmware_wifi->wifi_password, sizeof(wifi_response.wifi_password));
    wifi_response.identifier = identifier;

    auto encrypted = _gcm_encryption.encrypt(&wifi_response, sizeof(wifi_response));
    if (encrypted.empty()) {
      ESP_LOGE(Ieee802154NetworkHostLog::TAG, " -- failed to encrypt firmware wifi credentials");
    } else {
      auto result =
          _ieee802154.transmit(delivery.address, encrypted.data(), encrypted.size(), _configuration.data_frame_retries);
      if (result == Ieee802154::TransmitResult::Failure) {
        ESP_LOGW(Ieee802154NetworkHostLog::TAG,
                 " -- failed to send firmware wifi credentials to node (attempts: %u, errors: %u, last_error: %d)",
                 result.attempts, result.errors, result.last_error);
      } else {
        ESP_LOGI(Ieee802154NetworkHostLog::TAG,
                 " -- sent firmware wifi credentials to node (attempts: %u, ACK RSSI: %d, LQI: %u)", result.attempts,
                 result.ack_rssi, result.ack_lqi);
      }
    }

    Ieee802154NetworkShared::PendingFirmwareChecksumResponseV1 checksum_response = {};
    strncpy(checksum_response.md5, delivery.firmware_wifi->md5, sizeof(checksum_response.md5));
    checksum_response.identifier = identifier;

    encrypted = _gcm_encryption.encrypt(&checksum_response, sizeof(checksum_response));
    if (encrypted.empty()) {
      ESP_LOGE(Ieee802154NetworkHostLog::TAG, " -- failed to encrypt firmware checksum");
    } else {
      auto result =
          _ieee802154.transmit(delivery.address, encrypted.data(), encrypted.size(), _configuration.data_frame_retries);
      if (result == Ieee802154::TransmitResult::Failure) {
        ESP_LOGW(Ieee802154NetworkHostLog::TAG,
                 " -- failed to send firmware checksum to node (attempts: %u, errors: %u, last_error: %d)",
                 result.attempts, result.errors, result.last_error);
      } else {
        ESP_LOGI(Ieee802154NetworkHostLog::TAG,
                 " -- sent firmware checksum to node (attempts: %u, ACK RSSI: %d, LQI: %u)", result.attempts,
                 result.ack_rssi, result.ack_lqi);
      }
    }

    Ieee802154NetworkShared::PendingFirmwareUrlResponseV1 url_response = {};
    strncpy(url_response.url, delivery.firmware_wifi->url, sizeof(url_response.url));
    url_response.identifier = identifier;

    encrypted = _gcm_encryption.encrypt(&url_response, sizeof(url_response));
    if (encrypted.empty()) {
      ESP_LOGE(Ieee802154NetworkHostLog::TAG, " -- failed to encrypt firmware URL");
    } else {
      auto result =
          _ieee802154.transmit(delivery.address, encrypted.data(), encrypted.size(), _configuration.data_frame_retries);
      if (result == Ieee802154::TransmitResult::Failure) {
        ESP_LOGW(Ieee802154NetworkHostLog::TAG,
                 " -- failed to send firmware URL to node (attempts: %u, errors: %u, last_error: %d)", result.attempts,
                 result.errors, result.last_error);
      } else {
        ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- sent firmware URL to node (attempts: %u, ACK RSSI: %d, LQI: %u)",
                 result.attempts, result.ack_rssi, result.ack_lqi);
      }
    }

    // After sending firmware metadata, assume node will restart and forget its sequence number.
    // Don't block next message if the sequence number is the same.
    _ieee802154.clearLastKnownSequenceNumberFor(delivery.address);
  }

  // Firmware update over 802.15.4. The node asks for the firmware after the pending data.
  if (delivery.firmware_ieee802154.has_value()) {
    Ieee802154NetworkShared::PendingFirmwareOtaResponseV1 response = {
        .identifier = delivery.firmware_ieee802154->identifier,
        .size = delivery.firmware_ieee802154->firmware_update.size,
        .md5 = {},
        .firmware_version = delivery.firmware_ieee802154->firmware_update.firmware_version,
    };
    memcpy(response.md5, delivery.firmware_ieee802154->firmware_update.md5, sizeof(response.md5));

    auto encrypted = _gcm_encryption.encrypt(&response, sizeof(response));
    if (encrypted.empty()) {
      ESP_LOGE(Ieee802154NetworkHostLog::TAG, " -- failed to encrypt firmware update offer");
    } else {
      auto result =
          _ieee802154.transmit(delivery.address, encrypted.data(), encrypted.size(), _configuration.data_frame_retries);
      if (result == Ieee802154::TransmitResult::Failure) {
        ESP_LOGW(Ieee802154NetworkHostLog::TAG,
                 " -- failed to send firmware update offer to node (attempts: %u, errors: %u, last_error: %d)",
                 result.attempts, result.errors, result.last_error);
      } else {
        ESP_LOGI(Ieee802154NetworkHostLog::TAG,
                 " -- sent firmware update offer to node (attempts: %u, ACK RSSI: %d, LQI: %u)", result.attempts,
                 result.ack_rssi, result.ack_lqi);
      }
    }
  }

  // Tell the node that there is nothing more, so it can stop listening right away instead of waiting for a timeout.
  // Nodes that don't know this message ignore it. Not needed after forget host, as the node stops listening then.
  if (!delivery.forget_host) {
    Ieee802154NetworkShared::PendingCompleteResponseV1 response;
    auto encrypted = _gcm_encryption.encrypt(&response, sizeof(response));
    if (encrypted.empty()) {
      ESP_LOGE(Ieee802154NetworkHostLog::TAG, " -- failed to encrypt pending complete response");
    } else {
      auto result =
          _ieee802154.transmit(delivery.address, encrypted.data(), encrypted.size(), _configuration.data_frame_retries);
      if (result == Ieee802154::TransmitResult::Failure) {
        ESP_LOGW(Ieee802154NetworkHostLog::TAG,
                 " -- failed to send pending complete to node (attempts: %u, errors: %u, last_error: %d)",
                 result.attempts, result.errors, result.last_error);
      } else {
        ESP_LOGI(Ieee802154NetworkHostLog::TAG,
                 " -- sent pending complete to node (attempts: %u, ACK RSSI: %d, LQI: %u)", result.attempts,
                 result.ack_rssi, result.ack_lqi);
      }
    }
  }

  // We are done processing this node. Keep the pending bit if new data was queued while we were sending.
  {
    std::scoped_lock lock(_pending_mutex);
    if (_have_pending_data.find(delivery.address) == _have_pending_data.end()) {
      _ieee802154.clearPending(delivery.address);
    }
  }
}

void Ieee802154NetworkHost::setPendingFirmwareWifi(uint64_t target_address, const FirmwareUpdateWifi &firmware_update) {
  {
    std::scoped_lock lock(_pending_mutex);
    _pending_firmware_wifi[target_address] = firmware_update;
    _have_pending_data.emplace(target_address);
    _ieee802154.setPending(target_address);
  }
}

void Ieee802154NetworkHost::setPendingFirmwareIeee802154(uint64_t target_address,
                                                         const FirmwareUpdateIeee802154 &firmware_update) {
  std::scoped_lock lock(_pending_mutex);
  auto &offer = _pending_firmware_ieee802154[target_address];
  bool same_firmware = offer.identifier != 0 && offer.firmware_update.size == firmware_update.size &&
                       memcmp(offer.firmware_update.md5, firmware_update.md5, sizeof(firmware_update.md5)) == 0;
  offer.firmware_update = firmware_update;
  if (!same_firmware) {
    // A new identifier, so chunk requests for an earlier firmware are aborted instead of served from this one.
    do {
      offer.identifier = esp_random();
    } while (offer.identifier == 0);
  }
  offer.offers_left = std::max(_configuration.firmware_update_ieee802154_attempts, (uint8_t)1);
  offer.offer_pending = true;
  _have_pending_data.emplace(target_address);
  _ieee802154.setPending(target_address);
}

void Ieee802154NetworkHost::deliverFirmwareChunks(uint64_t address, const FirmwareChunkRequest &request) {
  using namespace Ieee802154NetworkShared;

  std::optional<FirmwareUpdateIeee802154> firmware_update;
  {
    std::scoped_lock lock(_pending_mutex);
    auto offer = _pending_firmware_ieee802154.find(address);
    if (offer != _pending_firmware_ieee802154.end() && offer->second.identifier == request.identifier) {
      firmware_update = offer->second.firmware_update;
    }
  }

  if (!firmware_update || request.offset >= firmware_update->size || !_on_firmware_chunk_request) {
    ESP_LOGW(Ieee802154NetworkHostLog::TAG,
             " -- node 0x%llx asked for firmware that is not offered (identifier: %" PRIu32 ", offset: %" PRIu32
             "), aborting",
             address, request.identifier, request.offset);
    sendFirmwareChunkUnavailable(address, request.identifier, request.offset, FIRMWARE_CHUNK_UNAVAILABLE_ABORT);
    return;
  }

  uint8_t buffer[sizeof(FirmwareChunkResponseV1) + FIRMWARE_CHUNK_MAX_DATA_SIZE];
  FirmwareChunkResponseV1 *response = reinterpret_cast<FirmwareChunkResponseV1 *>(buffer);
  auto count = std::min(request.count, MAX_FIRMWARE_CHUNKS_PER_REQUEST);
  for (uint8_t i = 0; i < count; ++i) {
    uint32_t offset = request.offset + i * FIRMWARE_CHUNK_MAX_DATA_SIZE;
    if (offset >= firmware_update->size) {
      break;
    }

    uint8_t size = std::min<uint32_t>(FIRMWARE_CHUNK_MAX_DATA_SIZE, firmware_update->size - offset);
    auto status = _on_firmware_chunk_request(address, *firmware_update, offset, response->data, size);
    if (status != FirmwareChunkStatus::Available) {
      ESP_LOGD(Ieee802154NetworkHostLog::TAG, " -- firmware chunk at offset %" PRIu32 " not available (status: %d)",
               offset, static_cast<int>(status));
      sendFirmwareChunkUnavailable(address, request.identifier, offset,
                                   status == FirmwareChunkStatus::NotAvailableYet
                                       ? FIRMWARE_CHUNK_UNAVAILABLE_RETRY_LATER
                                       : FIRMWARE_CHUNK_UNAVAILABLE_ABORT);
      return;
    }

    response->id = MESSAGE_ID_FIRMWARE_CHUNK_RESPONSE_V1;
    response->identifier = request.identifier;
    response->offset = offset;
    auto encrypted = _gcm_encryption.encrypt(buffer, sizeof(FirmwareChunkResponseV1) + size);
    if (encrypted.empty()) {
      ESP_LOGE(Ieee802154NetworkHostLog::TAG, " -- failed to encrypt firmware chunk");
      return;
    }
    auto result = _ieee802154.transmit(address, encrypted.data(), encrypted.size(), _configuration.data_frame_retries);
    if (result == Ieee802154::TransmitResult::Failure) {
      // The node asks again for what it is missing.
      ESP_LOGW(Ieee802154NetworkHostLog::TAG,
               " -- failed to send firmware chunk at offset %" PRIu32
               " to node 0x%llx (attempts: %u, errors: %u, last_error: %d)",
               offset, address, result.attempts, result.errors, result.last_error);
      return;
    }
  }
  ESP_LOGD(Ieee802154NetworkHostLog::TAG, " -- sent firmware chunks at offset %" PRIu32 " to node 0x%llx",
           request.offset, address);
}

void Ieee802154NetworkHost::sendFirmwareChunkUnavailable(uint64_t address, uint32_t identifier, uint32_t offset,
                                                         uint8_t reason) {
  Ieee802154NetworkShared::FirmwareChunkUnavailableResponseV1 response = {
      .identifier = identifier,
      .offset = offset,
      .reason = reason,
      .retry_after_ms = _configuration.firmware_chunk_retry_after_ms,
  };
  auto encrypted = _gcm_encryption.encrypt(&response, sizeof(response));
  if (encrypted.empty()) {
    ESP_LOGE(Ieee802154NetworkHostLog::TAG, " -- failed to encrypt firmware chunk unavailable response");
    return;
  }
  auto result = _ieee802154.transmit(address, encrypted.data(), encrypted.size(), _configuration.data_frame_retries);
  if (result == Ieee802154::TransmitResult::Failure) {
    ESP_LOGW(Ieee802154NetworkHostLog::TAG,
             " -- failed to send firmware chunk unavailable to node 0x%llx (attempts: %u, errors: %u, last_error: %d)",
             address, result.attempts, result.errors, result.last_error);
  }
}

void Ieee802154NetworkHost::onFirmwareUpdateResult(uint64_t address, uint32_t identifier, uint8_t result) {
  bool will_retry = false;
  {
    std::scoped_lock lock(_pending_mutex);
    auto offer = _pending_firmware_ieee802154.find(address);
    if (offer == _pending_firmware_ieee802154.end() || offer->second.identifier != identifier) {
      ESP_LOGW(Ieee802154NetworkHostLog::TAG,
               " -- firmware update result %u from node 0x%llx for a firmware that is not offered (identifier: %" PRIu32
               ")",
               result, address, identifier);
      return;
    }

    bool done = result == Ieee802154NetworkShared::FIRMWARE_OTA_RESULT_SUCCESS ||
                result == Ieee802154NetworkShared::FIRMWARE_OTA_RESULT_ALREADY_UPDATED;
    will_retry = !done && offer->second.offers_left > 0;
    if (will_retry) {
      offer->second.offer_pending = true;
      _have_pending_data.emplace(address);
      _ieee802154.setPending(address);
    } else {
      _pending_firmware_ieee802154.erase(offer);
    }
  }

  if (result == Ieee802154NetworkShared::FIRMWARE_OTA_RESULT_SUCCESS) {
    // Node restarts with the new firmware, and might start over with the same sequence number.
    _ieee802154.clearLastKnownSequenceNumberFor(address);
  }

  ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- firmware update result %u from node 0x%llx%s", result, address,
           will_retry ? ", offering again on next data request" : "");
  if (_on_node_firmware_update_result) {
    _on_node_firmware_update_result({
        .host = *this,
        .source_address = address,
        .result = static_cast<FirmwareUpdateResult>(result),
        .will_retry = will_retry,
    });
  }
}

void Ieee802154NetworkHost::onNodeFirmwareVersion(uint64_t address, uint32_t firmware_version) {
  std::scoped_lock lock(_pending_mutex);
  auto offer = _pending_firmware_ieee802154.find(address);
  if (offer == _pending_firmware_ieee802154.end()) {
    return;
  }

  auto offered_version = offer->second.firmware_update.firmware_version;
  if (offered_version != 0 && firmware_version >= offered_version) {
    ESP_LOGI(Ieee802154NetworkHostLog::TAG,
             "   -- node runs firmware version %" PRIu32 ", dropping firmware update offer for version %" PRIu32,
             firmware_version, offered_version);
    _pending_firmware_ieee802154.erase(offer);
    return;
  }

  // A node only sends messages when not updating, so an offer that was taken without a result has failed, like when the
  // node lost power during the update.
  if (!offer->second.offer_pending) {
    if (offer->second.offers_left > 0) {
      ESP_LOGW(Ieee802154NetworkHostLog::TAG,
               "   -- firmware update offer taken without a result, offering again on next data request");
      offer->second.offer_pending = true;
      _have_pending_data.emplace(address);
      _ieee802154.setPending(address);
    } else {
      ESP_LOGW(Ieee802154NetworkHostLog::TAG, "   -- firmware update offer taken without a result, giving up");
      _pending_firmware_ieee802154.erase(offer);
    }
  }
}

void Ieee802154NetworkHost::setPendingTimestamp(uint64_t target_address, std::optional<uint64_t> timestamp) {
  {
    std::scoped_lock lock(_pending_mutex);
    _pending_timestamp[target_address] = timestamp;
    _have_pending_data.emplace(target_address);
    _ieee802154.setPending(target_address);
  }
}

void Ieee802154NetworkHost::setPendingPayload(uint64_t target_address, const std::vector<uint8_t> &payload) {
  if (payload.size() > 78) {
    ESP_LOGE(Ieee802154NetworkHostLog::TAG, "Payload size %d exceeds maximum allowed size of 78 bytes", payload.size());
    return;
  }
  {
    std::scoped_lock lock(_pending_mutex);
    _pending_payload[target_address] = payload;
    _have_pending_data.emplace(target_address);
    _ieee802154.setPending(target_address);
  }
}

void Ieee802154NetworkHost::setPendingPayload(uint64_t target_address, const uint8_t *payload, uint8_t payload_size) {
  if (payload_size > 0 && payload == nullptr) {
    ESP_LOGE(Ieee802154NetworkHostLog::TAG, "Payload buffer is null with non-zero size");
    return;
  }
  if (payload_size > 78) {
    ESP_LOGE(Ieee802154NetworkHostLog::TAG, "Payload size %d exceeds maximum allowed size of 78 bytes", payload_size);
    return;
  }
  {
    std::scoped_lock lock(_pending_mutex);
    _pending_payload[target_address] = std::vector<uint8_t>(payload, payload + payload_size);
    _have_pending_data.emplace(target_address);
    _ieee802154.setPending(target_address);
  }
}

void Ieee802154NetworkHost::setForgetHost(uint64_t target_address) {
  {
    std::scoped_lock lock(_pending_mutex);
    _pending_forget_host.emplace(target_address);
    _have_pending_data.emplace(target_address);
    _ieee802154.setPending(target_address);
  }
}

void Ieee802154NetworkHost::requestDeviceInfo(uint64_t target_address) {
  {
    std::scoped_lock lock(_pending_mutex);
    _pending_device_info_request.emplace(target_address);
    _have_pending_data.emplace(target_address);
    _ieee802154.setPending(target_address);
  }
}

void Ieee802154NetworkHost::setChannel(uint8_t channel) {
  _configuration.channel = std::clamp(channel, (uint8_t)11, (uint8_t)26);
  _ieee802154.setChannel(_configuration.channel);
}

uint8_t Ieee802154NetworkHost::channel() const { return _configuration.channel; }

void Ieee802154NetworkHost::setPromiscuous(bool enable) {
  _configuration.promiscuous_mode = enable;
  _ieee802154.setPromiscuous(enable);
}

bool Ieee802154NetworkHost::isPromiscuous() const { return _ieee802154.isPromiscuous(); }

void Ieee802154NetworkHost::receivePromiscuous(OnPromiscuousFrame on_promiscuous_frame) {
  if (on_promiscuous_frame != nullptr) {
    _configuration.promiscuous_mode = true;
  }
  _ieee802154.receivePromiscuous(on_promiscuous_frame);
}

bool Ieee802154NetworkHost::energyDetect(int8_t &power, uint32_t duration_symbols, uint32_t timeout_ms) {
  return _ieee802154.energyDetect(power, duration_symbols, timeout_ms);
}

uint64_t Ieee802154NetworkHost::deviceMacAddress() const { return _ieee802154.deviceMacAddress(); }

uint32_t Ieee802154NetworkHost::droppedFrames() const { return _ieee802154.droppedFrames(); }

void Ieee802154NetworkHost::startDeliveryTask() {
  _delivery_queue = xQueueCreate(DELIVERY_QUEUE_SIZE, sizeof(PendingDelivery *));
  _delivery_task_done = xSemaphoreCreateBinary();
  if (_delivery_queue != nullptr && _delivery_task_done != nullptr &&
      xTaskCreate(deliveryTask, "deliveryTask", DELIVERY_TASK_STACK_SIZE, this, DELIVERY_TASK_PRIORITY, nullptr) ==
          pdPASS) {
    return;
  }

  // Pending data is then sent from the receive task.
  ESP_LOGW(Ieee802154NetworkHostLog::TAG, "Failed to start delivery task, sending from receive task");
  if (_delivery_queue != nullptr) {
    vQueueDelete(_delivery_queue);
    _delivery_queue = nullptr;
  }
  if (_delivery_task_done != nullptr) {
    vSemaphoreDelete(_delivery_task_done);
    _delivery_task_done = nullptr;
  }
}

void Ieee802154NetworkHost::stopDeliveryTask() {
  if (_delivery_queue == nullptr) {
    return;
  }

  // An empty delivery tells the task to stop. Put it first, so queued deliveries are dropped instead of sent.
  PendingDelivery *stop = nullptr;
  xQueueSendToFront(_delivery_queue, &stop, portMAX_DELAY);
  xSemaphoreTake(_delivery_task_done, portMAX_DELAY);

  vQueueDelete(_delivery_queue);
  _delivery_queue = nullptr;
  vSemaphoreDelete(_delivery_task_done);
  _delivery_task_done = nullptr;
}

void Ieee802154NetworkHost::deliveryTask(void *pvParameters) {
  auto _this = reinterpret_cast<Ieee802154NetworkHost *>(pvParameters);

  PendingDelivery *delivery = nullptr;
  while (xQueueReceive(_this->_delivery_queue, &delivery, portMAX_DELAY) == pdTRUE && delivery != nullptr) {
    // Wait a bit after the data request, so the node is ready to receive. The delay may already have passed if this
    // delivery had to wait for another node.
    auto elapsed = xTaskGetTickCount() - delivery->requested_at;
    if (elapsed < DELIVERY_DELAY_TICKS) {
      vTaskDelay(DELIVERY_DELAY_TICKS - elapsed);
    }
    _this->deliver(*delivery);
    delete delivery;
  }

  // Drop deliveries that did not get sent.
  while (xQueueReceive(_this->_delivery_queue, &delivery, 0) == pdTRUE) {
    delete delivery;
  }

  xSemaphoreGive(_this->_delivery_task_done);
  vTaskDelete(nullptr);
}
