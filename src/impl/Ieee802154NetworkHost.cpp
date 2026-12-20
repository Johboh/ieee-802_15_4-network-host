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
    _pending_payload.clear();
    _pending_timestamp.clear();
    _pending_forget_host.clear();
  }

  _initialized = false;
}

void Ieee802154NetworkHost::onMessage(Ieee802154::Message message) {
  ESP_LOGI(Ieee802154NetworkHostLog::TAG, "Got Message");
  ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- source MAC: 0x%llx", message.source_address);
  ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- destination MAC: 0x%llx", message.destination_address);
  ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- RSSI: %d, LQI: %u", message.rssi, message.lqi);
  ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- wire payload size: %d", message.payload_size);
  auto decrypted = _gcm_encryption.decrypt(
      message.payload, std::min(static_cast<size_t>(message.payload_size), sizeof(message.payload)));
  ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- decrypted size: %d", decrypted.size());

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
    });
  }

  if (!has_pending) {
    ESP_LOGI(Ieee802154NetworkHostLog::TAG, " -- No pending bit set.");
    return;
  }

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
  vTaskDelay(DELIVERY_DELAY_TICKS);
  deliver(delivery);
}

void Ieee802154NetworkHost::deliver(const PendingDelivery &delivery) {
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
