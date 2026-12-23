// Copyright (c) Johan Böhlin
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <GCMEncryption.h>
#include <Ieee802154.h>
#include <Ieee802154NetworkShared.h>
#include <cstdint>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/semphr.h>
#include <freertos/task.h>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <vector>

namespace Ieee802154NetworkHostLog {
const char TAG[] = "802.15.4 host";
} // namespace Ieee802154NetworkHostLog

/**
 */
class Ieee802154NetworkHost {
public:
  static constexpr uint8_t DEFAULT_CHANNEL = 15;
  static constexpr uint16_t DEFAULT_PAN_ID = 0x9191;

  struct NodeMessage {
    Ieee802154NetworkHost &host;
    uint64_t source_address = 0;
    uint32_t firmware_version = 0;
    int8_t rssi = 0;
    uint8_t lqi = 0;
    std::vector<uint8_t> payload;
  };

  typedef std::function<void(Ieee802154NetworkHost::NodeMessage application_message)> OnNodeMessage;

  struct NodeDataRequest {
    Ieee802154NetworkHost &host;
    uint64_t source_address = 0;
    int8_t rssi = 0;
    uint8_t lqi = 0;
    bool has_pending_data = false;
    bool has_firmware_update = false;
    bool has_forget_host = false;
    bool has_payload = false;
    bool has_timestamp = false;
    bool has_device_info_request = false;
  };

  typedef std::function<void(Ieee802154NetworkHost::NodeDataRequest data_request)> OnNodeDataRequest;

  using PromiscuousFrame = Ieee802154::PromiscuousFrame;
  using OnPromiscuousFrame = Ieee802154::OnPromiscuousFrame;

  struct Configuration {
    /**
     * Encryption key used for the GCM packet encryption. Must be exact 16 bytes long. \0 does not count.
     *
     */
    const char *gcm_encryption_key;
    /**
     * Secret used for the GCM packet encryption to validate the integrity of the messages. We expect the decrypted
     * payload to contain this string. Must be exact 8 bytes long. \0 does not count.
     */
    const char *gcm_encryption_secret;
    /**
     * 802.15.4 channel to use. Value between 11 and 26, and its recommended to pick a channel that is in between the
     * common WiFi channels. 15 is the most safe best. Other good options are 20. 25-26 are good too, but risky
     * compatibility wise.
     */
    uint8_t channel = DEFAULT_CHANNEL;
    /**
     * Private Area Network Identifier. Should be same between host and node.
     */
    uint16_t pan_id = DEFAULT_PAN_ID;
    /**
     * @brief Transmit power in dB.
     * Unknown allowed range.
     */
    int8_t tx_power = 20;
    /**
     * @brief How many times to try resending a data frame on failure (no ACK, busy CCA, etc.).
     * Defaults to 50.
     */
    uint8_t data_frame_retries = 50;
    /**
     * @brief How many times to try resending a discovery response frame on failure.
     * Defaults to 1 to avoid blocking when multiple nodes discover simultaneously.
     */
    uint8_t discovery_response_retries = 1;
    /**
     * @brief Enable promiscuous reception (receive all valid 802.15.4 frames, no auto-ACK).
     */
    bool promiscuous_mode = false;
    /**
     * @brief How many received frames can wait to be handled. When full, new frames are dropped after the radio has
     * already ACKed them, so the node believes they were delivered. See droppedFrames().
     * Defaults to 10.
     */
    uint8_t receive_queue_size = 10;
    /**
     * @brief How many times to offer a firmware update over 802.15.4 to a node that fails it. See
     * setPendingFirmwareIeee802154(). Defaults to 3.
     */
    uint8_t firmware_update_ieee802154_attempts = 3;
    /**
     * @brief When a firmware chunk is not available yet (FirmwareChunkStatus::NotAvailableYet), how long the node
     * should wait before asking for it again. Defaults to 500 ms.
     */
    uint16_t firmware_chunk_retry_after_ms = 500;
  };

  /**
   * @brief Construct a new Ieee 8 0 2 1 5 4 Network Host object
   *
   * @param configuration see Configuration class.
   * @param on_node_message callback on new message from a node.
   * @param on_node_data_request optional callback when a data request is received from a node.
   * @param on_promiscuous_frame optional callback for all valid frames on the channel (enables promiscuous mode).
   *
   */
  Ieee802154NetworkHost(Configuration configuration, OnNodeMessage on_node_message,
                        OnNodeDataRequest on_node_data_request = {}, OnPromiscuousFrame on_promiscuous_frame = {});
  ~Ieee802154NetworkHost();

  Ieee802154NetworkHost(const Ieee802154NetworkHost &) = delete;
  Ieee802154NetworkHost &operator=(const Ieee802154NetworkHost &) = delete;

public:
  /**
   * Start to setup receiving callbacks.
   */
  bool start();

  void teardown();

  /**
   * @brief Get the device mac address for this device. This would be the source address in the 802.15.4 frame (or the
   * destination address for a sender).
   */
  uint64_t deviceMacAddress() const;

  /**
   * @brief Number of received frames dropped because the receive queue was full, since boot. The radio ACKs a frame
   * before it is queued, so the node that sent a dropped frame believes it was delivered. See
   * Configuration::receive_queue_size.
   */
  uint32_t droppedFrames() const;

  /**
   * @brief Change the 802.15.4 channel and apply it immediately to the radio hardware.
   *
   * @param channel channel number between 11 and 26.
   */
  void setChannel(uint8_t channel);

  /**
   * @brief Get the currently configured channel.
   */
  uint8_t channel() const;

  /**
   * @brief Enable or disable promiscuous mode. When enabled, all valid 802.15.4 frames are received,
   * regardless of destination PAN or MAC address, and hardware auto-ACK is disabled.
   */
  void setPromiscuous(bool enable);
  bool isPromiscuous() const;

  /**
   * @brief Register callback for frames received in promiscuous mode. Automatically enables promiscuous mode.
   * Call with empty callback to clear.
   */
  void receivePromiscuous(OnPromiscuousFrame on_promiscuous_frame);

  /**
   * @brief Perform an energy detection (ED) measurement on the current channel.
   *
   * @param power Output parameter receiving the measured RF power in dBm.
   * @param duration_symbols Duration in symbol periods (1 symbol = 16 us). Standard is 8 symbols (128 us).
   * @param timeout_ms Max time in ms to wait for the measurement. Default is 50 ms.
   * @return true if measurement succeeded, false on error or timeout.
   */
  bool energyDetect(int8_t &power, uint32_t duration_symbols = 8, uint32_t timeout_ms = 50);

  /**
   * Set timestamp for a specific node.
   * Once a timestamp is set, it will be delivered when the node asks for data, and will be delivered once until
   * next call of setTimestamp(timestamp).
   *
   * @param target_address the MAC address of the node to deliver the timestamp to.
   * @param timestamp unix timestamp in seconds, UTC. If absent, will get the current timestamp, UTC, as time of sending
   * the timestamp to the node. For this, the host needs to have a synchronized clock.
   */
  void setPendingTimestamp(uint64_t target_address, std::optional<uint64_t> timestamp = std::nullopt);

  /**
   * A firmware update for a node to download over WiFi. See setPendingFirmwareWifi().
   */
  struct FirmwareUpdateWifi {
    char wifi_ssid[32];     // WiFi SSID that node should connect to.
    char wifi_password[32]; // WiFi password that the node should connect to.
    char url[74];           // url where to find firmware binary. Note the max URL length.
    char md5[32];           // MD5 hash of firmware. Does not include trailing \0
  };

  /**
   * Notify a node, when asking for data, that there is a new firmware available to download over WiFi. For nodes built
   * to update firmware over WiFi, which is the default for nodes on chips with WiFi. When the node asks for it, it will
   * be delivered to the node.
   *
   * @param target_address the MAC address of the node to send firmware update information to.
   * @param firmware_update firmware update metadata.
   */
  void setPendingFirmwareWifi(uint64_t target_address, const FirmwareUpdateWifi &firmware_update);

  /**
   * A firmware update for a node to download over 802.15.4. See setPendingFirmwareIeee802154().
   */
  struct FirmwareUpdateIeee802154 {
    uint32_t size; // Size of the firmware, in bytes.
    char md5[32];  // MD5 hash of firmware, in lowercase hex. Does not include trailing \0
    // Firmware version of the firmware, or 0 if unknown. A node that already runs this version skips the update.
    uint32_t firmware_version = 0;
  };

  /**
   * Notify a node, when asking for data, that there is a new firmware available to download over 802.15.4. For nodes
   * built to update firmware over 802.15.4 instead of WiFi. The node then asks for the firmware in chunks, which are
   * taken from the OnFirmwareChunkRequest callback, see setOnFirmwareChunkRequest().
   *
   * If the update fails, it is offered again on the next data request from the node, up to
   * Configuration::firmware_update_ieee802154_attempts times in total. The offer is dropped when the node reports
   * success, or reports a firmware version at least firmware_version in a message. Calling this again with the same
   * firmware (size and MD5) lets an ongoing update continue, while a different firmware replaces the offer and aborts
   * an ongoing update.
   *
   * @param target_address the MAC address of the node to send the firmware update to.
   * @param firmware_update firmware update metadata.
   */
  void setPendingFirmwareIeee802154(uint64_t target_address, const FirmwareUpdateIeee802154 &firmware_update);

  enum class FirmwareChunkStatus {
    Available,       // The data has been filled in.
    NotAvailableYet, // The node is asked to try again after Configuration::firmware_chunk_retry_after_ms.
    Unavailable,     // The firmware update is aborted.
  };

  /**
   * Called when a node asks for a chunk of a firmware offered with setPendingFirmwareIeee802154(). Called from the task
   * that sends to nodes, so return quickly: if the data is not at hand, start getting it in the background and return
   * FirmwareChunkStatus::NotAvailableYet.
   *
   * @param target_address the MAC address of the node asking.
   * @param firmware_update the firmware the node asks for.
   * @param offset offset in the firmware, in bytes.
   * @param data where to put the firmware data.
   * @param size number of bytes to put in data. At most 70, and only less for the last chunk of the firmware.
   */
  typedef std::function<FirmwareChunkStatus(uint64_t target_address, const FirmwareUpdateIeee802154 &firmware_update,
                                            uint32_t offset, uint8_t *data, uint8_t size)>
      OnFirmwareChunkRequest;

  /**
   * Set the callback that provides the firmware for setPendingFirmwareIeee802154(). Set before start().
   */
  void setOnFirmwareChunkRequest(OnFirmwareChunkRequest on_firmware_chunk_request) {
    _on_firmware_chunk_request = on_firmware_chunk_request;
  }

  /**
   * Result of a firmware update over 802.15.4, as reported by the node. Nodes do not report the result of a firmware
   * update over WiFi.
   */
  enum class FirmwareUpdateResult : uint8_t {
    Success = 0,        // Firmware written and verified. The node restarts with the new firmware.
    AlreadyUpdated = 1, // The node already runs the offered firmware version.
    Timeout = 2,        // The node stopped getting answers, or the firmware was not available in time.
    Aborted = 3,        // The firmware became unavailable, see FirmwareChunkStatus::Unavailable.
    Invalid = 4,        // MD5 mismatch, or not a valid firmware image.
    FlashError = 5,     // No room for the firmware on the node, or writing to flash failed.
  };

  struct NodeFirmwareUpdateResult {
    Ieee802154NetworkHost &host;
    uint64_t source_address = 0;
    FirmwareUpdateResult result = FirmwareUpdateResult::Success;
    bool will_retry = false; // The update is offered again on the next data request from the node.
  };

  typedef std::function<void(Ieee802154NetworkHost::NodeFirmwareUpdateResult firmware_update_result)>
      OnNodeFirmwareUpdateResult;

  /**
   * Set the callback for when a node reports the result of a firmware update over 802.15.4. Set before start().
   */
  void setOnNodeFirmwareUpdateResult(OnNodeFirmwareUpdateResult on_node_firmware_update_result) {
    _on_node_firmware_update_result = on_node_firmware_update_result;
  }

  /**
   * Notify a node, when asking for data, that there is payload available.
   * When the node asks for it, it will be delivered to the node.
   *
   * @param target_address the MAC address of the node to send payload to.
   * @param payload the payload itself. Maximum payload size is 78 bytes.
   */
  void setPendingPayload(uint64_t target_address, const std::vector<uint8_t> &payload);

  /**
   * Notify a node, when asking for data, that there is payload available.
   * When the node asks for it, it will be delivered to the node.
   *
   * @param target_address the MAC address of the node to send payload to.
   * @param payload the payload itself.
   * @param payload_size the size of the payload. Maximum payload size is 78 bytes.
   */
  void setPendingPayload(uint64_t target_address, const uint8_t *payload, uint8_t payload_size);

  /**
   * Notify a node, when asking for data, that it should forget its host. After this, the node will restart and re-do
   * host discovery.
   *
   * @param target_address the MAC address of the node that should forget its host.
   */
  void setForgetHost(uint64_t target_address);

  /**
   * Device information from a node, like chip, flash size and how the node updates its firmware. The node sends it in
   * one or more parts, and each part is passed on as it arrives. A part has whole fields, so each part can be read on
   * its own. When a node sends part 0, fields from its earlier parts can be forgotten.
   */
  struct NodeDeviceInfo {
    Ieee802154NetworkHost &host;
    uint64_t source_address = 0;
    int8_t rssi = 0;
    uint8_t lqi = 0;
    uint8_t part = 0;  // Index of this part, from 0 to parts - 1.
    uint8_t parts = 1; // Number of parts.
    // Tag-length-value fields. Read them with Ieee802154NetworkShared::DeviceInfoReader, and see
    // Ieee802154NetworkShared::DEVICE_INFO_TAG_* for the tags.
    std::vector<uint8_t> fields;
  };

  typedef std::function<void(Ieee802154NetworkHost::NodeDeviceInfo device_info)> OnNodeDeviceInfo;

  /**
   * Set the callback for when a node sends its device information. Nodes with ieee-802_15_4-network-node 2.1.0 or later
   * send it after host discovery, after their firmware changed, when the fields of the application change, and when
   * asked to with requestDeviceInfo(). Set before start().
   */
  void setOnNodeDeviceInfo(OnNodeDeviceInfo on_node_device_info) { _on_node_device_info = on_node_device_info; }

  /**
   * Ask a node, when it asks for data, to send its device information. The node sends it at the end of the same
   * wake-up, or on a later one, and it then arrives in the callback set with setOnNodeDeviceInfo(). Nodes before
   * ieee-802_15_4-network-node 2.1.0 ignore the request.
   *
   * @param target_address the MAC address of the node to ask.
   */
  void requestDeviceInfo(uint64_t target_address);

private:
  void onMessage(Ieee802154::Message message);
  void onDataRequest(Ieee802154::DataRequest request);

  // A firmware update over 802.15.4 offered to a node.
  struct FirmwareUpdateIeee802154Offer {
    FirmwareUpdateIeee802154 firmware_update = {};
    uint32_t identifier = 0;    // Sent to the node in the offer, and in all messages for this firmware update.
    uint8_t offers_left = 0;    // How many more times to offer it.
    bool offer_pending = false; // Offer on the next data request from the node.
  };

  // Chunks of a firmware asked for by a node.
  struct FirmwareChunkRequest {
    uint32_t identifier = 0;
    uint32_t offset = 0;
    uint8_t count = 0;
  };

  // Pending data taken for one data request, or firmware chunks asked for, to be sent to the node.
  struct PendingDelivery {
    uint64_t address = 0;
    TickType_t requested_at = 0;
    std::optional<std::optional<uint64_t>> timestamp;
    std::optional<std::vector<uint8_t>> payload;
    bool device_info_request = false;
    bool forget_host = false;
    std::optional<FirmwareUpdateWifi> firmware_wifi;
    std::optional<FirmwareUpdateIeee802154Offer> firmware_ieee802154;
    std::optional<FirmwareChunkRequest> firmware_chunk_request;
  };

  void queueDelivery(PendingDelivery &&delivery);
  void deliver(const PendingDelivery &delivery);
  void deliverFirmwareChunks(uint64_t address, const FirmwareChunkRequest &request);
  void sendFirmwareChunkUnavailable(uint64_t address, uint32_t identifier, uint32_t offset, uint8_t reason);
  void onFirmwareUpdateResult(uint64_t address, uint32_t identifier, uint8_t result);
  void onNodeFirmwareVersion(uint64_t address, uint32_t firmware_version);
  void startDeliveryTask();
  void stopDeliveryTask();
  static void deliveryTask(void *pvParameters);

  // Pending data is sent from its own task, so frames from other nodes can be handled while sending.
private:
  QueueHandle_t _delivery_queue = nullptr;
  SemaphoreHandle_t _delivery_task_done = nullptr;

private:
  Ieee802154 _ieee802154;
  bool _initialized = false;
  Configuration _configuration;
  GCMEncryption _gcm_encryption;
  OnNodeMessage _on_node_message;
  OnNodeDataRequest _on_node_data_request;
  OnFirmwareChunkRequest _on_firmware_chunk_request;
  OnNodeFirmwareUpdateResult _on_node_firmware_update_result;
  OnNodeDeviceInfo _on_node_device_info;

  // Pending states
private:
  std::mutex _pending_mutex;

  // Keep track of pending nodes, as the OnDataRequest callback is received even if pending is not set.
  std::set<uint64_t> _have_pending_data;

  // Map from MAC of node to firmware to send for that specific node.
  std::map<uint64_t, FirmwareUpdateWifi> _pending_firmware_wifi;
  // Map from MAC of node to firmware update over 802.15.4 offered to that specific node.
  std::map<uint64_t, FirmwareUpdateIeee802154Offer> _pending_firmware_ieee802154;
  // Map from MAC of node to payload to send for that specific node.
  std::map<uint64_t, std::vector<uint8_t>> _pending_payload;
  // Map from MAC of node to timestamp to send for that specific node.
  std::map<uint64_t, std::optional<uint64_t>> _pending_timestamp;
  // Set of MAC of nodes that should forget the host.
  std::set<uint64_t> _pending_forget_host;
  // Set of MAC of nodes that should send their device information.
  std::set<uint64_t> _pending_device_info_request;
};
