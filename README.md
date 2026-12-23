# IEEE 802.15.4 Network - Host
[![PlatformIO CI](https://github.com/Johboh/ieee-802_15_4-network-host/actions/workflows/platformio.yaml/badge.svg)](https://registry.platformio.org/libraries/johboh/ieee-802_15_4-network-host)
[![ESP-IDF CI](https://github.com/Johboh/ieee-802_15_4-network-host/actions/workflows/espidf.yaml/badge.svg)](https://components.espressif.com/components/johboh/ieee-802_15_4-network-host)
[![Arduino IDE](https://github.com/Johboh/ieee-802_15_4-network-host/actions/workflows/arduino_cli.yaml/badge.svg)](https://downloads.arduino.cc/libraries/logs/github.com/Johboh/ieee-802_15_4-network-host/)
[![GitHub release](https://img.shields.io/github/release/Johboh/ieee-802_15_4-network-host.svg)](https://github.com/Johboh/ieee-802_15_4-network-host/releases)
[![Clang-format](https://github.com/Johboh/ieee-802_15_4-network-host/actions/workflows/clang-format.yaml/badge.svg)](https://github.com/Johboh/ieee-802_15_4-network-host)

### Summary
Arduino (using Arduino IDE) and ESP-IDF (using Espressif IoT Development Framework or PlatformIO) compatible libraries for setting up a network of IEEE 802.15.4 [nodes](https://github.com/Johboh/ieee-802_15_4-network-node) that send data to a host. This is the host library, also see [the node library](https://github.com/Johboh/ieee-802_15_4-network-node).

### Usage/Purpose
The primary use case for the IEEE 802.15.4 Network is to run a network of battery-powered nodes with sensors, where the nodes sleep most of the time, and low power consumption is an important factor. Nodes wake up either due to an external interrupt (like a PIR sensor or switch) or periodically based on time. Upon waking up, they send their sensor values and go back to sleep. On the receiving side, there is an always-powered router board that receives the sensor values and acts on or forwards them for consumption elsewhere, such as MQTT and/or [Home Assistant](https://www.home-assistant.io).

### Features
- **Encryption**: Encryption and integrity using GCM (no protection for replay attacks currently).
- **Generic firmware**: For boards with the same hardware, the same firmware can be used for all of them. No unique ID needs to be programmed into each board/node.
- **Over The Air (OTA)**: A node can be updated over the air. Nodes report their firmware version upon handshake, and the host can offer a new firmware. The node downloads the firmware over Wi-Fi or over 802.15.4, flashes it, and restarts. See [Firmware updates](#firmware-updates).
- **Remote configuration**: The host can send configuration or other payloads to configure the nodes, such as setting the wakeup period or similar parameters.
- **Device information**: Nodes tell the host about themselves, like chip, flash size and how they update their firmware. See [Device information](#device-information).

### Package Flow and Challenge Requests
```mermaid
sequenceDiagram
    participant Host
    participant Node

    Note right of Node: Sleeping...
    Note right of Node: Zzz...

    Node->>Host: Application Message
    Host-->>Node: ACK (with pending flag)
    alt Pending data waiting on host
        Node->>Host: Data Request
        Host-->>Node: ACK (Data Available)
        Note right of Node: Waits for data...
        Host->>Node: Timestamp, Payload, or Firmware Package
        Note right of Node: Sets payload to application and/or performs firmware update
    end
    Note right of Node: Goes back to sleep
```

### Installation
#### PlatformIO using ESP-IDF framework (Arduino for PlatformIO not supported, see notes under [Compatibility](#compatibility)):
In your existing `idf_component.yml` or in a new `idf_component.yml` in your `src` or `main` folder:
```
dependencies:
  johboh/ieee-802_15_4-network-host:
    version: ">=2.1.1"
```

#### Arduino IDE:
Search for `ieee-802_15_4-network-host` by `johboh` in the library manager. Dependent libraries should install automatically, but if not, you also need to install `GCMEncryption`, `ieee-802_15_4` and `ieee-802_15_4-network-shared`, all by `johboh`.

#### Espressif IoT Development Framework:
In your existing `idf_component.yml` or in a new `idf_component.yml` next to your main component:
```
dependencies:
  johboh/ieee-802_15_4-network-host:
    version: ">=2.1.1"
```

### Firmware updates
A node is built to download firmware updates either over Wi-Fi or over 802.15.4, see [the node library](https://github.com/Johboh/ieee-802_15_4-network-node#firmware-updates). The host offers the update the node is built for, on its next data request. A node ignores an offer of the other kind.

#### Over Wi-Fi
`setPendingFirmwareWifi()` sends the node Wi-Fi credentials, a URL and an MD5 checksum. The node downloads the firmware itself. The host does not learn whether the update succeeded, other than from the firmware version in the next messages from the node.

#### Over 802.15.4
`setPendingFirmwareIeee802154()` offers the node a firmware by size, MD5 checksum and firmware version. The node then asks the host for the firmware, 70 bytes per chunk and a few chunks at a time. The host takes the chunks from the callback set with `setOnFirmwareChunkRequest()`. The callback runs on the task that sends to nodes, so it has to return quickly. If the data is not at hand, like when it is fetched from a server, start getting it and return `FirmwareChunkStatus::NotAvailableYet`. The node then asks again after `firmware_chunk_retry_after_ms`.

The node reports the result, which the host passes to the callback set with `setOnNodeFirmwareUpdateResult()`. A failed update is offered again on the next data request from the node, up to `firmware_update_ieee802154_attempts` times. The offer is dropped once the node reports a firmware version at least the offered one.

```cpp
_ieee802154_host.setOnFirmwareChunkRequest([](uint64_t target_address,
                                              const Ieee802154NetworkHost::FirmwareUpdateIeee802154 &firmware_update,
                                              uint32_t offset, uint8_t *data, uint8_t size) {
  // Copy size bytes of the firmware, starting at offset, to data.
  memcpy(data, &firmware[offset], size);
  return Ieee802154NetworkHost::FirmwareChunkStatus::Available;
});
_ieee802154_host.setOnNodeFirmwareUpdateResult([](Ieee802154NetworkHost::NodeFirmwareUpdateResult result) {
  ESP_LOGI(TAG, "Firmware update of 0x%llx: %d", result.source_address, static_cast<int>(result.result));
});
_ieee802154_host.start();

Ieee802154NetworkHost::FirmwareUpdateIeee802154 firmware_update = {
    .size = firmware_size,
    .md5 = {}, // 32 lowercase hex characters, without trailing \0.
    .firmware_version = 2,
};
memcpy(firmware_update.md5, firmware_md5, sizeof(firmware_update.md5));
_ieee802154_host.setPendingFirmwareIeee802154(node_mac_address, firmware_update);
```

In 2.0.0, `FirmwareUpdate` and `setPendingFirmware()` were renamed to `FirmwareUpdateWifi` and `setPendingFirmwareWifi()`.

### Device information
Nodes with [ieee-802_15_4-network-node](https://github.com/Johboh/ieee-802_15_4-network-node#device-information) 2.1.0 or later tell the host about themselves: chip model and revision, flash and PSRAM size, largest firmware they can update to, how they update their firmware, ESP-IDF and library version, the hardware, and fields of the application. They send it after they found a host with discovery, after their firmware changed (an update, a rollback or a flash over USB), when the application's own fields change, and when asked with `requestDeviceInfo()`.

The host passes it to the callback set with `setOnNodeDeviceInfo()`, as tag-length-value fields. Read them with `DeviceInfoReader` from [ieee-802_15_4-network-shared](https://github.com/Johboh/ieee-802_15_4-network-shared). Unknown tags can be skipped, as new fields may be added. If the fields don't fit in one message, the node sends them in parts. Each part has whole fields, and is passed on as it arrives.

```cpp
_ieee802154_host.setOnNodeDeviceInfo([](Ieee802154NetworkHost::NodeDeviceInfo device_info) {
  Ieee802154NetworkShared::DeviceInfoReader reader(device_info.fields.data(), device_info.fields.size());
  Ieee802154NetworkShared::DeviceInfoField field;
  while (reader.next(field)) {
    uint32_t value = 0;
    if (field.tag == Ieee802154NetworkShared::DEVICE_INFO_TAG_FLASH_SIZE && field.toUint(value)) {
      ESP_LOGI(TAG, "Node 0x%llx has %" PRIu32 " KB flash", device_info.source_address, value / 1024);
    }
  }
});
```

### Examples
- [Using Arduino IDE/CLI](examples/arduino/host/host.ino)
- [Using ESP-IDF framework/PlatformIO](examples/espidf/host/main/main.cpp)

### Compatibility
- Currently, ESP32-C6 and ESP32-H2 are the only devices supporting 802.15.4, but more may be supported in the future.
- Requires at least ESP-IDF 5.1.0.
- Can be used as an Arduino library when using the Arduino IDE or the ESP-IDF framework with the Arduino core.
- Can be used as an ESP-IDF component when using the ESP-IDF framework.
- For PlatformIO, it can only be used with the ESP-IDF framework, as the PlatformIO Arduino version (4.4.7) is too old (end of life).

### License
Licensed under the GNU General Public License v3.0 or later
