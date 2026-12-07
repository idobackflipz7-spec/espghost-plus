# espghost-plus (ESP32-C3)

Custom ESP-IDF firmware scaffold for **authorized WiFi security testing** on ESP32-C3. Includes both **serial CLI** and **web UI** control.

## Features (v1)
- **Recon**: AP scan/hop, RSSI/channel/auth/SSID/BSSID list
- **Sniffer**: promiscuous capture with mgmt/data/eapol filters, PCAP to SPIFFS
- **Capture**: EAPOL/handshake/PMKID-oriented capture for a target BSSID, PCAP export
- **Active tests (gated by explicit use)**: deauth/disassoc, beacon spam, probe spam. **Only use on networks/devices you own or have explicit written permission to test.**

## Build / Flash (ESP-IDF)
```bash
# install ESP-IDF 5.x and export env
. $IDF_PATH/export.sh
idf.py set-target esp32c3
idf.py build
idf.py -p /dev/ttyACM0 flash monitor
```

## Control
### Web
- Connect to WiFi AP: `espghost-plus` (open, local control)
- Open: `http://192.168.4.1/`

### Serial (USB JTAG/UART)
Commands:
- `status`
- `scan [ch|0=hop]` / `scan_stop` / `scan_results`
- `sniff <ch> [mgmt|data|eapol|all] [pcap]` / `sniff_stop`
- `capture <bssid> <ch> [pcap]` / `capture_stop`
- `active <deauth|disassoc|beacon|probe> <ch> [bssid] [dur]` / `active_stop`

## Notes / limits
- ESP32-C3 is single-radio 2.4GHz: APSTA control + promiscuous/active ops share the radio; channel changes affect both.
- PCAP is stored in SPIFFS (`storage` partition, 384KB). Download via web `/api/download?name=...`.
- EAPOL/PMKID detection is heuristic; validate with Wireshark/hcxpcapngtool.
- Active frame injection depends on IDF/driver behavior and local regulations. Use responsibly and legally.

## Next improvements
- Full SPIFFS file listing/delete endpoints
- Channel hopping during capture
- Better 802.11 parser (radiotap metadata, QoS/data offset correctness)
- BLE module (NimBLE advert scan/spam) for "more than espghost"
- Auth for web UI + AP WPA2 password
- OLED/buttons support
