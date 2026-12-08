# espghost-plus (ESP32-C3)

Custom ESP-IDF firmware for **authorized WiFi security testing** on ESP32-C3. Includes **serial CLI** + **web UI** control.

## Features (v1)
- **Recon**: AP scan/hop, SSID/BSSID/channel/RSSI/auth list, target selection
- **Sniffer**: promiscuous capture with mgmt/data/eapol filters, PCAP to SPIFFS
- **Capture**: EAPOL/handshake/PMKID-oriented capture for a selected target, PCAP export
- **Active tests (gated/authorized use only)**: deauth/disassoc, beacon spam, probe spam. **Only use on networks/devices you own or have explicit written permission to test.**

## Build / Flash (ESP-IDF)
```bash
. $IDF_PATH/export.sh
idf.py set-target esp32c3
idf.py build
idf.py -p /dev/ttyACM0 flash monitor
```

## Web UI (easiest)
1. Connect to WiFi AP: `espghost-plus`
2. Open `http://192.168.4.1/`
3. Press **Scan (hop)**, wait a few seconds, then tap a target in the list
4. Use **Capture EAPOL/PMKID**, **Sniff**, or **Start active** on the selected target

## Serial CLI
- `status`
- `scan [ch|0=hop]` / `scan_stop`
- `targets` (list) / `select <id|bssid>`
- `sniff <ch|target> [mgmt|data|eapol|all] [pcap|nopcap]` / `sniff_stop`
- `capture <target|bssid> [ch]` / `capture_stop` (saves to SPIFFS; limited)
- `capture_serial <target|bssid> <ch|-> <max_pkts> <max_sec>` (streams raw PCAP to serial; no SPIFFS)
- `active <deauth|disassoc|beacon|probe> <target|ch> [bssid] [dur]` / `active_stop`

## Serial PCAP streaming (no storage needed)
Use a PC serial capture while ESP32 captures on-channel:
```bash
pip install pyserial
python3 tools/pcap_serial_capture.py --port /dev/ttyACM0 --bssid AA:BB:CC:DD:EE:FF --channel 6 --out capture.pcap --seconds 30 --packets 500
```
Then open `capture.pcap` in Wireshark/hcxpcapngtool.

Example:
```text
scan 0
targets
select 2
capture target
status
```

## Notes / limits
- ESP32-C3 is single-radio 2.4GHz: APSTA control + promiscuous/active ops share the radio.
- PCAP stored in SPIFFS (`storage`, 384KB). Download from web UI.
- EAPOL/PMKID detection is heuristic; validate with Wireshark/hcxpcapngtool.
- Active frame injection depends on driver/regulatory behavior. Use responsibly and legally.
