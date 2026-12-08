# espghost-plus (ESP32-C3)

Custom ESP-IDF firmware for **authorized WiFi security testing** on ESP32-C3. Includes **serial CLI** + **web UI** control.

## Features (v1)
- **Recon**: AP scan/hop, SSID/BSSID/channel/RSSI/auth list, target selection
- **Sniffer**: promiscuous capture with mgmt/data/eapol filters, PCAP output
- **Capture**: EAPOL/handshake/PMKID-oriented capture for a selected target, PCAP output
- **Active tests (gated/authorized use only)**: deauth/disassoc, beacon spam, probe spam. **Only use on networks/devices you own or have explicit written permission to test.**

## Capture output modes (choose one)

The web UI has an **Output mode** checkbox per capture/sniff: **Save to device file**, **TCP stream**, or **Serial stream**.
- **Save to device file (SPIFFS)**: easiest, but limited (~256KB) and meant for small captures. Download from web UI.
- **TCP/Serial stream (recommended for real captures)**: the ESP32 does NOT store the pcap. It streams a live `.pcap` directly to your PC, so there is no storage limit and no flash writes that can stall WiFi. The RX callback only copies frames into a RAM buffer; a writer task drains it.

### How to use TCP stream (recommended, no USB needed)
1. Flash the firmware and power the ESP32-C3.
2. On your PC connect WiFi to `espghost-plus` (password `ghost1234`).
3. Open `http://192.168.4.1/`, press **Scan (hop)**, wait, tap a target to select it.
4. In the web UI tick **TCP stream** (it will show the exact command). The web UI only arms/selects the target; the PC command starts the actual stream.
5. On your PC run (replace bssid/channel with the ones shown):
```bash
python3 tools/pcap_tcp_capture.py --bssid AA:BB:CC:DD:EE:FF --channel 6 --seconds 60 --out capture.pcap
# or raw sniff:
python3 tools/pcap_tcp_capture.py --sniff --channel 6 --filter all --seconds 30 --out sniff.pcap
```
6. When it finishes you get a local `capture.pcap` — open in Wireshark / `hcxpcapngtool`.

Notes:
- Nothing is saved on the device in TCP/Serial mode.
- Single radio: capturing on a different channel than the control AP (default ch 1) can drop the web/TCP link. For best reliability capture on the AP channel, or use Serial mode.

### How to use Serial stream (most reliable, USB cable)
1. Plug the ESP32-C3 into your PC via USB.
2. Select target in the web UI (or know its BSSID/channel) and tick **Serial stream**.
3. Run on your PC (replace PORT):
```bash
python3 tools/pcap_serial_capture.py --port /dev/ttyACM0 --bssid AA:BB:CC:DD:EE:FF --channel 6 --seconds 60 --out capture.pcap
```
This uses the serial CLI capture stream (no SPIFFS).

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

Web/CLI captures still save to SPIFFS for convenience, but they are now **crash-safe** and
best-effort (capped, with a drop counter shown in `status`).

## Serial CLI
- `status`
- `scan [ch|0=hop]` / `scan_stop`
- `targets` (list) / `select <id|bssid>`
- `sniff <ch|target> [mgmt|data|eapol|all] [pcap|nopcap]` / `sniff_stop`
- `capture <target|bssid> [ch]` / `capture_stop` (saves to SPIFFS; capped, best-effort)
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
- All capture I/O runs in a writer task, never in the WiFi RX callback, so growing files no
  longer stall the radio / crash WiFi. Frames dropped under burst show up as `drops=` in `status`.
- On-device PCAP (SPIFFS `storage`, ~384KB) is best-effort and size-capped; use TCP/serial
  streaming for large captures.
- EAPOL/PMKID detection is heuristic; validate with Wireshark/hcxpcapngtool.
- Active frame injection depends on driver/regulatory behavior. Use responsibly and legally.
