# espghost-plus (ESP32-C3)

Custom ESP-IDF firmware for **authorized WiFi security testing** on ESP32-C3. Includes **serial CLI** + **web UI** control.

## Features (v1)
- **Recon**: AP scan/hop, SSID/BSSID/channel/RSSI/auth list, target selection
- **Sniffer**: promiscuous capture with mgmt/data/eapol filters, PCAP output
- **Capture**: EAPOL/handshake/PMKID-oriented capture for a selected target, PCAP output
- **Active tests (gated/authorized use only)**: deauth/disassoc, beacon spam, probe spam. **Only use on networks/devices you own or have explicit written permission to test.**

## Capture output: stream first (recommended)
No SD card is needed. The device does **not** need to store large PCAPs in internal flash.
The promiscuous RX callback only copies frames into a RAM ring buffer; a dedicated
writer task drains it. Captures can be streamed live to a PC over **TCP** or **serial**,
so capture length is not limited by flash and the radio is never blocked by flash I/O.

### TCP PCAP streaming (best for large captures)
1. Connect your PC to the `espghost-plus` AP.
2. Run the tool (writes a normal `.pcap` locally, nothing stored on the ESP32):
```bash
python3 tools/pcap_tcp_capture.py --target --channel - --seconds 60 --out hl.pcap
python3 tools/pcap_tcp_capture.py --sniff --channel 6 --filter all --seconds 30 --out sniff.pcap
python3 tools/pcap_tcp_capture.py --bssid AA:BB:CC:DD:EE:FF --channel 11 --packets 1000 --out cap.pcap
```
TCP protocol (port `19000`): connect, send one ASCII line, then read a raw `.pcap` stream:
```text
capture <target|BSSID> <ch|-> <max_packets> <max_seconds>
sniff   <ch> <all|mgmt|data|eapol> <max_packets> <max_seconds>
```
`0` packet/second limits mean "no limit"; `-` channel means the selected target's channel.
Open the resulting file in Wireshark / `hcxpcapngtool`.

> Single radio note: promiscuous capture changes the radio channel. If you capture on a
> channel different from the control AP (default ch 1), the TCP control connection may drop.
> Capture on the AP's channel, or use serial streaming, for the most reliable long sessions.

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
