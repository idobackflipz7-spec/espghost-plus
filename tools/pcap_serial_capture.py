#!/usr/bin/env python3
"""Capture ESPGhost-Plus serial PCAP stream to a .pcap file.

Usage:
  python3 tools/pcap_serial_capture.py --port /dev/ttyACM0 --bssid AA:BB:CC:DD:EE:FF --channel 6 --out capture.pcap --seconds 30 --packets 500

The ESP32 firmware command used:
  capture_serial <bssid> <ch> <max_packets> <max_seconds>

It prints markers:
  ---PCAP_STREAM_START---
  <raw pcap bytes>
  ---PCAP_STREAM_END---
  PCAP_DONE ...
"""
import argparse, sys, time

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--port', required=True)
    ap.add_argument('--baud', type=int, default=115200)
    ap.add_argument('--bssid', required=True, help='target BSSID or "target"')
    ap.add_argument('--channel', required=True, help='channel number or -')
    ap.add_argument('--packets', type=int, default=500)
    ap.add_argument('--seconds', type=int, default=30)
    ap.add_argument('--out', required=True)
    args = ap.parse_args()

    try:
        import serial  # pyserial
    except Exception:
        print('Install pyserial: pip install pyserial', file=sys.stderr)
        return 2

    start = b'---PCAP_STREAM_START---\n'
    end = b'\n---PCAP_STREAM_END---'

    with serial.Serial(args.port, args.baud, timeout=1) as ser:
        ser.reset_input_buffer()
        cmd = f'capture_serial {args.bssid} {args.channel} {args.packets} {args.seconds}\n'
        ser.write(cmd.encode())
        ser.flush()

        buf = b''
        t0 = time.time()
        while start not in buf:
            chunk = ser.read(4096)
            if chunk:
                buf += chunk
                if len(buf) > 65536: buf = buf[-65536:]
            if time.time() - t0 > 15:
                sys.stderr.write('Timed out waiting for PCAP_STREAM_START\n')
                sys.stderr.write(buf[-200:].decode(errors='ignore') + '\n')
                return 1
        data = buf.split(start, 1)[1]
        while end not in data:
            chunk = ser.read(4096)
            if not chunk:
                if time.time() - t0 > args.seconds + 20:
                    break
                continue
            data += chunk
        pcap, rest = (data.split(end, 1) + [b''])[:2]
        with open(args.out, 'wb') as f:
            f.write(pcap)
        tail = rest + ser.read(4096)
        sys.stdout.write(tail.decode(errors='ignore'))
        print(f'Wrote {args.out} ({len(pcap)} bytes)')
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
