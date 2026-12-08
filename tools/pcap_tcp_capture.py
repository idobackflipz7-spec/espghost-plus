#!/usr/bin/env python3
"""Capture a live PCAP stream over TCP from espghost-plus.

Connect to the device AP (espghost-plus) first, then run this on your PC.

Examples:
  # EAPOL/handshake capture of a selected target for 60s / up to 1000 packets
  python3 tools/pcap_tcp_capture.py --target --channel - --seconds 60 --packets 1000 --out hs.pcap

  # Raw sniff of channel 6, all frames, 30s
  python3 tools/pcap_tcp_capture.py --sniff --channel 6 --filter all --seconds 30 --out sniff.pcap

  # Specific BSSID on channel 11
  python3 tools/pcap_tcp_capture.py --bssid AA:BB:CC:DD:EE:FF --channel 11 --seconds 30 --out cap.pcap

Nothing is stored on the ESP32; the whole capture streams straight to this file,
so there is no SPIFFS size limit and no flash writes that can stall the radio.
"""
import argparse, socket, sys, time

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--host', default='192.168.4.1')
    ap.add_argument('--port', type=int, default=19000)
    ap.add_argument('--bssid', help='target BSSID, or use --target')
    ap.add_argument('--target', action='store_true', help='use the target selected on the device')
    ap.add_argument('--sniff', action='store_true', help='raw sniff mode instead of EAPOL capture')
    ap.add_argument('--channel', default='-', help="channel number or '-' for target's channel")
    ap.add_argument('--filter', default='all', choices=['all', 'mgmt', 'data', 'eapol'])
    ap.add_argument('--packets', type=int, default=0, help='max packets (0 = no limit)')
    ap.add_argument('--seconds', type=int, default=30, help='max seconds (0 = no limit)')
    ap.add_argument('--out', required=True)
    args = ap.parse_args()

    if args.sniff:
        cmd = f'sniff {args.channel} {args.filter} {args.packets} {args.seconds}\n'
    else:
        who = 'target' if args.target else (args.bssid or 'target')
        cmd = f'capture {who} {args.channel} {args.packets} {args.seconds}\n'

    pcaps_magic = {b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4'}

    try:
        s = socket.create_connection((args.host, args.port), timeout=10)
    except OSError as e:
        print(f'connect failed: {e}', file=sys.stderr)
        return 1

    s.settimeout(10)
    s.sendall(cmd.encode())

    first = b''
    while len(first) < 4:
        chunk = s.recv(4 - len(first))
        if not chunk:
            break
        first += chunk

    if first.startswith(b'ERR '):
        # device rejected the request; read the rest of the line
        line = first
        while b'\n' not in line:
            chunk = s.recv(128)
            if not chunk:
                break
            line += chunk
        print(line.decode(errors='ignore').strip(), file=sys.stderr)
        s.close()
        return 2

    if first[:4] not in pcaps_magic and len(first) >= 4:
        print(f'unexpected stream header: {first!r}', file=sys.stderr)
        # still dump for inspection
    total = 0
    with open(args.out, 'wb') as f:
        if first:
            f.write(first)
            total += len(first)
        s.settimeout(args.seconds + 15 if args.seconds > 0 else None)
        try:
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                f.write(chunk)
                total += len(chunk)
        except socket.timeout:
            pass
    s.close()
    print(f'Wrote {args.out} ({total} bytes)')
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
