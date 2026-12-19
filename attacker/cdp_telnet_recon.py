#!/usr/bin/env python3
r"""CDP-üzenetek passzív lehallgatása (platform, port, IOS-verzió) + Telnet-próba.

Futtatás (Linux/macOS): sudo python attacker/cdp_telnet_recon.py eth0 10.0.99.1
Futtatás (Windows): emelt PowerShellben
  & .\.venv\Scripts\python.exe attacker\cdp_telnet_recon.py "Ethernet" 10.0.99.1
"""
import socket, sys
from scapy.all import Ether, SNAP
from scapy.contrib.cdp import (CDPMsgDeviceID, CDPMsgPlatform,
                               CDPMsgPortID, CDPMsgSoftwareVersion)

from _common import pick_iface, ensure_utf8_stdout, ensure_privileges, sniff_for

def is_cdp(pkt):
    # CDP: 802.2 LLC/SNAP, Cisco OUI, PID 0x2000 (dst 01:00:0c:cc:cc:cc)
    return pkt.haslayer(SNAP) and pkt[SNAP].code == 0x2000

def _text(value):
    """CDP ASCII-TLV-k szöveges megjelenítése."""
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def parse_cdp(pkt):
    eth = pkt[Ether]
    print(f"[+] CDP-keret: {eth.src} -> {eth.dst}, {len(pkt)} bájt")
    for label, layer, field in (
        ("Eszköz", CDPMsgDeviceID, "val"),
        ("Platform", CDPMsgPlatform, "val"),
        ("IOS verzió", CDPMsgSoftwareVersion, "val"),
        ("Port", CDPMsgPortID, "iface"),
    ):
        tlv = pkt.getlayer(layer)
        if tlv is not None:
            print(f"    {label}: {_text(getattr(tlv, field))}")

def telnet_probe(ip):
    print(f"[*] Telnet-próba: {ip}:23 ...")
    try:
        s = socket.create_connection((ip, 23), timeout=3)
    except (socket.timeout, ConnectionRefusedError, OSError):
        print("[+] Telnet zárva/elutasítva — jó.")
        return
    # A kapcsolat felépülése önmagában NYITOTT portot jelent — a banner
    # hiánya vagy késése nem állítható zárt portként (8. fázis).
    with s:
        print(f"[!] NYITOTT TELNET: {ip}:23 kapcsolódott")
        try:
            banner = s.recv(100)
            if banner:
                print(f"    Banner: {banner!r}")
        except (socket.timeout, OSError):
            print("    (banner nem érkezett — a port így is nyitott)")

def main():
    ensure_utf8_stdout()
    ensure_privileges()
    iface = pick_iface(sys.argv[1] if len(sys.argv) > 1 else None)
    mgmt_ip = sys.argv[2] if len(sys.argv) > 2 else None
    if mgmt_ip:
        telnet_probe(mgmt_ip)
    print(f"[*] CDP-figyelés a(z) {iface}-n (30 mp)...")
    sniff_for(30, iface=iface, lfilter=is_cdp, prn=parse_cdp)

if __name__ == "__main__":
    main()
