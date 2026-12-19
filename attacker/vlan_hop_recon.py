#!/usr/bin/env python3
r"""DTP-keretek figyelése: a DTP jelenléte azt jelenti, hogy az egyeztetés be van kapcsolva.
A baseline Fa0/3 'static access' módja miatt DTP-t küldhet, de trunkká nem egyeztethető.

Futtatás (Linux/macOS): sudo python attacker/vlan_hop_recon.py eth0
Futtatás (Windows): emelt PowerShellben
  & .\.venv\Scripts\python.exe attacker\vlan_hop_recon.py "Ethernet"

Az interfész opcionális: megadás nélkül az első nem-loopback interfészt használja.
"""
import sys
from scapy.all import sniff, Ether, SNAP, Dot1Q

from _common import pick_iface, sniff_forever, ensure_utf8_stdout, ensure_privileges

def show(pkt):
    # DTP: 802.2 LLC/SNAP, Cisco OUI, PID 0x2004 (dst 01:00:0c:cc:cc:cc)
    if pkt.haslayer(SNAP) and pkt[SNAP].code == 0x2004:
        print("[!] DTP-keret látva — a DTP egyeztetés be van kapcsolva "
              "(a port jelenleg static access, ezért nem trunkolható)!")
        print(pkt.summary())
    elif pkt.haslayer(Dot1Q) or (Ether in pkt and pkt[Ether].type == 0x8100):
        print("[!] Tagged 802.1Q-forgalom érkezik az access porton:")
        print(pkt.summary())

def main():
    ensure_utf8_stdout()
    ensure_privileges()
    iface = pick_iface(sys.argv[1] if len(sys.argv) > 1 else None)
    print(f"[*] DTP- és 802.1Q-megfigyelés a(z) {iface}-n, Ctrl+C a leállításhoz...")
    sniff_forever(iface=iface, prn=show,
                  filter="ether dst 01:00:0c:cc:cc:cc or ether proto 0x8100")

if __name__ == "__main__":
    main()
