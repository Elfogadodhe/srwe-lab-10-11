#!/usr/bin/env python3
"""DTP-keretek figyelése: ha a port 'dynamic' módban van, trunkolható.

Futtatás: sudo python vlan_hop_recon.py eth0
"""
import sys
from scapy.all import sniff, Ether, SNAP, Dot1Q

def show(pkt):
    # DTP: 802.2 LLC/SNAP, Cisco OUI, PID 0x2004 (dst 01:00:0c:cc:cc:cc)
    if pkt.haslayer(SNAP) and pkt[SNAP].code == 0x2004:
        print("[!] DTP-keret látva — a port valószínűleg dynamic módban van!")
        print(pkt.summary())
    elif pkt.haslayer(Dot1Q) or (Ether in pkt and pkt[Ether].type == 0x8100):
        print("[!] Tagged 802.1Q-forgalom érkezik az access porton:")
        print(pkt.summary())

def main():
    iface = sys.argv[1] if len(sys.argv) > 1 else "eth0"
    print(f"[*] DTP- és 802.1Q-megfigyelés a(z) {iface}-n...")
    sniff(iface=iface, prn=show, store=0,
          filter="ether dst 01:00:0c:cc:cc:cc or ether proto 0x8100")

if __name__ == "__main__":
    main()
