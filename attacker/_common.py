#!/usr/bin/env python3
"""Közös, platformfüggetlen segédfüggvények a támadószkriptekhez.

Nem önálló támadószkript: az attacker/*.py modulok importálják.
Futtatás: nem kell közvetlenül indítani; az interfészt minden szkript maga választja.
"""
import os
import sys

from scapy.all import conf, get_if_addr, get_if_hwaddr, get_if_list, getmacbyip, sniff

LOOPBACK_NAMES = {"lo", "lo0", "loopback"}


def ensure_utf8_stdout():
    """Magyar kiírások Windows konzolon is UTF-8-asak legyenek."""
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure:
        try:
            reconfigure(encoding="utf-8")
        except (ValueError, OSError):
            pass


def ensure_privileges():
    """Figyelmeztet, ha nincs raw sockethez elég jog (root / Adminisztrátor)."""
    if os.name == "nt":
        try:
            import ctypes

            privileged = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            privileged = True  # nem tudjuk megállapítani: hagyjuk a scapy-t hibázni
    else:
        privileged = hasattr(os, "geteuid") and os.geteuid() == 0
    if not privileged:
        print(
            "[!] Figyelem: a scapy raw socketet használ — root (Linux/macOS) vagy "
            "rendszergazda (Windows) jog szükséges lehet.",
            file=sys.stderr,
        )


def pick_iface(arg=None):
    """Interfész választása: argv > első nem-loopback > scapy alapértelmezett.

    Így a szkriptek nem függenek a Linuxos 'eth0' névtől: macOS-en 'en0',
    Windowson 'Ethernet' (vagy a Npcap által megjelenített név) is működik.
    """
    if arg:
        return arg
    for name in get_if_list():
        lowered = name.lower()
        if lowered in LOOPBACK_NAMES or "loopback" in lowered:
            continue
        return name
    fallback = getattr(conf, "iface", None)
    return str(fallback) if fallback else "eth0"


def mac_of(iface):
    """Az interfész MAC-címe Linuxon, macOS-en és Windowson egyaránt."""
    return get_if_hwaddr(iface)


def ip_of(iface):
    """Az interfész IPv4 címe Linuxon, macOS-en és Windowson egyaránt."""
    return get_if_addr(iface)


def gateway_mac(ip):
    """Gateway MAC ARP-feloldása; None, ha nem sikerült."""
    return getmacbyip(ip)


def sniff_forever(*args, **kwargs):
    """Végtelen sniff 1 mp-es ciklusokban: Ctrl+C Windowson is megbízhatóan működik."""
    kwargs.setdefault("store", 0)
    kwargs.setdefault("timeout", 1)
    while True:
        sniff(*args, **kwargs)


def sniff_for(duration, *args, **kwargs):
    """Korlátos ideig tartó, mégis 1 mp-es ciklusokból álló sniff.

    A sima sniff(timeout=N) Windowson kevésbé megbízhatóan szakítható Ctrl+C-vel;
    ez a változat megtartja az időkorlátot és a platformfüggetlen megszakítást.
    """
    import time

    kwargs.setdefault("store", 0)
    kwargs.setdefault("timeout", 1)
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        sniff(*args, **kwargs)
