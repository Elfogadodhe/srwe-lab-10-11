#!/usr/bin/env python3
"""verify.py — Automatizált védelem-ellenőrző a SRWE 10–11 laborhoz.

Összesen 30 ellenőrzés a 12 fázis védelmeire. A szkript csak leellenőrzi, hogy minden védelmi beállítás a helyén van-e,
és felsorolja, melyik ellenőrzés ment át (Pipa) és melyik nem (Hiba).

Használat:
    python verify.py inventory.yml               # ellenőrzés
    python verify.py inventory.yml --verbose     # nyers kimenetekkel
    python verify.py inventory.yml --json out.json
    python verify.py inventory.yml --only S1     # csak egy eszköz

Függőségek: pip install netmiko pyyaml
Kilépési kód: 0 ha minden (elérhető eszközön futtatott) ellenőrzés átment,
1 ha legalább egy megbukott (CI-barát).
"""

import argparse
import json
import re
import sys
from datetime import datetime

import yaml
from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException
from paramiko.ssh_exception import SSHException


def connect(params):
    try:
        return ConnectHandler(**params), None
    except (NetmikoTimeoutException, NetmikoAuthenticationException, SSHException) as e:
        return None, str(e)
# expect: (regex, kell_illeszkedni) lista
#   (pattern, True)  -> a kimenetben KELL szerepelnie
#   (pattern, False) -> a kimenetben NEM SZABAD szerepelnie
# alt_cmd / alt_expect: tartalék parancs, ha az elsődleges nem támogatott

CHECKS = [
    # ---------- 1-2. MAC flooding / MAC spoofing -> PORT SECURITY ----------
    {
        "id": "s1-portsec-status",
        "device": "S1",
        "cmd": "show port-security",
        "expect": [
            (r"Secure\s+Port\s+MaxSecureAddr\s+CurrentAddr", True),
            (r"Fa0/1", True),
            (r"Fa0/3", True),
        ],
        "attack": "1-2. MAC flooding / MAC spoofing",
    },
    {
        "id": "s1-portsec-attacker-shutdown",
        "device": "S1",
        "cmd": "show port-security interface fa0/3",
        "expect": [
            (r"Port Security\s*:\s*Enabled", True),
            (r"Violation Mode\s*:\s*Shutdown", True),
            (r"Maximum MAC Addresses\s*:\s*1", True),
        ],
        "attack": "1-2. MAC flooding / MAC spoofing",
    },
    {
        "id": "s1-portsec-sticky",
        "device": "S1",
        "cmd": "show port-security interface fa0/1",
        "expect": [
            (r"Port Security\s*:\s*Enabled", True),
            (r"Sticky MAC Addresses\s*:\s*[1-9]", True),
        ],
        # Forgalom nélkül a sticky számláló 0 — ilyenkor a running-config a bizonyíték.
        "alt_cmd": "show running-config | include sticky",
        "alt_expect": [(r"switchport port-security mac-address sticky", True)],
        "attack": "2. MAC spoofing",
    },
    {
        "id": "s2-portsec-status",
        "device": "S2",
        "cmd": "show port-security",
        "expect": [
            (r"Secure\s+Port\s+MaxSecureAddr\s+CurrentAddr", True),
            (r"Fa0/1", True),
        ],
        "attack": "1-2. MAC flooding / MAC spoofing",
    },
    # ---------- 3-4. DHCP starvation / spoofing -> DHCP SNOOPING ----------
    {
        "id": "s1-dhcp-snooping-enabled",
        "device": "S1",
        "cmd": "show ip dhcp snooping",
        "expect": [
            (r"Switch DHCP snooping is Enabled", True),
            (r"(?s)configured on following VLANs:\s*\n?\s*[\d,\-\s]*\b10\b", True),
        ],
        "attack": "3-4. DHCP starvation / spoofing",
    },
    {
        "id": "s1-dhcp-trust-ports",
        "device": "S1",
        "cmd": "show ip dhcp snooping",
        # A Trusted oszlop értéke 'yes'/'no', a interfésznév teljes alakban szerepel.
        "expect": [(r"GigabitEthernet0/1\s+yes", True),
                   (r"FastEthernet0/24\s+yes", True),
                   # Az access portok NEM lehetnek trusted — különben a rogue DHCP
                   # szerver átmegy a csoportosított ellenőrzésen (4. fázis).
                   (r"FastEthernet0/1\s+no", True),
                   (r"FastEthernet0/3\s+no", True)],
        "attack": "4. DHCP spoofing",
    },
    {
        "id": "s1-dhcp-rate-limit",
        "device": "S1",
        "cmd": "show ip dhcp snooping",
        # rate limit: számérték kell, 'unlimited' és trusted port nem elfogadható
        "expect": [(r"FastEthernet0/3\s+no\s+\d+", True)],
        "attack": "3. DHCP starvation",
    },
    {
        "id": "s2-dhcp-snooping",
        "device": "S2",
        "cmd": "show ip dhcp snooping",
        "expect": [
            (r"Switch DHCP snooping is Enabled", True),
            (r"FastEthernet0/24\s+yes", True),
        ],
        "attack": "3-4. DHCP starvation / spoofing",
    },
    # ---------- 5. ARP poisoning -> DAI ------------------------------------
    {
        "id": "s1-dai-vlan10",
        "device": "S1",
        "cmd": "show ip arp inspection vlan 10",
        "expect": [(r"^\s*10\s+Enabled\s+Active", True)],
        "attack": "5. ARP poisoning",
    },
    {
        "id": "s1-dai-trust",
        "device": "S1",
        "cmd": "show ip arp inspection interfaces",
        "expect": [(r"(?:FastEthernet|Fa)0/24\s+Trusted", True),
                   (r"(?:GigabitEthernet|Gi)0/1\s+Trusted", True)],
        "attack": "5. ARP poisoning",
    },
    {
        "id": "s1-dai-statistics",
        "device": "S1",
        "cmd": "show ip arp inspection statistics vlan 10",
        "expect": [(r"Vlan\s+Forwarded\s+Dropped", True), (r"Dropped", True)],
        "attack": "5. ARP poisoning",
    },
    # ---------- 6. STP manipuláció -> BPDU/ROOT GUARD ----------------------
    {
        "id": "s1-bpduguard",
        "device": "S1",
        # A 'PortFast BPDU Guard Default is disabled' sor miatt a summary
        # hamis pozitívot ad — a portonkénti config a megbízható forrás.
        "cmd": "show running-config | include bpduguard",
        "expect": [(r"spanning-tree bpduguard enable", True)],
        "attack": "6. STP manipuláció",
    },
    {
        "id": "s1-root-primary",
        "device": "S1",
        "cmd": "show spanning-tree vlan 10 root",
        "expect": [(r"This bridge is the root", True)],
        "alt_cmd": "show spanning-tree vlan 10",
        "alt_expect": [(r"This bridge is the root", True)],
        "attack": "6. STP manipuláció",
    },
    # ---------- 7. VLAN hopping (DTP) --------------------------------------
    {
        "id": "s1-no-dtp-access",
        "device": "S1",
        "cmd": "show interfaces fa0/3 switchport",
        "expect": [
            (r"Operational Mode:\s*static access", True),
            (r"Negotiation of Trunking:\s*Off", True),
        ],
        "attack": "7. VLAN hopping (DTP)",
    },
    {
        "id": "s1-unused-ports-down",
        "device": "S1",
        # IOS `include` regex-e nem minden builden támogatja a (4|5|6|7)
        # csoportot — a 'disabled' szűrés platformfüggetlen. S1-en 20 port
        # (Fa0/4-23) lezárása a elvárt, egy-két véletlen sor nem elég.
        "cmd": "show interfaces status | include disabled",
        "expect": [(r"(?s)(?:[^\n]*disabled[^\n]*\n){19,}[^\n]*disabled", True)],
        "attack": "7. VLAN hopping (DTP)",
    },
    # ---------- 8. CDP felderítés + Telnet -> HARDENING ---------------------
    {
        "id": "s1-cdp-off",
        "device": "S1",
        "cmd": "show cdp",
        "expect": [(r"CDP is not enabled", True)],
        "attack": "8. CDP felderítés",
    },
    {
        "id": "s1-ssh2-only",
        "device": "S1",
        "cmd": "show ip ssh",
        "expect": [(r"version 2", True), (r"version 1", False)],
        "attack": "8. Telnet / gyenge elérés",
    },
    {
        "id": "s1-vty-ssh-only",
        "device": "S1",
        "cmd": "show running-config | section line vty",
        "expect": [
            (r"transport input ssh", True),
            (r"transport input .*telnet", False),
        ],
        "attack": "8. Telnet / gyenge elérés",
    },
    {
        "id": "s2-cdp-off",
        "device": "S2",
        "cmd": "show cdp",
        "expect": [(r"CDP is not enabled", True)],
        "attack": "8. CDP felderítés",
    },
    {
        "id": "s2-vty-ssh-only",
        "device": "S2",
        "cmd": "show running-config | section line vty",
        "expect": [
            (r"transport input ssh", True),
            (r"transport input .*telnet", False),
        ],
        "attack": "8. Telnet / gyenge elérés",
    },
    # ---------- 9. Double-tagging -> NATÍV VLAN HARDENING ------------------
    {
        "id": "s1-native-vlan-not-default",
        "device": "S1",
        "cmd": "show interfaces trunk",
        "expect": [(r"Fa0/24\s+\S+\s+\S+\s+\S+\s+999\b", True)],
        "attack": "9. 802.1Q double-tagging",
    },
    {
        "id": "s1-trunk-pruned",
        "device": "S1",
        "cmd": "show interfaces trunk",
        # A nem pruningolt '1,10,20,99' nem elfogadható: pontosan a 10,20,99 lista kell.
        "expect": [(r"(?m)^\s*Fa0/24\s+(?<![\d,])10,20,99(?![\d,])\s*$", True)],
        "attack": "9. 802.1Q double-tagging",
    },
    # ---------- 10. IP spoofing -> IP SOURCE GUARD --------------------------
    {
        "id": "s1-ipsg-enabled",
        "device": "S1",
        "cmd": "show ip verify source",
        "expect": [
            (r"Interface\s+Filter-type\s+Filter-mode", True),
            # Az IOS a show ip verify source-ban gyakran rövidít (Fa0/1).
            # Mindkét védett portnak aktívnak kell lennie — egyik sem hiányozhat.
            (r"(?:FastEthernet|Fa)0/1\s+ip\s+active", True),
            (r"(?:FastEthernet|Fa)0/3\s+ip\s+active", True),
        ],
        "attack": "10. IP spoofing",
    },
    {
        "id": "s1-source-binding",
        "device": "S1",
        "cmd": "show ip source binding",
        "expect": [(r"dhcp-snooping\s+10\s+FastEthernet0/1", True)],
        "attack": "10. IP spoofing",
    },
    # ---------- 11. LLDP felderítés -----------------------------------------
    {
        "id": "s1-lldp-access-off",
        "device": "S1",
        "cmd": "show lldp interface FastEthernet0/1",
        "expect": [(r"Tx\s+State:\s*disabled", True),
                   (r"Rx\s+State:\s*disabled", True)],
        "alt_cmd": "show lldp",
        "alt_expect": [(r"LLDP is not enabled", True)],
        "attack": "11. LLDP felderítés",
    },
    # ---------- 12. ICMP redirect MITM --------------------------------------
    {
        "id": "r1-no-redirects",
        "device": "R1",
        "cmd": "show ip interface GigabitEthernet0/1.10 | include redirects",
        "expect": [(r"ICMP redirects are never sent", True)],
        "attack": "12. ICMP-redirect gateway MITM",
    },
    {
        "id": "r1-no-redirects-vlan20",
        "device": "R1",
        "cmd": "show ip interface GigabitEthernet0/1.20 | include redirects",
        "expect": [(r"ICMP redirects are never sent", True)],
        "attack": "12. ICMP-redirect gateway MITM",
    },
    {
        "id": "r1-no-redirects-vlan99",
        "device": "R1",
        "cmd": "show ip interface GigabitEthernet0/1.99 | include redirects",
        "expect": [(r"ICMP redirects are never sent", True)],
        "attack": "12. ICMP-redirect gateway MITM",
    },
    # ---------- 10. IP spoofing -> S2 IPSG (statikus binding PC-W-nek) --------
    {
        "id": "s2-ipsg-enabled",
        "device": "S2",
        "cmd": "show ip verify source",
        "expect": [
            (r"Interface\s+Filter-type\s+Filter-mode", True),
            (r"(?:FastEthernet|Fa)0/1\s+ip\s+active", True),
        ],
        "attack": "10. IP spoofing",
    },
    {
        "id": "s2-source-binding",
        "device": "S2",
        "cmd": "show ip source binding",
        # A PC-W statikus IP-je statikus bindinggal van engedélyezve a Fa0/1-en.
        "expect": [(r"172\.16\.20\.10\s+\S+\s+static\s+20\s+FastEthernet0/1", True)],
        "attack": "10. IP spoofing",
    },
]

# ============================================================================
# MOTOR
# ============================================================================


def _failed_patterns(output: str, expects) -> list:
    failed = []
    for pattern, should_match in expects:
        found = re.search(pattern, output, re.MULTILINE | re.IGNORECASE)
        if should_match and not found:
            failed.append(f"HIÁNYZIK: '{pattern}'")
        if not should_match and found:
            failed.append(f"TILTOTT MINTA: '{pattern}'")
    return failed


def run_check(conn, check):
    """Egy ellenőrzés futtatása. Visszatér: (passed, details, output)

    A tartalék parancs (alt_cmd) nem csak parancshibánál/üres kimenetnél lép
    működésbe: az IOS gyakran nem támogatott parancsra is ad egy szöveges
    '% Invalid input detected' kimenetet — ilyenkor a fallback-et kell használni.
    """
    output = ""
    try:
        output = conn.send_command(check["cmd"], read_timeout=20)
    except Exception as e:
        if not check.get("alt_cmd"):
            return False, f"parancshiba: {e}", output
        try:
            output = conn.send_command(check["alt_cmd"], read_timeout=20)
        except Exception:
            return False, f"parancshiba: {e}", output
        failed = _failed_patterns(output, check.get("alt_expect", []))
        return (not failed), (" | ".join(failed) if failed else "OK (alt)"), output

    failed = _failed_patterns(output, check.get("expect", []))
    if failed and check.get("alt_cmd"):
        try:
            alt_output = conn.send_command(check["alt_cmd"], read_timeout=20)
            alt_failed = _failed_patterns(alt_output, check.get("alt_expect", []))
            if not alt_failed:
                return True, "OK (alt)", alt_output
        except Exception:
            pass

    return (not failed), (" | ".join(failed) if failed else "OK"), output


def _ensure_utf8_stdout():
    """Magyar kiírások Windows konzolon is UTF-8-asak legyenek."""
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure:
        try:
            reconfigure(encoding="utf-8")
        except (ValueError, OSError):
            pass


def main():
    _ensure_utf8_stdout()
    ap = argparse.ArgumentParser(description="SRWE labor védelem-ellenőrző")
    ap.add_argument("inventory", help="inventory.yml útvonala")
    ap.add_argument("--verbose", "-v", action="store_true", help="nyers kimenetek")
    ap.add_argument("--json", metavar="FILE", help="eredmény JSON fájlba")
    ap.add_argument("--only", metavar="ESZKÖZ", help="csak egy eszköz ellenőrzése")
    args = ap.parse_args()

    with open(args.inventory, encoding="utf-8") as f:
        inventory = yaml.safe_load(f)

    devices = inventory["devices"]
    print("=" * 78)
    print(" SRWE 10-11 LABOR — AUTOMATIZÁLT VÉDELEM-ELLENŐRZÉS")
    print(
        f" Időpont: {datetime.now().strftime('%Y-%m-%d %H:%M')}"
        f" | Ellenőrzések száma: {len(CHECKS)}"
    )
    print("=" * 78)

    conns = {}
    for name, params in devices.items():
        if args.only and name != args.only:
            continue
        conn, err = connect(params)
        if conn:
            conns[name] = conn
            print(f"[+] {name}: kapcsolat OK ({params['host']})")
        else:
            print(f"[!] {name}: NEM ELÉRHETŐ — {err}")

    results = []
    print("-" * 78)
    print(f"{'ID':<38}{'Eredmény':<8} Részletek")
    print("-" * 78)

    for check in CHECKS:
        dev = check["device"]
        if dev not in conns:
            print(f"{check['id']:<38}{'SKIP':<8} eszköz nem elérhető")
            results.append({**check, "passed": None, "details": "eszköz nem elérhető"})
            continue
        passed, details, output = run_check(conns[dev], check)
        print(f"{check['id']:<38}{'Pipa' if passed else 'Hiba':<8} {details}")
        if args.verbose:
            print(f"--- {check['cmd']} ---\n{output}\n")
        results.append({**check, "passed": passed, "details": details})

    for conn in conns.values():
        conn.disconnect()

    # ------------------------------ ÖSSZESÍTÉS ------------------------------
    total = len([r for r in results if r["passed"] is not None])
    ok_cnt = len([r for r in results if r["passed"] is True])
    fail_cnt = len([r for r in results if r["passed"] is False])
    skip_cnt = len([r for r in results if r["passed"] is None])
    if total == 0:
        print(" Eredmény: egyik eszköz sem érhető el — az ellenőrzés NEM érvényes.")
        print("=" * 78)
        sys.exit(1)
    print("-" * 78)
    print(
        f" Átment ellenőrzések: {ok_cnt} / {total}"
        f"   (Hiba: {fail_cnt}, Kihagyva: {skip_cnt})"
    )
    if fail_cnt == 0 and total > 0:
        print(" Eredmény: MINDEN ellenőrzött védelem a helyén van.")
    elif fail_cnt > 0:
        print(" Eredmény: van hiányzó/hibás védelmi beállítás — lásd a 'Hiba' sorokat.")
    print("=" * 78)

    print("\n Támadásonkénti fedettség:")
    by_attack = {}
    for r in results:
        by_attack.setdefault(r["attack"], []).append(r)
    for attack, checks in sorted(by_attack.items()):
        ok = sum(1 for c in checks if c["passed"] is True)
        print(f"   {attack:<48} {ok}/{len(checks)}")
        for c in checks:
            if c["passed"] is not True:
                print(f"     -> [!] {c['id']}: {c['details']}")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "timestamp": datetime.now().isoformat(),
                    "summary": {
                        "checks_total": total,
                        "passed": ok_cnt,
                        "failed": fail_cnt,
                        "skipped": skip_cnt,
                    },
                    "results": [
                        {
                            "id": r["id"],
                            "device": r["device"],
                            "cmd": r["cmd"],
                            "attack": r["attack"],
                            "passed": r["passed"],
                            "details": r["details"],
                        }
                        for r in results
                    ],
                },
                f,
                indent=2,
                ensure_ascii=False,
            )
        print(f"\n[+] JSON mentve: {args.json}")

    sys.exit(0 if (fail_cnt == 0 and total > 0) else 1)


if __name__ == "__main__":
    main()
