"""A verify.py CHECKS-definíciójának statikus ellenőrzése (eszköz nélkül)."""
import re

import pytest

import verify

REQUIRED_KEYS = {"id", "device", "cmd", "expect", "attack"}


def test_checks_are_not_empty():
    assert verify.CHECKS


def test_check_ids_are_unique():
    ids = [check["id"] for check in verify.CHECKS]
    assert len(ids) == len(set(ids))


def test_check_required_keys():
    for check in verify.CHECKS:
        assert REQUIRED_KEYS <= set(check), check


def test_check_devices_are_in_inventory(inventory):
    for check in verify.CHECKS:
        assert check["device"] in inventory["devices"], check["id"]


def test_expect_patterns_are_valid():
    for check in verify.CHECKS:
        assert check["expect"], check["id"]
        for pattern, should_match in check["expect"]:
            assert isinstance(pattern, str), check["id"]
            assert isinstance(should_match, bool), check["id"]
            re.compile(pattern)
        for pattern, should_match in check.get("alt_expect", []):
            assert isinstance(pattern, str), check["id"]
            assert isinstance(should_match, bool), check["id"]
            re.compile(pattern)


def test_no_duplicate_ids_across_devices():
    pairs = [(check["device"], check["id"]) for check in verify.CHECKS]
    assert len(pairs) == len(set(pairs))


def test_check_count_matches_documentation():
    assert len(verify.CHECKS) == 30


SAMPLE_OUTPUTS = {
    "s1-portsec-status": (
        "Secure Port  MaxSecureAddr  CurrentAddr  SecurityViolation  Security Action\n"
        "                (Count)       (Count)       (Count)\n"
        "---------------------------------------------------------------------------\n"
        "    Fa0/1        2              0              0               Restrict\n"
        "    Fa0/3        1              0              0               Shutdown\n"
    ),
    "s2-portsec-status": (
        "Secure Port  MaxSecureAddr  CurrentAddr  SecurityViolation  Security Action\n"
        "                (Count)       (Count)       (Count)\n"
        "---------------------------------------------------------------------------\n"
        "    Fa0/1        2              0              0               Restrict\n"
    ),
    "s1-dhcp-trust-ports": (
        "Interface        Trusted    Rate limit (pps)\n"
        "---------        -------    ----------------\n"
        "FastEthernet0/1  no         unlimited\n"
        "FastEthernet0/3  no         5\n"
        "FastEthernet0/24 yes        unlimited\n"
        "GigabitEthernet0/1 yes       unlimited\n"
    ),
    "s1-dhcp-rate-limit": "FastEthernet0/3  no  5\n",
    "s1-ipsg-enabled": (
        "Interface  Filter-type  Filter-mode  IP-address  Mac-address  Vlan\n"
        "---------  -----------  -----------  ----------  -----------  ----\n"
        "Fa0/1      ip           active       172.16.10.11             10\n"
        "Fa0/3      ip           active       172.16.10.66             10\n"
    ),
    "s2-ipsg-enabled": (
        "Interface  Filter-type  Filter-mode  IP-address  Mac-address  Vlan\n"
        "---------  -----------  -----------  ----------  -----------  ----\n"
        "Fa0/1      ip           active       172.16.20.10             20\n"
    ),
    "s1-dai-vlan10": (
        " Vlan     Configuration    Operation   ACL Match\n"
        " ----     -------------    ---------   ---------\n"
        "   10     Enabled           Active      Deny\n"
    ),
    "s1-dai-trust": (
        " Interface        Trust State     Rate (pps)    Burst Interval\n"
        " -------------     -----------     ----------    --------------\n"
        " FastEthernet0/1   Untrusted               15                 1\n"
        " FastEthernet0/3   Untrusted               15                 1\n"
        " Fa0/24            Trusted               None               N/A\n"
        " Gi0/1             Trusted               None               N/A\n"
    ),
    "s1-dai-statistics": (
        "Vlan      Forwarded        Dropped     DHCP Drops      ACL Drops\n"
        "----      ---------        -------     ----------      ---------\n"
        "  10              0              0              0              0\n"
    ),
    "s1-lldp-access-off": (
        "FastEthernet0/1:\n"
        "   Tx State: Disabled\n"
        "   Rx State: Disabled\n"
    ),
    "s1-unused-ports-down": "\n".join(
        f"Fa0/{n}  disabled  a-1000  unknown  --" for n in range(4, 24)
    ),
    "s1-trunk-pruned": "Port        Vlans allowed on trunk\nFa0/24      10,20,99\n",
    "s2-source-binding": (
        "MacAddress       IpAddress       Lease(sec)  Type           VLAN  Interface\n"
        "---------------- --------------- ----------  -------------  ----  ---------\n"
        "aabb.ccdd.eeff   172.16.20.10    infinite    static         20    FastEthernet0/1\n"
    ),
}


def test_regexes_match_real_ios_samples():
    by_id = {check["id"]: check for check in verify.CHECKS}
    for check_id, output in SAMPLE_OUTPUTS.items():
        assert verify._failed_patterns(output, by_id[check_id]["expect"]) == [], check_id


def test_regexes_reject_wrong_values():
    by_id = {check["id"]: check for check in verify.CHECKS}
    # VTY: Telnet nem maradhat nyitva még akkor sem, ha SSH engedélyezett
    for check_id in ("s1-vty-ssh-only", "s2-vty-ssh-only"):
        assert verify._failed_patterns(
            "line vty 0 4\n transport input ssh telnet\n login local\n",
            by_id[check_id]["expect"],
        )
        assert verify._failed_patterns(
            "line vty 0 4\n transport input telnet ssh\n login local\n",
            by_id[check_id]["expect"],
        )
        assert verify._failed_patterns(
            "line vty 0 4\n transport input ssh\n login local\n",
            by_id[check_id]["expect"],
        ) == []
    # trust helyett untrusted
    assert verify._failed_patterns(
        "GigabitEthernet0/1 no unlimited\n",
        by_id["s1-dhcp-trust-ports"]["expect"],
    )
    # a támadó port nem lehet trusted még akkor sem, ha minden más rendben van
    trusted_attacker_port = (
        "FastEthernet0/1 no unlimited\n"
        "FastEthernet0/3 yes 5\n"
        "FastEthernet0/24 yes unlimited\n"
        "GigabitEthernet0/1 yes unlimited\n"
    )
    assert verify._failed_patterns(
        trusted_attacker_port, by_id["s1-dhcp-trust-ports"]["expect"],
    )
    assert verify._failed_patterns(
        trusted_attacker_port, by_id["s1-dhcp-rate-limit"]["expect"],
    )
    # rate limit 'unlimited' nem elfogadható
    assert verify._failed_patterns(
        "FastEthernet0/3 no unlimited\n",
        by_id["s1-dhcp-rate-limit"]["expect"],
    )
    # az IOS fejléce "Secure Port" (két szó) — az egybeírt alak nem elég
    assert verify._failed_patterns(
        "SecurePort  MaxSecureAddr  CurrentAddr\nFa0/1\nFa0/3\n",
        by_id["s1-portsec-status"]["expect"],
    )
    # DAI: a trust helyett untrusted nem elfogadható
    assert verify._failed_patterns(
        "Fa0/24 Untrusted\nGi0/1 Untrusted\n",
        by_id["s1-dai-trust"]["expect"],
    )
    # LLDP: engedélyezett Tx/Rx nem elfogadható
    assert verify._failed_patterns(
        "FastEthernet0/1:\n   Tx State: Enabled\n   Rx State: Enabled\n",
        by_id["s1-lldp-access-off"]["expect"],
    )
    # részleges IPSG (csak az egyik port) nem elfogadható
    partial_ipsg = (
        "Interface  Filter-type  Filter-mode\n"
        "Fa0/3      ip           active\n"
    )
    assert verify._failed_patterns(
        partial_ipsg, by_id["s1-ipsg-enabled"]["expect"],
    )
    # nem pruningolt natív VLAN-lista nem elfogadható
    assert verify._failed_patterns(
        "Fa0/24 1,10,20,99\n",
        by_id["s1-trunk-pruned"]["expect"],
    )


class _FakeConn:
    def __init__(self, outputs):
        self.outputs = iter(outputs)
        self.commands = []

    def send_command(self, command, **_kwargs):
        self.commands.append(command)
        return next(self.outputs)


def test_run_check_falls_back_on_invalid_input():
    check = {
        "id": "sticky",
        "cmd": "show port-security interface fa0/1",
        "expect": [(r"Sticky MAC Addresses\s*:\s*[1-9]", True)],
        "alt_cmd": "show running-config | include sticky",
        "alt_expect": [(r"switchport port-security mac-address sticky", True)],
    }
    conn = _FakeConn([
        "% Invalid input detected at '^' marker.",
        "switchport port-security mac-address sticky",
    ])
    passed, details, _output = verify.run_check(conn, check)
    assert passed is True
    assert details == "OK (alt)"
    assert conn.commands == [check["cmd"], check["alt_cmd"]]


def test_run_check_reports_missing_pattern():
    conn = _FakeConn(["Port Security : Disabled"])
    passed, details, _output = verify.run_check(conn, {
        "id": "x", "cmd": "show port-security", "expect": [(r"Enabled", True)],
    })
    assert passed is False
    assert "HIÁNYZIK" in details
