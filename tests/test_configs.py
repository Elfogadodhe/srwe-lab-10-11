"""A YAML konfigurációk szerkezeti és konzisztencia-ellenőrzése."""
import re

import push_config as pc

# Egy eszköz-CONFIG-hoz tartozó összes parancs (global/dhcp_pool/interfészek).
def _commands(cfg: dict):
    out = []
    for section in ("global", "dhcp_pool"):
        out += list(cfg.get(section, []))
    for cmds in cfg.get("interfaces", {}).values():
        out += list(cmds)
    return out


def _declared_vlans(baseline: dict, mitigations: dict):
    declared = {dev: set() for dev in baseline}
    for dev, cfg in baseline.items():
        for cmd in _commands(cfg):
            m = re.match(r"^vlan (\d+)$", cmd)
            if m:
                declared[dev].add(int(m.group(1)))
    for section in mitigations.values():
        for dev, cfg in section.items():
            declared.setdefault(dev, set())
            for cmd in _commands(cfg):
                m = re.match(r"^vlan (\d+)$", cmd)
                if m:
                    declared[dev].add(int(m.group(1)))
    return declared


def _vlan_uses(baseline: dict, mitigations: dict):
    uses = {}
    cfgs = list(baseline.items())
    for section in mitigations.values():
        cfgs += list(section.items())
    for dev, cfg in cfgs:
        for cmd in _commands(cfg):
            for pattern, _label in (
                (r"switchport access vlan (\d+)", "access"),
                (r"switchport trunk native vlan (\d+)", "native"),
                (r"ip dhcp snooping vlan (\d+)", "snooping"),
                (r"ip arp inspection vlan (\d+)", "dai"),
            ):
                m = re.search(pattern, cmd)
                if m:
                    uses.setdefault(dev, set()).add(int(m.group(1)))
            m = re.search(r"switchport trunk allowed vlan ([\d,]+)", cmd)
            if m:
                for value in m.group(1).split(","):
                    uses.setdefault(dev, set()).add(int(value))
    return uses


def test_inventory_has_the_three_devices(inventory):
    assert set(inventory["devices"]) == {"S1", "S2", "R1"}


def test_baseline_devices_are_in_inventory(baseline, inventory):
    assert set(baseline) <= set(inventory["devices"])


def test_mitigation_devices_are_in_inventory(mitigations, inventory):
    for section_name, section in mitigations.items():
        assert set(section) <= set(inventory["devices"]), section_name


def test_mitigations_are_sections_of_devices(mitigations):
    for section_name, section in mitigations.items():
        assert isinstance(section, dict) and section, section_name
        for device_name, cfg in section.items():
            assert pc.is_device_cfg(cfg), f"{section_name}/{device_name}"


def test_every_device_config_uses_known_keys(baseline):
    for device_name, cfg in baseline.items():
        assert pc.is_device_cfg(cfg), device_name
        assert set(cfg) <= pc.CONFIG_KEYS, device_name


def test_interface_keys_parse(baseline, mitigations):
    cfgs = list(baseline.values())
    for section in mitigations.values():
        cfgs += list(section.values())
    for cfg in cfgs:
        for key in cfg.get("interfaces", {}):
            enter, target = pc.parse_interface_key(key)
            assert enter in {"interface", "interface range"}
            assert target and not target.startswith("range ")


def test_s1_declared_vlans_cover_all_uses(baseline, mitigations):
    declared = _declared_vlans(baseline, mitigations)
    uses = _vlan_uses(baseline, mitigations)
    missing = uses.get("S1", set()) - declared.get("S1", set())
    assert not missing, f"S1 nem deklarálja ezeket a VLAN-okat: {sorted(missing)}"


def test_s2_declared_vlans_cover_all_uses(baseline, mitigations):
    declared = _declared_vlans(baseline, mitigations)
    uses = _vlan_uses(baseline, mitigations)
    missing = uses.get("S2", set()) - declared.get("S2", set())
    assert not missing, f"S2 nem deklarálja ezeket a VLAN-okat: {sorted(missing)}"


def test_s1_router_uplink_is_trunk_in_baseline(baseline):
    interfaces = baseline["S1"]["interfaces"]
    assert "GigabitEthernet0/1" in interfaces
    assert "switchport mode trunk" in interfaces["GigabitEthernet0/1"]


# A mitigation-parancs -> reset-parancs párosítás. A teljes kikapcsolás
# facilitja, hogy a fázisok egymásra ne hatsanak; a config-értékeket
# visszaállító sorok (pl. 'switchport access vlan 1') nem tartoznak ide.
RESET_PAIRS = {
    "ip verify source": "no ip verify source",
    "ip source binding": "no ip source binding",
    "ip dhcp snooping trust": "no ip dhcp snooping trust",
    "ip arp inspection trust": "no ip arp inspection trust",
    "ip dhcp snooping": "no ip dhcp snooping",
    "ip arp inspection vlan": "no ip arp inspection vlan",
    "spanning-tree vlan": "no spanning-tree vlan",
    "spanning-tree bpduguard enable": "no spanning-tree bpduguard enable",
    "spanning-tree guard root": "no spanning-tree guard root",
    "switchport port-security": "no switchport port-security",
    "switchport nonegotiate": "no switchport nonegotiate",
    "no cdp run": "cdp run",
    "no ip http server": "ip http server",
    "no ip redirects": "ip redirects",
    "no lldp transmit": "lldp transmit",
    "no lldp receive": "lldp receive",
    "transport input ssh": "transport input telnet ssh",
    "service password-encryption": "no service password-encryption",
    "ip ssh version 2": "no ip ssh version 2",
    "password conpass": "no password",
}


def test_reset_devices_and_structure(reset, inventory):
    assert set(reset) == set(inventory["devices"])
    for device_name, cfg in reset.items():
        assert pc.is_device_cfg(cfg), device_name
        assert set(cfg) <= pc.CONFIG_KEYS, device_name


def test_reset_negates_all_security_mitigations(mitigations, reset):
    missing = []
    for section_name, section in mitigations.items():
        for device_name, cfg in section.items():
            reset_cmds = _commands(reset[device_name])
            for cmd in _commands(cfg):
                for mitigation, expected in RESET_PAIRS.items():
                    if cmd.strip().startswith(mitigation):
                        if not any(c.strip().startswith(expected) for c in reset_cmds):
                            missing.append(
                                f"{section_name}/{device_name}: {cmd!r} -> {expected!r}"
                            )
                        break
    assert not missing, "A reset nem szimmetrikus:\n" + "\n".join(missing)


def test_reset_clears_dynamic_tables(reset):
    for device_name in ("S1", "S2"):
        post = reset[device_name].get("post", [])
        assert any("clear mac address-table" in cmd for cmd in post), device_name
        assert any("clear ip dhcp snooping binding" in cmd for cmd in post), device_name
        assert any("clear ip arp inspection" in cmd for cmd in post), device_name


def test_reset_reverts_phase8_console_hardening(reset):
    # A 8. fázis `line console 0` alatt `login` + `password conpass`-t állít;
    # a baseline nem deklarálja őket, ezért a resetnek explicit ki kell kapcsolnia.
    global_cmds = reset["S1"].get("global", [])
    assert "line console 0" in global_cmds
    assert "no login" in global_cmds
    assert "no password" in global_cmds
    assert "exit" in global_cmds
