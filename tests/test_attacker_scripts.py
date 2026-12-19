"""A 12 támadó szkript statikus ellenőrzése (futtatás nélkül)."""
import ast
import importlib.util
import sys

EXPECTED = {
    "mac_flood.py",
    "mac_spoof.py",
    "dhcp_starve.py",
    "rogue_dhcp.py",
    "arp_spoof.py",
    "stp_takeover.py",
    "vlan_hop_recon.py",
    "cdp_telnet_recon.py",
    "vlan_double_tag.py",
    "ip_spoof.py",
    "lldp_recon.py",
    "icmp_redirect.py",
}


def _scripts(root):
    return sorted((root / "attacker").glob("*.py"))


def test_all_twelve_scripts_present(root):
    assert EXPECTED <= {path.name for path in _scripts(root)}


def test_scripts_parse(root):
    for path in _scripts(root):
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def test_scripts_have_shebang_and_main_guard(root):
    for path in _scripts(root):
        if path.name == "_common.py":  # segédmodul, nem önálló támadószkript
            continue
        source = path.read_text(encoding="utf-8")
        assert source.startswith("#!"), path.name
        assert '__name__ == "__main__"' in source, path.name


def test_scripts_document_usage(root):
    for path in _scripts(root):
        source = path.read_text(encoding="utf-8")
        assert "Futtatás" in source, f"{path.name}: hiányzik a futtatási útmutató"


def _attacker_module(root, filename):
    """Modul betöltése az attacker/ könyvtárból (a `_common` import miatt)."""
    attacker_dir = root / "attacker"
    if str(attacker_dir) not in sys.path:
        sys.path.insert(0, str(attacker_dir))
    spec = importlib.util.spec_from_file_location(
        filename.removesuffix(".py"), attacker_dir / filename
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_mac_flood_uses_unicast_destination(root):
    source = (root / "attacker" / "mac_flood.py").read_text(encoding="utf-8")
    common = (root / "attacker" / "_common.py").read_text(encoding="utf-8")
    assert "ff:ff:ff:ff:ff:ff" not in source
    assert "gateway_mac" in source
    assert "getmacbyip" in common  # a helper mögött a scapy feloldás


def test_lldp_tlv_framing_is_valid(root):
    mod = _attacker_module(root, "lldp_recon.py")
    payload = mod.build_fake_lldp("aa:bb:cc:dd:ee:ff")
    types, i = [], 0
    while i < len(payload):
        header = int.from_bytes(payload[i:i + 2], "big")
        tlv_type, length = (header >> 9) & 0x7F, header & 0x1FF
        assert i + 2 + length <= len(payload)
        types.append(tlv_type)
        i += 2 + length
    assert types == [1, 2, 3, 0]          # chassis, port, TTL, End-of-LLDPDU
    assert payload[-2:] == b"\x00\x00"    # 00 00, nem csak egy null bájt


def test_stp_config_bpdu_is_35_bytes(root):
    mod = _attacker_module(root, "stp_takeover.py")
    bridge_id = b"\x00\x00" + bytes.fromhex("aabbccddeeff")
    bpdu = mod.stp_config_bpdu(bridge_id, bridge_id)
    assert len(bpdu) == 35                 # 5 + 8 + 4 + 8 + 2 + 8
    assert bpdu[5:13] == bridge_id          # root bridge ID (4 bájt fejléc után)
    assert bpdu[17:25] == bridge_id         # sender bridge ID (4 bájt path cost után)
    assert bpdu[27:29] == b"\x00\x00"      # Message Age = 0 (root generalta BPDU)
    assert bpdu[3] == 0x00                 # config BPDU, nem RST
    assert len(bpdu[13:17]) == 4           # path cost = 4 bájt


def test_stp_bpdu_uses_8023_length_not_ethertype(root):
    from scapy.all import Dot3, LLC, Raw
    mod = _attacker_module(root, "stp_takeover.py")
    bid = b"\x00\x00" + bytes.fromhex("aabbccddeeff")
    frame = (Dot3(dst="01:80:c2:00:00:00", src="aa:bb:cc:dd:ee:ff") /
             LLC(dsap=0x42, ssap=0x42, ctrl=3) / Raw(mod.stp_config_bpdu(bid, bid)))
    assert bytes(frame)[12:14] == b"\x00\x26"   # 38 bájt hossz, nem 0x9000 EtherType
    source = (root / "attacker" / "stp_takeover.py").read_text(encoding="utf-8")
    assert "Raw(stp_config_bpdu(" in source
    assert "Ether(dst=\"01:80:c2" not in source
    assert "brctl addbr" not in source


def test_double_tag_outer_matches_attacker_ingress_vlan(root):
    source = (root / "attacker" / "vlan_double_tag.py").read_text(encoding="utf-8")
    assert "else 10    # trunk natív VLAN-ja" in source
    baseline = (root / "configs" / "baseline.yml").read_text(encoding="utf-8")
    reset = (root / "configs" / "reset.yml").read_text(encoding="utf-8")
    assert "switchport trunk native vlan 10" in baseline
    assert "switchport trunk native vlan 10" in reset


def test_arp_resolution_failure_is_reported(root):
    for filename in ("arp_spoof.py", "icmp_redirect.py"):
        source = (root / "attacker" / filename).read_text(encoding="utf-8")
        assert "if not ans" in source, filename
        assert "raise ValueError" in source, filename
        assert "except ValueError" in source, filename


def test_icmp_redirect_rejects_unusable_attacker_ip(root):
    source = (root / "attacker" / "icmp_redirect.py").read_text(encoding="utf-8")
    assert 'att_ip == "0.0.0.0"' in source
    assert 'att_ip = ip_of(iface) or "172.16.10.66"' not in source


def test_bounded_and_unbounded_sniff_helpers(root):
    common = (root / "attacker" / "_common.py").read_text(encoding="utf-8")
    assert "def sniff_for(" in common
    assert "def sniff_forever(" in common
    for filename in ("lldp_recon.py", "cdp_telnet_recon.py"):
        source = (root / "attacker" / filename).read_text(encoding="utf-8")
        assert "sniff_for(" in source, filename


def test_icmp_redirect_default_target_matches_documented_observation(root):
    source = (root / "attacker" / "icmp_redirect.py").read_text(encoding="utf-8")
    assert 'else "8.8.8.8/32"' in source
    assert 'else "0.0.0.0/0"' not in source


def test_dhcp_starve_generates_unique_client_macs(root):
    mod = _attacker_module(root, "dhcp_starve.py")
    macs = {mod.rand_client_mac() for _ in range(50)}
    assert len(macs) == 50
    assert all(len(mac) == 6 for mac in macs)
    source = (root / "attacker" / "dhcp_starve.py").read_text(encoding="utf-8")
    assert "chaddr = rand_client_mac().ljust(16" in source
    assert "src=real_mac" in source   # L2 forrás-MAC változatlan marad
    assert "struct" not in source


def test_telnet_probe_reports_open_even_without_banner(root, monkeypatch, capsys):
    mod = _attacker_module(root, "cdp_telnet_recon.py")

    class FakeSocket:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def recv(self, _n):
            raise TimeoutError  # socket.timeout alias, késő banner

    monkeypatch.setattr(mod.socket, "create_connection", lambda *_a, **_k: FakeSocket())
    mod.telnet_probe("10.0.99.1")
    out = capsys.readouterr().out
    assert "NYITOTT TELNET" in out
    assert "banner nem érkezett" in out


def test_lldp_ignores_flag_when_choosing_interface(root):
    mod = _attacker_module(root, "lldp_recon.py")
    assert mod.iface_arg(["--inject"]) is None
    assert mod.iface_arg(["eth0", "--inject"]) == "eth0"


def test_cdp_recon_decodes_platform_port_and_ios(root, capsys):
    from scapy.all import Ether, LLC, SNAP
    from scapy.contrib.cdp import (CDPMsgDeviceID, CDPMsgPlatform,
                                   CDPMsgPortID, CDPMsgSoftwareVersion,
                                   CDPv2_HDR)

    mod = _attacker_module(root, "cdp_telnet_recon.py")
    frame = (Ether(dst="01:00:0c:cc:cc:cc", src="aa:bb:cc:dd:ee:ff") /
             LLC(dsap=0xaa, ssap=0xaa, ctrl=3) /
             SNAP(OUI=0x00000c, code=0x2000) /
             CDPv2_HDR(vers=2, ttl=180) /
             CDPMsgDeviceID(val=b"S1") /
             CDPMsgPlatform(val=b"cisco WS-C2960-24TT-L") /
             CDPMsgSoftwareVersion(val=b"Cisco IOS Software, C2960 Software...") /
             CDPMsgPortID(iface=b"FastEthernet0/1"))
    mod.parse_cdp(Ether(bytes(frame)))
    out = capsys.readouterr().out
    assert "Eszköz: S1" in out
    assert "Platform: cisco WS-C2960-24TT-L" in out
    assert "IOS verzió: Cisco IOS Software" in out
    assert "Port: FastEthernet0/1" in out


def test_lldp_recon_decodes_name_port_caps_and_mgmt_ip(root, capsys):
    from scapy.all import Ether
    from scapy.contrib.lldp import (LLDPDU, LLDPDUChassisID, LLDPDUEndOfLLDPDU,
                                    LLDPDUManagementAddress, LLDPDUPortID,
                                    LLDPDUSystemCapabilities, LLDPDUSystemName,
                                    LLDPDUTimeToLive)

    mod = _attacker_module(root, "lldp_recon.py")
    frame = (Ether(dst="01:80:c2:00:00:0e", src="aa:bb:cc:dd:ee:ff", type=0x88cc) /
             LLDPDU() /
             LLDPDUChassisID(subtype=4, id=b"\xaa\xbb\xcc\xdd\xee\xff") /
             LLDPDUPortID(subtype=3, id=b"Fa0/1") /
             LLDPDUTimeToLive(ttl=120) /
             LLDPDUSystemName(system_name=b"S1") /
             LLDPDUSystemCapabilities(router_enabled=1, mac_bridge_enabled=1) /
             LLDPDUManagementAddress(management_address_subtype=1,
                                     management_address=b"\x0a\x00\x00\x01") /
             LLDPDUEndOfLLDPDU())
    mod.show_lldp(Ether(bytes(frame)))
    out = capsys.readouterr().out
    assert "Rendszernév: S1" in out
    assert "Port: Fa0/1" in out
    assert "router_enabled" in out and "mac_bridge_enabled" in out
    assert "Menedzsment-IP: 10.0.0.1" in out
