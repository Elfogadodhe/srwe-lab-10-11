"""A 12 támadó szkript statikus ellenőrzése (futtatás nélkül)."""
import ast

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


def test_mac_flood_uses_unicast_destination(root):
    source = (root / "attacker" / "mac_flood.py").read_text(encoding="utf-8")
    assert "ff:ff:ff:ff:ff:ff" not in source
    assert "getmacbyip" in source
