"""A könyvbe ágyazott szkriptmásolatok és a repó fájljainak szinkronja."""
import re

SCRIPTS = {
    "## 17.": "push_config.py",
    "### 19.1": "attacker/mac_flood.py",
    "### 19.2": "attacker/mac_spoof.py",
    "### 19.3": "attacker/dhcp_starve.py",
    "### 19.4": "attacker/rogue_dhcp.py",
    "### 19.5": "attacker/arp_spoof.py",
    "### 19.6": "attacker/stp_takeover.py",
    "### 19.7": "attacker/vlan_hop_recon.py",
    "### 19.8": "attacker/cdp_telnet_recon.py",
    "### 19.9": "attacker/vlan_double_tag.py",
    "### 19.10": "attacker/ip_spoof.py",
    "### 19.11": "attacker/lldp_recon.py",
    "### 19.12": "attacker/icmp_redirect.py",
}


def _section(doc, marker):
    start = doc.index(marker)
    ends = [x for x in (doc.find("\n## ", start + 1),
                        doc.find("\n### ", start + 1)) if x != -1]
    return doc[start:min(ends) if ends else len(doc)]


def _embedded_python(section):
    match = re.search(r"``` python\n(.*?)\n```", section, re.DOTALL)
    assert match, "hiányzik a ``` python kódblokk"
    return match.group(1)


def test_embedded_scripts_match_repository(root):
    doc = (root / "docs" / "srwe-labor-konyv.md").read_text(encoding="utf-8")
    for marker, relpath in SCRIPTS.items():
        embedded = _embedded_python(_section(doc, marker))
        actual = (root / relpath).read_text(encoding="utf-8").rstrip("\n")
        assert embedded == actual, f"{relpath}: a könyv beágyazott másolata elavult"


def test_attacker_scripts_use_portable_helpers(root):
    for path in sorted((root / "attacker").glob("*.py")):
        if path.name == "_common.py":
            continue
        source = path.read_text(encoding="utf-8")
        assert "from _common import" in source, f"{path.name}: hiányzik a platform-segéd import"
        assert "conf.iface.mac" not in source, f"{path.name}: conf.iface.mac nem platformfüggetlen"
        assert 'getattr(conf.iface, "ip"' not in source, f"{path.name}: nem platformfüggetlen IP-lekérés"
        assert 'else "eth0"' not in source, f"{path.name}: fix eth0 alapértelmezés"
