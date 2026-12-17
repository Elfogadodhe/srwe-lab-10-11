"""Az attacker/_common.py platformfüggetlen segédfüggvényeinek egységtestjei."""
import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture(scope="module")
def common(root):
    path = Path(root) / "attacker" / "_common.py"
    # A szkriptek úgy importálják, mint modult a saját könyvtárukból.
    sys.path.insert(0, str(path.parent))
    try:
        spec = importlib.util.spec_from_file_location("attacker_common", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(path.parent))


def test_pick_iface_prefers_explicit_argument(common, monkeypatch):
    monkeypatch.setattr(common, "get_if_list", lambda: ["lo0", "en0"])
    assert common.pick_iface("Ethernet") == "Ethernet"


def test_pick_iface_skips_loopback(common, monkeypatch):
    monkeypatch.setattr(common, "get_if_list", lambda: ["lo", "Loopback Pseudo", "Wi-Fi"])
    assert common.pick_iface() == "Wi-Fi"


def test_pick_iface_falls_back_to_scapy_default(common, monkeypatch):
    monkeypatch.setattr(common, "get_if_list", lambda: ["lo"])
    monkeypatch.setattr(common, "conf", SimpleNamespace(iface="eth0"))
    assert common.pick_iface() == "eth0"


def test_mac_and_ip_helpers(common, monkeypatch):
    monkeypatch.setattr(common, "get_if_hwaddr", lambda iface: f"mac:{iface}")
    monkeypatch.setattr(common, "get_if_addr", lambda iface: f"ip:{iface}")
    assert common.mac_of("en0") == "mac:en0"
    assert common.ip_of("Ethernet") == "ip:Ethernet"


def test_gateway_mac_uses_arp_resolution(common, monkeypatch):
    monkeypatch.setattr(common, "getmacbyip", lambda ip: f"gw:{ip}")
    assert common.gateway_mac("172.16.10.1") == "gw:172.16.10.1"


def test_sniff_forever_repeats_until_exception(common, monkeypatch):
    calls = []

    class StopLoop(Exception):
        pass

    def fake_sniff(*args, **kwargs):
        calls.append((args, kwargs))
        if len(calls) == 3:
            raise StopLoop

    monkeypatch.setattr(common, "sniff", fake_sniff)
    with pytest.raises(StopLoop):
        common.sniff_forever(iface="en0", filter="icmp")
    assert len(calls) == 3
    assert all(kwargs["timeout"] == 1 and kwargs["store"] == 0
               for _, kwargs in calls)


def test_ensure_utf8_stdout_reconfigures(common, monkeypatch):
    recorded = []

    class FakeStdout:
        def reconfigure(self, **kwargs):
            recorded.append(kwargs)

    monkeypatch.setattr(common, "sys", SimpleNamespace(stdout=FakeStdout()))
    common.ensure_utf8_stdout()
    assert recorded == [{"encoding": "utf-8"}]


def test_ensure_privileges_warns_without_root(common, monkeypatch, capsys):
    fake_os = SimpleNamespace(name="posix", geteuid=lambda: 1000)
    monkeypatch.setattr(common, "os", fake_os)
    common.ensure_privileges()
    assert "root" in capsys.readouterr().err


def test_ensure_privileges_silent_with_root(common, monkeypatch, capsys):
    fake_os = SimpleNamespace(name="posix", geteuid=lambda: 0)
    monkeypatch.setattr(common, "os", fake_os)
    common.ensure_privileges()
    assert capsys.readouterr().err == ""
