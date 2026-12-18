"""A push_config.py tiszta (hálózat nélküli) logikájának tesztjei."""
import pytest

import push_config as pc


def test_parse_interface_key_plain():
    assert pc.parse_interface_key("FastEthernet0/1") == ("interface", "FastEthernet0/1")


def test_parse_interface_key_range():
    assert pc.parse_interface_key("range Fa0/4 - 23") == (
        "interface range",
        "Fa0/4 - 23",
    )


def test_is_device_cfg_detects_baseline_device(baseline):
    assert pc.is_device_cfg(baseline["S1"]) is True


def test_is_device_cfg_rejects_mitigation_section(mitigations):
    assert pc.is_device_cfg(mitigations["port-security"]) is False


def test_build_tasks_flat_baseline(baseline):
    tasks, flat = pc.build_tasks(baseline)
    assert flat is True
    assert len(tasks) == 3
    assert {device for _section, device, _cfg in tasks} == {"S1", "S2", "R1"}
    assert all(section is None for section, _device, _cfg in tasks)


def test_build_tasks_sectioned_mitigations(mitigations):
    tasks, flat = pc.build_tasks(mitigations)
    assert flat is False
    expected = sum(len(section) for section in mitigations.values())
    assert len(tasks) == expected
    assert {section for section, _device, _cfg in tasks} == set(mitigations)


def test_build_tasks_filters_by_section(mitigations):
    tasks, flat = pc.build_tasks(mitigations, "port-security")
    assert flat is False
    assert [section for section, _device, _cfg in tasks] == ["port-security", "port-security"]


def test_build_tasks_filters_flat_by_device(baseline):
    tasks, flat = pc.build_tasks(baseline, "S1")
    assert flat is True
    assert [device for _section, device, _cfg in tasks] == ["S1"]


def test_build_tasks_unknown_filter_is_empty(mitigations):
    tasks, _flat = pc.build_tasks(mitigations, "nincs-ilyen")
    assert tasks == []


def test_device_command_plan_order(baseline):
    plan = pc.device_command_plan(baseline["S1"])
    kinds = [kind for kind, _label, _cmds in plan]
    assert kinds[0] == "config"                      # global
    assert kinds[-1] == "config"                     # utolsó interfész
    # az interfész belépő parancsa az első elem
    labels = [label for _kind, label, _cmds in plan]
    assert "interface FastEthernet0/1" in labels
    idx = labels.index("interface FastEthernet0/1")
    assert plan[idx][2][0] == "interface FastEthernet0/1"


def test_device_command_plan_show_commands(baseline):
    cfg = {
        "global": ["hostname X"],
        "post": ["show version", "show ip ssh"],
    }
    plan = pc.device_command_plan(cfg)
    assert plan[-2] == ("show", "show version", ["show version"])
    assert plan[-1] == ("show", "show ip ssh", ["show ip ssh"])


def test_render_plan_contains_interface(root, baseline):
    text = pc.render_plan("S1", baseline["S1"])
    assert "dry-run" in text
    assert "interface FastEthernet0/1" in text
    assert "switchport access vlan 10" in text


def test_main_dry_run_does_not_connect(root, capsys):
    pc.main([
        str(root / "inventory.yml"),
        str(root / "configs" / "baseline.yml"),
        "--dry-run",
    ])
    out = capsys.readouterr().out
    assert "=== S1" in out
    assert "=== S2" in out
    assert "=== R1" in out
    assert "dry-run" in out


def test_main_dry_run_with_section_filter(root, capsys):
    pc.main([
        str(root / "inventory.yml"),
        str(root / "configs" / "mitigations.yml"),
        "icmp-redirect",
        "--dry-run",
    ])
    out = capsys.readouterr().out
    assert "SZEKCIÓ: icmp-redirect" in out
    assert "interface GigabitEthernet0/1.10" in out


def test_main_unknown_filter_exits(root):
    with pytest.raises(SystemExit) as excinfo:
        pc.main([
            str(root / "inventory.yml"),
            str(root / "configs" / "mitigations.yml"),
            "nincs-ilyen",
            "--dry-run",
        ])
    assert excinfo.value.code == 1


@pytest.mark.parametrize("value,expected", [
    ("AA:BB:CC:DD:EE:FF", "aabb.ccdd.eeff"),
    ("aa-bb-cc-dd-ee-ff", "aabb.ccdd.eeff"),
    ("aabb.ccdd.eeff", "aabb.ccdd.eeff"),
])
def test_normalize_mac(value, expected):
    assert pc.normalize_mac(value) == expected


@pytest.mark.parametrize("value", ["aa:bb:cc:dd:ee", "zz:bb:cc:dd:ee:ff", ""])
def test_normalize_mac_rejects_invalid(value):
    with pytest.raises(ValueError):
        pc.normalize_mac(value)


def test_pc_w_mac_is_always_asked_and_normalized(inventory, monkeypatch):
    asked = []

    def fake_input(prompt):
        asked.append(prompt)
        return "AA:BB:CC:DD:EE:FF"

    monkeypatch.setattr("builtins.input", fake_input)
    # Szándékosan rossz inventory-mező: a szkript akkor sem használja.
    variables = pc.resolve_variables(
        {**inventory, "pc_w_mac": "11:22:33:44:55:66"}, {"pc_w_mac"},
        interactive=True,
    )
    assert variables["pc_w_mac"] == "aabb.ccdd.eeff"
    assert len(asked) == 1


def test_pc_w_mac_without_tty_fails_clearly(inventory):
    with pytest.raises(ValueError, match="interaktívan"):
        pc.resolve_variables(inventory, {"pc_w_mac"}, interactive=False)


def test_prepare_tasks_phases_are_ordered(root, baseline, mitigations):
    tasks = pc.prepare_tasks(root, 12)
    sections = [section for section, _device, _cfg in tasks]
    assert sections[0] is None  # reset
    assert all(section is None for section in sections[:len(baseline) * 2])
    unique_sections = [s for s in dict.fromkeys(sections) if s]
    # A 12. fázis védelme (icmp-redirect) már nem előfeltétel, csak maga a fázis.
    assert unique_sections == [
        "port-security", "dhcp-snooping", "dai", "stp-guard", "vlan-hop",
        "hardening", "native-vlan-hardening", "ip-source-guard",
        "lldp-hardening",
    ]
    assert set(pc.PHASE_SECTIONS.values()) == set(mitigations)


def test_prepare_phase_1_does_not_need_mac(root):
    tasks = pc.prepare_tasks(root, 1)
    assert "pc_w_mac" not in pc.collect_placeholders(tasks)


def test_prepare_phase_10_needs_mac(root):
    tasks = pc.prepare_tasks(root, 10)
    assert "pc_w_mac" in pc.collect_placeholders(tasks)


def test_prepare_rejects_unknown_phase(root):
    with pytest.raises(ValueError, match="1-12"):
        pc.prepare_tasks(root, 13)


def test_main_prepare_dry_run_without_tty(root, capsys, monkeypatch):
    class NoTTY:
        def isatty(self):
            return False

    monkeypatch.setattr(pc.sys, "stdin", NoTTY())
    pc.main([str(root / "inventory.yml"), "--prepare", "1", "--dry-run"])
    out = capsys.readouterr().out
    assert "FÁZIS ELŐKÉSZÍTÉSE: 1" in out
    assert "SZEKCIÓ" not in out
    assert "dry-run" in out
