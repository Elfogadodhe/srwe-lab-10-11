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
