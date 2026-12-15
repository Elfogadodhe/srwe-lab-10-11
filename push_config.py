#!/usr/bin/env python3
"""YAML-ban definiált konfiguráció feltöltése Cisco eszközökre.

Használat:
    python push_config.py inventory.yml configs/baseline.yml
    python push_config.py inventory.yml configs/mitigations.yml port-security
    python push_config.py inventory.yml configs/mitigations.yml   # minden szekció
    python push_config.py inventory.yml configs/baseline.yml --dry-run

Megjegyzés: a pusher NEM szúr be automatikus 'exit'-et a konténerparancsok
után — a YAML-ban azok explicit módon szerepelnek.
"""
import argparse
import sys

import yaml


# Egy eszköz-konfigban ezek a (opcionális) kulcsok fordulhatnak elő.
CONFIG_KEYS = {"global", "dhcp_pool", "interfaces", "post"}


def parse_interface_key(key: str):
    """'range Fa0/4 - 23' -> ('interface range', 'Fa0/4 - 23')"""
    if key.startswith("range "):
        return "interface range", key[len("range "):].strip()
    return "interface", key


def is_device_cfg(body) -> bool:
    """Igaz, ha a `body` egy eszköz-konfig (global/interfaces/dhcp_pool/post
    kulcsokkal), nem pedig egy szekció (ami eszközneveket tartalmaz).
    Így ugyanaz a szkript kezeli a lapos `baseline.yml`-t (eszköz → konfig)
    és a szekciós `mitigations.yml`-t (szekció → eszköz → konfig) is."""
    return isinstance(body, dict) and bool(set(body.keys()) & CONFIG_KEYS)


def build_tasks(config: dict, section_filter: str = None):
    """A két konfig-szerkezetet egységes (szekció, eszköz, konfig) listává
    normalizálja, majd opcionálisan szűri.

    Visszatér: (tasks, flat), ahol a `flat` jelzi, hogy lapos (eszköz-szintű)
    fájlt dolgoztunk-e fel. Szűrő nélkül nem dob hibát; a hívó (main) dönti el,
    hogy a nulla találat hibás-e.
    """
    #   - lapos (baseline.yml):   eszköz → konfig            (top-level: S1/S2/R1)
    #   - szekciós (mitigations): szekció → eszköz → konfig  (top-level: port-security, ...)
    flat = all(is_device_cfg(body) for body in config.values())

    tasks = []
    if flat:
        for device_name, device_cfg in config.items():
            tasks.append((None, device_name, device_cfg))
    else:
        for section_name, section_cfg in config.items():
            for device_name, device_cfg in section_cfg.items():
                tasks.append((section_name, device_name, device_cfg))

    # Szűrés: szekciós fájlnál szekciónévre, lapos fájlnál eszköznévre.
    if section_filter:
        tasks = [t for t in tasks
                 if (t[0] == section_filter) or (t[0] is None and t[1] == section_filter)]
    return tasks, flat


def device_command_plan(device_cfg: dict):
    """Egy eszköz-konfig parancsait adja vissza rendezett lépésekben.

    Visszatér: (kind, label, commands) listával, ahol a `kind` vagy 'config',
    vagy 'show'. A dry-run és a tesztek ebből dolgoznak, hogy ne kelljen
    tényleges eszközhöz csatlakozni.
    """
    plan = []
    for section in ("global", "dhcp_pool"):
        cmds = list(device_cfg.get(section, []))
        if cmds:
            plan.append(("config", section, cmds))

    for if_key, if_cmds in device_cfg.get("interfaces", {}).items():
        enter, target = parse_interface_key(if_key)
        plan.append(("config", f"{enter} {target}",
                     [f"{enter} {target}"] + list(if_cmds)))

    for cmd in device_cfg.get("post", []):
        plan.append(("show", cmd, [cmd]))
    return plan


def render_plan(device_name: str, device_cfg: dict) -> str:
    """A feltöltendő parancsok ember-olvasható kiírása (dry-run)."""
    lines = [f"=== {device_name} (dry-run, nincs kapcsolat) ==="]
    for kind, label, cmds in device_command_plan(device_cfg):
        if kind == "config":
            lines.append(f"[config] {label}")
            lines.extend(f"  {c}" for c in cmds)
        else:
            lines.append(f"[show]   {label}")
    return "\n".join(lines)


def push_device(inventory: dict, device_name: str, device_cfg: dict, save: bool = True):
    # A netmiko csak tényleges push esetén kell; a dry-run/tesztek így nem
    # függnek tőle.
    from netmiko import ConnectHandler
    from netmiko.exceptions import NetmikoBaseException
    from paramiko.ssh_exception import SSHException

    if device_name not in inventory.get("devices", {}):
        print(f"[HIBA] A(z) '{device_name}' eszköz nincs az inventory.yml "
              f"'devices' listájában — kihagyva.")
        return False
    params = dict(inventory["devices"][device_name])
    print(f"\n=== {device_name} ({params['host']}) ===")
    try:
        conn = ConnectHandler(**params)
    except (NetmikoBaseException, SSHException, OSError) as e:
        print(f"[HIBA] {device_name}: {e}")
        return False

    ok = True
    try:
        for kind, label, cmds in device_command_plan(device_cfg):
            if kind == "config":
                conn.send_config_set(cmds)
                print(f"[OK] {device_name}: {label} ({len(cmds)} sor)")
            else:
                out = conn.send_command(cmds[0])
                print(f"--- {label} ---\n{out}\n")

        if save:
            conn.save_config()
            print(f"[OK] {device_name}: write memory")
    except Exception as e:
        print(f"[HIBA] {device_name}: {e}")
        ok = False
    finally:
        conn.disconnect()
    return ok


def _load_yaml(path: str):
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def _ensure_utf8_stdout():
    """Magyar kiírások Windows konzolon is UTF-8-asak legyenek."""
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure:
        try:
            reconfigure(encoding="utf-8")
        except (ValueError, OSError):
            pass


def main(argv=None):
    _ensure_utf8_stdout()
    parser = argparse.ArgumentParser(
        description="YAML-ban definiált Cisco konfiguráció feltöltése (netmiko)."
    )
    parser.add_argument("inventory", help="inventory.yml útvonala")
    parser.add_argument("config", help="baseline.yml vagy mitigations.yml")
    parser.add_argument("filter", nargs="?", default=None,
                        help="szekció- (mitigations) vagy eszköznév (baseline)")
    parser.add_argument("--dry-run", action="store_true",
                        help="csak kiírja a parancsokat, nem csatlakozik")
    args = parser.parse_args(argv)

    inventory = _load_yaml(args.inventory)
    config = _load_yaml(args.config)

    tasks, flat = build_tasks(config, args.filter)

    if flat and args.filter:
        print(f"[MEGJEGYZÉS] A(z) '{args.config}' lapos (eszköz-szintű) fájl; "
              f"a(z) '{args.filter}' szűrőt eszköznévként értelmezem.")

    if args.filter and not tasks:
        print(f"[HIBA] A(z) '{args.filter}' szűrőre nincs találat a(z) "
              f"'{args.config}' fájlban.")
        sys.exit(1)

    if args.dry_run:
        current_section = object()
        for section_name, device_name, device_cfg in tasks:
            if section_name is not None and section_name != current_section:
                print(f"\n########## SZEKCIÓ: {section_name} ##########")
                current_section = section_name
            print(render_plan(device_name, device_cfg))
        print("\nKész (dry-run): semmi nem került feltöltésre.")
        return

    failures = []
    current_section = object()  # szekció-fejléc csak változáskor
    for section_name, device_name, device_cfg in tasks:
        if section_name is not None and section_name != current_section:
            print(f"\n########## SZEKCIÓ: {section_name} ##########")
            current_section = section_name
        if not push_device(inventory, device_name, device_cfg):
            label = f"{section_name}/{device_name}" if section_name else device_name
            failures.append(label)

    if failures:
        print(f"\nSIKERTELEN: {', '.join(failures)}")
        sys.exit(2)
    print("\nKész.")


if __name__ == "__main__":
    main()
