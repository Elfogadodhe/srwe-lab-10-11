#!/usr/bin/env python3
"""YAML-ban definiált konfiguráció feltöltése Cisco eszközökre.

Használat:
    python push_config.py inventory.yml configs/baseline.yml
    python push_config.py inventory.yml configs/mitigations.yml port-security
    python push_config.py inventory.yml configs/mitigations.yml   # minden szekció
    python push_config.py inventory.yml configs/baseline.yml --dry-run
    python push_config.py inventory.yml --prepare 11               # fázis előkészítése

A --prepare N a fázisonkénti reset mechanizmus: reset.yml -> baseline.yml ->
az 1..N-1. fázis védelmei. A {kulcs} placeholdereket a szkript az inventory.yml
mezőiből, illetve — ha hiányoznak — interaktívan kéri be. A PC-W MAC-címét
(`{pc_w_mac}`, az ip-source-guard statikus bindingjához) **mindig interaktívan**
kérdezi be; nem lehet inventory-mezővel vagy CLI-kapcsolóval megadni.

Megjegyzés: a pusher NEM szúr be automatikus 'exit'-et a konténerparancsok
után — a YAML-ban azok explicit módon szerepelnek.
"""
import argparse
import copy
import re
import sys
from pathlib import Path

import yaml


# Egy eszköz-konfigban ezek a (opcionális) kulcsok fordulhatnak elő.
CONFIG_KEYS = {"global", "dhcp_pool", "interfaces", "post"}

# A fázisokhoz tartozó védelmi szekciók (a 10 szekció 12 fázisra van szétosztva).
PHASE_SECTIONS = {
    1: "port-security", 2: "port-security",
    3: "dhcp-snooping", 4: "dhcp-snooping",
    5: "dai", 6: "stp-guard", 7: "vlan-hop", 8: "hardening",
    9: "native-vlan-hardening", 10: "ip-source-guard",
    11: "lldp-hardening", 12: "icmp-redirect",
}

PLACEHOLDER_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")
MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$|^[0-9a-fA-F]{12}$|^[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}$")


def parse_interface_key(key: str):
    """'range Fa0/4 - 23' -> ('interface range', 'Fa0/4 - 23')"""
    if key.startswith("range "):
        return "interface range", key[len("range "):].strip()
    return "interface", key


def is_device_cfg(body) -> bool:
    """Igaz, ha a `body` egy eszköz-konfig (global/interfaces/dhcp_pool/post
    kulcsokkal), nem pedig egy szekció (ami eszközneveket tartalmaz)."""
    return isinstance(body, dict) and bool(set(body.keys()) & CONFIG_KEYS)


def build_tasks(config: dict, section_filter: str = None):
    """A két konfig-szerkezetet egységes (szekció, eszköz, konfig) listává
    normalizálja, majd opcionálisan szűri. Üres/sérült YAML-nál egyértelmű hibát
    ad, nem próbálja meg eszköz-konfigként feldolgozni a metadata-t."""
    if not isinstance(config, dict) or not config:
        raise ValueError("A konfiguráció üres vagy nem dictionary.")

    flat = all(is_device_cfg(body) for body in config.values())
    tasks = []
    if flat:
        for device_name, device_cfg in config.items():
            tasks.append((None, device_name, device_cfg))
    else:
        for section_name, section_cfg in config.items():
            if not isinstance(section_cfg, dict):
                raise ValueError(
                    f"A(z) '{section_name}' szekció nem eszköz-konfigok "
                    f"(dict) tartalmaz — ellenőrizd a YAML szerkezetét."
                )
            for device_name, device_cfg in section_cfg.items():
                if not is_device_cfg(device_cfg):
                    raise ValueError(
                        f"A(z) '{section_name}/{device_name}' nem érvényes eszköz-konfig."
                    )
                tasks.append((section_name, device_name, device_cfg))

    if section_filter:
        tasks = [t for t in tasks
                 if (t[0] == section_filter) or (t[0] is None and t[1] == section_filter)]
    return tasks, flat


def _render(command: str, variables: dict) -> str:
    """{kulcs} placeholderek behelyettesítése. Ismeretlen kulcs esetén hiba,
    hogy a YAML soha ne tartalmazzon véletlenül kitöltetlen értéket."""
    def repl(match):
        key = match.group(1)
        if key not in variables:
            raise ValueError(
                f"Hiányzó érték a(z) '{{{key}}}' placeholderhez. "
                f"A push_config.py ezt interaktívan kérdezi be; ha nem lehet "
                f"kérdezni, ellenőrizd az inventory.yml-t."
            )
        return str(variables[key])
    return PLACEHOLDER_RE.sub(repl, command)


def device_command_plan(device_cfg: dict, variables: dict = None):
    """Egy eszköz-konfig parancsait adja vissza rendezett lépésekben.

    Visszatér: (kind, label, commands) listával, ahol a `kind` vagy 'config',
    vagy 'show'. A dry-run és a tesztek ebből dolgoznak, hogy ne kelljen
    tényleges eszközhöz csatlakozni. A `variables` opcionális; ha meg van
    adva, a parancsokban lévő {placeholder} értékeket behelyettesíti."""
    variables = variables or {}
    plan = []
    for section in ("global", "dhcp_pool"):
        cmds = [_render(c, variables) for c in device_cfg.get(section, [])]
        if cmds:
            plan.append(("config", section, cmds))

    for if_key, if_cmds in device_cfg.get("interfaces", {}).items():
        enter, target = parse_interface_key(if_key)
        rendered = [_render(c, variables) for c in if_cmds]
        plan.append(("config", f"{enter} {target}",
                     [_render(f"{enter} {target}", variables)] + rendered))

    for cmd in device_cfg.get("post", []):
        rendered = _render(cmd, variables)
        plan.append(("show", rendered, [rendered]))
    return plan


def render_plan(device_name: str, device_cfg: dict, variables: dict = None) -> str:
    """A feltöltendő parancsok ember-olvasható kiírása (dry-run)."""
    lines = [f"=== {device_name} (dry-run, nincs kapcsolat) ==="]
    for kind, label, cmds in device_command_plan(device_cfg, variables):
        if kind == "config":
            lines.append(f"[config] {label}")
            lines.extend(f"  {c}" for c in cmds)
        else:
            lines.append(f"[show]   {label}")
    return "\n".join(lines)


def push_device(inventory: dict, device_name: str, device_cfg: dict,
                save: bool = True, variables: dict = None):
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
    host = params.get("host", "<nincs host>")
    print(f"\n=== {device_name} ({host}) ===")
    try:
        conn = ConnectHandler(**params)
    except (NetmikoBaseException, SSHException, OSError) as e:
        print(f"[HIBA] {device_name}: {e}")
        return False

    ok = True
    try:
        for kind, label, cmds in device_command_plan(device_cfg, variables):
            if kind == "config":
                conn.send_config_set(cmds)
                print(f"[OK] {device_name}: {label} ({len(cmds)} sor)")
            else:
                out = conn.send_command(cmds[0])
                print(f"--- {label} ---\n{out}\n")

        if save and ok:
            conn.save_config()
            print(f"[OK] {device_name}: write memory")
    except Exception as e:
        print(f"[HIBA] {device_name}: {e}")
        ok = False
    finally:
        try:
            conn.disconnect()
        except Exception:
            pass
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


def normalize_mac(value: str) -> str:
    """MAC-cím elfogadása : / - / pontosított alakban, IOS-formátumra konvertálva."""
    value = value.strip().lower()
    if not MAC_RE.fullmatch(value):
        raise ValueError("Érvénytelen MAC-cím. Példa: aa:bb:cc:dd:ee:ff")
    octets = re.findall(r"[0-9a-f]{2}", value)
    if len(octets) != 6:
        raise ValueError("Érvénytelen MAC-cím. Példa: aa:bb:cc:dd:ee:ff")
    return f"{octets[0]}{octets[1]}.{octets[2]}{octets[3]}.{octets[4]}{octets[5]}"


def _ask(name: str) -> str:
    """Egy hiányzó placeholder értékének interaktív bekérése."""
    if name == "pc_w_mac":
        print("[*] A PC-W statikus IP-source-bindingjához meg kell adni a NIC MAC-címét.")
        print("    Linux/macOS: ip link show  /  ifconfig en0")
        print("    Windows:     ipconfig /all  ->  Physical Address")
        for _ in range(3):
            raw = input("PC-W MAC (pl. aa:bb:cc:dd:ee:ff): ").strip()
            try:
                return normalize_mac(raw)
            except ValueError as e:
                print(f"[HIBA] {e}", file=sys.stderr)
        raise ValueError("Többször hibás MAC-cím — a feltöltés megszakítva.")
    return input(f"Add meg a(z) '{name}' értékét: ").strip()


def collect_placeholders(tasks) -> set:
    """A felülötendő parancsokban szereplő placeholder-kulcsok halmaza."""
    found = set()
    for _section, _device, cfg in tasks:
        commands = list(cfg.get("global", [])) + list(cfg.get("dhcp_pool", []))
        commands += list(cfg.get("post", []))
        for cmds in cfg.get("interfaces", {}).values():
            commands += list(cmds)
        for command in commands:
            found.update(PLACEHOLDER_RE.findall(command))
    return found


def resolve_variables(inventory: dict, needed: set, interactive: bool = True) -> dict:
    """Inventory + interaktív kérdések alapján előállítja a placeholder-értékeket.

    A PC-W MAC-címét szándékosan nem lehet inventory mezőből vagy CLI-kapcsolóval
    megadni: a hallgatónak minden érintett futtatáskor be kell írnia.
    """
    variables = {k: v for k, v in inventory.items() if k != "devices"}
    for name in sorted(needed):
        if name == "pc_w_mac":
            if not interactive:
                raise ValueError(
                    "A PC-W MAC-címét interaktívan kell megadni. "
                    "Futtasd terminálból: python push_config.py ..."
                )
            variables[name] = _ask(name)
            continue
        if name in variables and str(variables[name]).strip():
            continue
        if not interactive:
            raise ValueError(
                f"A(z) '{name}' értékét interaktívan kell megadni. "
                f"Futtasd terminálból: python push_config.py ..."
            )
        variables[name] = _ask(name)
    return variables


def _drop_interactive_commands(device_cfg: dict, names: set) -> dict:
    """Egy eszköz-konfig másolata, a megadott placeholder-eket tartalmazó
    parancsok nélkül. A reset 1–9. fázisban nem kér MAC-címet."""
    clone = copy.deepcopy(device_cfg)
    for key in ("global", "dhcp_pool", "post"):
        clone[key] = [cmd for cmd in clone.get(key, [])
                      if not (set(PLACEHOLDER_RE.findall(cmd)) & names)]
    clone["interfaces"] = {
        iface: [cmd for cmd in cmds
                if not (set(PLACEHOLDER_RE.findall(cmd)) & names)]
        for iface, cmds in clone.get("interfaces", {}).items()
    }
    return clone


def prepare_tasks(root: Path, phase: int):
    """Fázis előkészítése: reset -> baseline -> az előző fázisok védelmei."""
    if phase not in PHASE_SECTIONS:
        raise ValueError(f"Nincs ilyen fázis: {phase} (1-12 engedélyezett).")
    config_dir = root / "configs"
    reset = _load_yaml(str(config_dir / "reset.yml"))
    baseline = _load_yaml(str(config_dir / "baseline.yml"))
    mitigations = _load_yaml(str(config_dir / "mitigations.yml"))

    # A statikus PC-W binding törlése csak a 10. fázistól releváns; az első
    # kilenc fázis így nem kér feleslegesen MAC-címet (dry-run/CI is megy).
    tasks = []
    for device, cfg in reset.items():
        if phase < 10:
            cfg = _drop_interactive_commands(cfg, {"pc_w_mac"})
        tasks.append((None, device, cfg))
    tasks += [(None, device, cfg) for device, cfg in baseline.items()]
    previous = []
    for n in range(1, phase):
        section = PHASE_SECTIONS[n]
        if section not in previous:
            previous.append(section)
    for section in previous:
        for device, cfg in mitigations[section].items():
            tasks.append((section, device, cfg))
    return tasks


def main(argv=None):
    _ensure_utf8_stdout()
    parser = argparse.ArgumentParser(
        description="YAML-ban definiált Cisco konfiguráció feltöltése (netmiko)."
    )
    parser.add_argument("inventory", help="inventory.yml útvonala")
    parser.add_argument("config", nargs="?", default=None,
                        help="baseline.yml vagy mitigations.yml")
    parser.add_argument("filter", nargs="?", default=None,
                        help="szekció- (mitigations) vagy eszköznév (baseline)")
    parser.add_argument("--prepare", type=int, metavar="N", default=None,
                        help="fázis előkészítése: reset + baseline + 1..N-1 védelmek")
    parser.add_argument("--dry-run", action="store_true",
                        help="csak kiírja a parancsokat, nem csatlakozik")
    args = parser.parse_args(argv)

    inventory = _load_yaml(args.inventory)

    if args.prepare is not None:
        if args.config or args.filter:
            parser.error("--prepare nem használható config/filter argumentummal")
        root = Path(args.inventory).resolve().parent
        try:
            tasks = prepare_tasks(root, args.prepare)
        except (ValueError, OSError, yaml.YAMLError) as e:
            print(f"[HIBA] {e}", file=sys.stderr)
            sys.exit(1)
        flat = True
        print(f"\n########## FÁZIS ELŐKÉSZÍTÉSE: {args.prepare} ##########")
    else:
        if not args.config:
            parser.error("meg kell adni a config fájlt vagy a --prepare N kapcsolót")
        config = _load_yaml(args.config)
        try:
            tasks, flat = build_tasks(config, args.filter)
        except ValueError as e:
            print(f"[HIBA] {e}", file=sys.stderr)
            sys.exit(1)

    if flat and args.filter:
        print(f"[MEGJEGYZÉS] A(z) '{args.config}' lapos (eszköz-szintű) fájl; "
              f"a(z) '{args.filter}' szűrőt eszköznévként értelmezem.")

    if args.filter and not tasks:
        print(f"[HIBA] A(z) '{args.filter}' szűrőre nincs találat a(z) "
              f"'{args.config}' fájlban.")
        sys.exit(1)

    # Interaktív placeholder-feloldás: a MAC-et akkor kérdezzük be, amikor
    # tényleg szükséges (pl. az ip-source-guard statikus bindingje).
    try:
        variables = resolve_variables(
            inventory, collect_placeholders(tasks),
            interactive=sys.stdin.isatty(),
        )
    except ValueError as e:
        print(f"[HIBA] {e}", file=sys.stderr)
        sys.exit(1)

    if args.dry_run:
        current_section = object()
        for section_name, device_name, device_cfg in tasks:
            if section_name is not None and section_name != current_section:
                print(f"\n########## SZEKCIÓ: {section_name} ##########")
                current_section = section_name
            print(render_plan(device_name, device_cfg, variables))
        print("\nKész (dry-run): semmi nem került feltöltésre.")
        return

    failures = []
    current_section = object()  # szekció-fejléc csak változáskor
    for section_name, device_name, device_cfg in tasks:
        if section_name is not None and section_name != current_section:
            print(f"\n########## SZEKCIÓ: {section_name} ##########")
            current_section = section_name
        if not push_device(inventory, device_name, device_cfg, variables=variables):
            label = f"{section_name}/{device_name}" if section_name else device_name
            failures.append(label)

    if failures:
        print(f"\nSIKERTELEN: {', '.join(failures)}")
        sys.exit(2)
    print("\nKész.")


if __name__ == "__main__":
    main()
