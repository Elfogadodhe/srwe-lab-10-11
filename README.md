# SRWE Modul 10–11 — Layer 2 támadás/védelem labor

Cisco NetAcad **Switching, Routing and Wireless Essentials (SRWE) v7.0** Modul 10 (LAN Security Concepts) és Modul 11 (Switch Security Configuration) tananyaghoz készült, teljes hallgatói laborcsomag.

A labor **12 Layer 2 támadást** és a hozzájuk tartozó Cisco-védelmet járja végig a `támadás → megfigyelés → védelem → újratámadás (elhiúsul)` minta szerint. A támadó kliens Python (scapy) szkripteket futtat, a Cisco-konfiguráció YAML-ben van definiálva és netmiko tölti fel az eszközökre. Minden fázis **tiszta baseline-ról** indul (`--prepare N`), így a fázisok nem rontják egymást. Az `N ≥ 10` előkészítésnél a szkript interaktívan bekéri a PC-W NIC MAC-címét a statikus IPSG-bindinghoz — ezért ezt a parancsot terminálban (TTY-ben) futtasd; nem-TTYben egyértelmű hibát ad.

## Repó-struktúra

| Útvonal | Tartalom |
|---|---|
| `docs/srwe-labor-konyv.md` | **Kezdd itt:** a teljes labor egyetlen könyvben — a Python/venv/VSCode környezet felállításától nulláról, az összes fájlon át, a 12 támadás lépésről lépésre, másolható parancsokkal. Pythonhoz nem kell előismeret. |
| `docs/hallgatoi-feladatlap.md` | Hallgatói munkalap (12 fázis, kitöltendő) |
| `docs/reflexios-lap.md` | Reflexiós és adatvédelmi lap (MITM / HTTP / HTTPS / DNS / DoH elemzés, GDPR) |
| `docs/index-es-deploy-checklist.md` | Deployment checklist + oktatói megoldókulcs |
| `AGENTS.md` | AI-ügynök instrukció a repo gyökerében (reprodukciós instrukció + bővítési roadmap) |
| `requirements.txt` | Python-függőségek (netmiko, pyyaml, scapy) — `pip install -r requirements.txt` |
| `inventory.yml` | Eszközleltár (IP, hitelesítés) a `push_config.py`-hoz |
| `configs/baseline.yml` | Kiinduló (sebezhető) eszközbeállítások |
| `configs/reset.yml` | Explicit reset (fázisonkénti előkészítéshez, `--prepare`) |
| `configs/mitigations.yml` | Védelmi beállítások fázisonként (szekciókra bontva) |
| `push_config.py` | Beállításokat tölt az eszközökre a YAML-ekből (netmiko) |
| `attacker/` | A 12 támadó szkript (scapy) + `_common.py` — Windows, Linux és macOS ATTACKER gépen is fut (lásd lent) |
| `verify.py` | Ellenőrző szkript: 30 regex-ellenőrzés + JSON-kimenet. **Nem ad jegyet és nem pontoz** — csak megnézi, hogy minden védelem a helyén van-e (Pipa/Hiba). |

## A 12 fázis

1. MAC address table overflow (CAM flood) → `port-security`
2. MAC spoofing → `port-security` (sticky)
3. DHCP starvation → `dhcp-snooping` (+ rate limit)
4. DHCP spoofing (rogue DHCP) → `dhcp-snooping` (trust)
5. ARP poisoning (kétirányú MITM) → `dai`
6. STP manipulation (root takeover) → `stp-guard`
7. VLAN hopping (DTP) → `vlan-hop`
8. CDP recon + nyílt Telnet → `hardening`
9. 802.1Q double-tagging → `native-vlan-hardening`
10. IP spoofing → `ip-source-guard`
11. LLDP recon → `lldp-hardening`
12. ICMP redirect (gateway MITM) → `icmp-redirect`

A következő iterációk bővítési roadmapját (13–16. fázis: HSRP eltérítés, IPv6 RA spoofing, DHCPv6 starvation/spoofing, VTP injection) lásd: `AGENTS.md`, RÉSZ 0.

## Platformtámogatás (Windows / Linux / macOS)

A Python-szkriptek (`push_config.py`, `verify.py`, `attacker/*.py`) mindhárom platformon futnak. A fájlok egységesen **UTF-8**-ak (`.editorconfig`, `.gitattributes`, `tests/test_encoding.py`), és minden fájlművelet explicit `encoding="utf-8"`-ot használ.

| Platform | Python / venv | Támadó szkriptek (raw socket) | Interfész példa | Megfigyelés |
|---|---|---|---|---|
| Linux | `python -m venv .venv`, `source .venv/bin/activate` | `sudo .venv/bin/python attacker/mac_flood.py eth0 10000` | `eth0`, `ens33` | `sudo tcpdump -i eth0` |
| macOS | `python -m venv .venv`, `source .venv/bin/activate` | `sudo .venv/bin/python attacker/mac_flood.py en0 10000` (`brew install libpcap`) | `en0` | `sudo tcpdump -i en0` |
| Windows | `python -m venv .venv`, `.venv\Scripts\Activate.ps1` | emelt PowerShell: `& .\.venv\Scripts\python.exe attacker\mac_flood.py "Ethernet" 10000` (**Npcap**, WinPcap API-kompatibilis mód) | `Ethernet` | Wireshark / `tshark -i "Ethernet"` |

Az interfész argumentum **opcionális**: ha kimarad, a szkript az első nem-loopback kártyát választja. A pontos neved így nézheted meg: `python -c "from scapy.all import get_if_list; print(get_if_list())"`. A 12. fázis (ICMP redirect) kivétel: az áldozatnak Linux VM-et kell használni, mert macOS/Windows nem támogatja a linuxos `sysctl`-beállítást.

## SSH kompatibilitás (R1, régi IOS)

Az R1 IOS-a csak SHA-1 alapú kulcscsere-algoritmusokat ajánl (`diffie-hellman-group-exchange-sha1`, `diffie-hellman-group14-sha1`, `diffie-hellman-group1-sha1`). Két féle kliens ütközik vele:

1. **Python (paramiko):** a paramiko 5.x törölte a SHA-1 kex támogatást — ezért a `requirements.txt` a `paramiko>=3.5,<5` verziót rögzíti. Ne frissítsd 5.x-re, különben az `Incompatible ssh peer (no acceptable kex algorithm)` hiba visszatér.
2. **Rendszer-ssh (macOS/Linux):** a beépített OpenSSH alapból visszautasítja a SHA-1 kex-et. Adj hozzá a `~/.ssh/config`-hoz:

```
Host 10.0.99.254
  KexAlgorithms +diffie-hellman-group14-sha1,diffie-hellman-group1-sha1,diffie-hellman-group-exchange-sha1
  HostKeyAlgorithms +ssh-rsa
  PubkeyAcceptedAlgorithms +ssh-rsa
```

## Fejlesztés és tesztelés

A CI (GitHub Actions) minden pushnál és PR-nál lefuttatja a lintet és a teszteket.
Helyben:

```bash
pip install -r requirements-dev.txt
pytest                      # YAML-, encoding-, könyv-szinkron- és statikus tesztek
ruff check .                # csak szintaktikai/névfeloldási hibákra
python push_config.py inventory.yml configs/baseline.yml --dry-run
```

Windows PowerShellben ugyanez: `py -m pip install -r requirements-dev.txt`, `py -m pytest`, `py -m ruff check .`. A CI mátrixa `ubuntu-latest`, `windows-latest` és `macos-latest` rendszereken futtatja ugyanezeket.

## Ismert hiba: UTF-8 encoding (javítva)

**Hiba:** Windows-on (magyar locale, pl. `cp1250`) a `push_config.py` és a `verify.py`
`UnicodeDecodeError: 'charmap' codec can't decode ...` hibával leállt a YAML/JSON
fájlok olvasásakor/írásakor. Oka: a Python `open()` alapértelmezetten a rendszer
locale kódolását használja, nem UTF-8-at — a repó fájljai viszont UTF-8 kódolásúak és
tartalmaznak ékezetes (magyar) karaktereket.

**Megoldás:** minden fájlművelet explicit `encoding="utf-8"` paraméterrel történik
(`push_config.py`: YAML beolvasás; `verify.py`: inventory beolvasás és JSON mentés).
Ha régebbi verziót használsz, frissítsd a szkripteket, vagy futtasd Python-t
`PYTHONUTF8=1` környezeti változóval. **Ne állítsd át a fájlokat Latin-1/cp1250
kódolásra** — az csak ideiglenes kerülőút, és a CI UTF-8-guard tesztje bukik rajta.

## Biztonsági megkötés

A labor **kizárólag izolált, oktatási célú hálózati szegmensen** futtatható. A támadó szkriptek valódi Layer 2/3 támadásokat szimulálnak — éles vagy intézményi hálózaton tilos futtatni őket.
