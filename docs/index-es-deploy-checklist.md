# SRWE Modul 10–11 Labor — Teljes csomag indexe
## Összes dokumentum, script és telepítési útmutató

---

## Tartalomjegyzék

| Sorszám | Dokumentum | Célközönség | Helye a repóban |
|---|---|---|---|
| 1 | **Összevont labor könyv** (teljes labor egy könyvben, 12 támadás + védelem) | Oktató, hallgató | `docs/srwe-labor-konyv.md` |
| 2 | **Hallgatói feladatlap** (12 fázis kitöltendő) | Hallgató | `docs/hallgatoi-feladatlap.md` |
| 3 | **Reflexiós és adatvédelmi lap** (MITM/HTTP/HTTPS/DNS elemzés) | Hallgató | `docs/reflexios-lap.md` |
| 4 | **verify.py** (30 ellenőrzés, Pipa/Hiba — nem ad jegyet) | Oktató, hallgató | `verify.py` (repó gyökér) |
| 5 | **Baseline** (Telnet nyitva, sebezhető állapot) | Oktató | `configs/baseline.yml` |
| 6 | **Deployment checklist + oktatói útmutató** (ez a fájl) | Oktató | **Ebben a fájlban** |

---

## 1. Gyorsstart — 15 perces előkészület

### 1.1 A repó beszerzése

A repó **minden fájlt tartalmaz** — kézzel semmit nem kell létrehozni vagy bemásolni. Klónozd:

```bash
git clone <repó-URL> srwe-lab-full
cd srwe-lab-full
```

### 1.2 Platformtámogatás ( gyors áttekintés)

| Platform | Admin (`push_config.py`, `verify.py`) | ATTACKER (scapy) | Megfigyelő |
|---|---|---|---|
| Linux | `python` + venv | `sudo .venv/bin/python attacker/... eth0 ...` | `sudo tcpdump -i eth0` |
| macOS | `python` + venv | `sudo .venv/bin/python attacker/... en0 ...` (`brew install libpcap`) | `sudo tcpdump -i en0` vagy Wireshark |
| Windows | `python` + `.venv\Scripts\Activate.ps1` | emelt PowerShell: `& .\.venv\Scripts\python.exe attacker\... "Ethernet" ...` (**Npcap**) | Wireshark / `tshark` |

Az interfészargumentum opcionális: a szkript az első nem-loopback kártyát választja (`python -c "from scapy.all import get_if_list; print(get_if_list())"`). A 12. fázishoz Linux áldozat VM kell.

### 1.2/A Fájlok

Már a repóban vannak, a helyükön:
- `inventory.yml`
- `configs/baseline.yml`
- `configs/reset.yml`
- `configs/mitigations.yml`
- `push_config.py`
- `attacker/` mappa 12 scriptje (mac_flood.py, mac_spoof.py, dhcp_starve.py, rogue_dhcp.py, arp_spoof.py, stp_takeover.py, vlan_hop_recon.py, cdp_telnet_recon.py, vlan_double_tag.py, ip_spoof.py, lldp_recon.py, icmp_redirect.py)
- `verify.py` (a repó gyökerében)

**Fontos:** A `configs/baseline.yml` S1/S2 **global + VTY szekciójában** a következő soroknak kell szerepelniük (sebezhető, de elérhető kiinduló állapot):
```yaml
- enable secret cisco123
- username admin privilege 15 secret cisco123
- line vty 0 4
- transport input telnet ssh
- password ciscotelnet
- login local
```

### 1.3 Függőségek telepítése

```bash
pip install -r requirements.txt
```

### 1.4 Gyors teszt (baseline feltöltése)

```bash
# Először csak egy eszközre (S1)
python push_config.py inventory.yml configs/baseline.yml S1
# Ellenőrzés
ssh admin@10.0.99.1
# show running-config | section line vty
# "transport input telnet ssh" kell látszódjon
```

---

## 2. Oktatói megoldókulcs — Reflexiós lap kulcskérdései

### 2.1 (Reflexiós lap 2.2) Kitöltendő: mit láttál a csomagfigyelőben (tcpdump / Wireshark)?

**Várható válasz (laborban HTTP/HTTPS forgalom esetén):**

| Protokoll | Titkosítva látszott-e? | Mit lehetett volna kiolvasni? |
|---|---|---|
| HTTP | ✗ | Jelszavas űrlapok, cookie-k, teljes URL-path, POST-adatok |
| HTTPS/TLS 1.3 | ✓ (adatrészen) | Csak SNI (domén), IP, méret, idő; tartalom NEM |
| DNS | ✗ | Minden lekérdezés (domain-nevek teljes listája) |
| DHCP | ✗ | Kliens-MAC, ajánlott IP, gateway, DNS |
| ARP | ✗ | IP↔MAC mappingek |
| Telnet | ✗ | **Jelszavak plaintextben** |

### 2.2 (Reflexiós lap 3.1) HTTPS: miért sérti az SNI a magánszférát, de nem a tartalomtitkosságot?

**Elvárt válasz (mintaadat):**

> Az **SNI** (Server Name Indication) a TLS handshake kezdetekor **plaintext-ben** kerül át a klienstől a szervernek — ez szükséges, hogy a szerver tudja, melyik tanúsítványt használja. Egy MITM pozícióban lévő megfigyelő látja ezt, tehát **tudja, hová mész** (pl. facebook.com, banking.hu), de nem látja a **tartalmat** (pl. melyik üzenetedet nézed, milyen adatokat küldesz). Ezért sérti a magánszférát (böngészési profilozás), de nem a tartalomtitkosságot. Megoldás: **ECH (Encrypted Client Hello)**.

**Fogalmazási variációk elfogadhatók**, ha a lényeg benne van: SNI = domain-leak → profilalkotás, nem = tartalom-leak.

### 2.3 (Reflexiós lap 3.3) DoH: a rogue DHCP ki tudja játszani?

**A) Ha a kliens rendszer-DNS-t használ DoH-val:**

> **Igen.** A rogue DHCP saját DNS szervert ad ki. Ha a kliens (pl. Windows, Linux) ezt fogadja el és **DoH-t használ** arra a resolver-re, akkor a MITM **látja a DNS lekérdezéseket** (mert a DoH resolver a saját szervere, amit ő kontrollál). Tehát a DoH titkossága **a resolver birtoklásától függ**. A labor 4. fázisa (rogue DHCP) ezt demonstrálja: a támadó DNS-t adj ki → a DoH sem véd, ha a resolver a támadó.

**B) Ha a kliens fix DoH-endpointot használ:**

> A MITM **blokkolhatja** a DoH lekérdezéseket (IP-level drop, DNS sinkhole), vagy **SSL-strippinget** próbálhat (ha a kliens HTTP-re engedélyezi a downgrade). **Nem tudja látni a tartalmat**, mert a böngésző a valódi resolver-rel (pl. cloudflare-dns.com) TLS alatt kommunikál. Viszont **az SNI-ből látja a domént** (pl. cloudflare-dns.com), és **blokkolhatja a hozzáférést**.

**C) Hálózatüzemeltetői oldal:**

> A DoH **centralizálja** a DNS-lekérdezéseket kevés nagy resolver-re (Google, Cloudflare, Quad9). Ez **nehezíti** a tűzfalak számára a domain-alapú szűrést (mert DoH port 443-on megy, mint sima HTTPS). A megoldás: **DoH-policy enforcement** (céges proxy + saját CA), vagy **DoH whitelist/blacklist** a klienseken. Az adatvédelmi dilemma: **felhasználói magánszféra vs. hálózatellenőrzés**.

### 2.4 (Reflexiós lap 4.2) GDPR-elvpárosítás — mintapéldák

| Elv | Hálózati vonatkozás | Laborbeli példa |
|---|---|---|
| **Adatminimalizálás** | Csak a szükséges protokolladatok rögzítése | tcpdump filter / Wireshark display filter: `port 80 or port 443`, ne minden csomag |
| **Célhoz kötöttség** | A rögzített adat csak oktatási célra használható | MITM-pozícióból nyert adat nem másolható ki USB-n |
| **Tárolási korlátozás** | Naplók csak a szükséges ideig | tcpdump/Wireshark .pcap törlése a labor végén; syslog/show-kimenetek törlése legkésőbb 1 héten belül |
| **Átláthatóság** | A demonstrációt meg kell előznie tájékoztatásnak | A hallgatók előre tudták, hogy MITM-demonstráció folyik (informed consent) |
| **Feldolgozás biztonsága** | Pszeudonimizálás, ahol lehetséges | Dokumentált MAC-címeknél csak a gyártói rész (OUI) marad, a többi maszkolva: `00:1A:2B:xx:xx:xx` |

---

## 3. Hibaelhárítási útmutató (oktatónak)

### 3.1 Gyakori problémák és megoldások

| Hiba | Ok | Megoldás |
|---|---|---|
| **`UnicodeDecodeError: 'charmap' codec can't decode ...`** (főleg Windows, magyar locale) | A YAML/JSON fájlok UTF-8 kódolásúak és tartalmaznak ékezetes karaktereket, de a Python `open()` locale-alapú kódolást használt | **Javítva:** a `push_config.py` és a `verify.py` explicit `encoding="utf-8"`-fel nyitja a fájlokat. Frissítsd a szkripteket. **Ne állítsd át a fájlt Latin-1/cp1250-re!** A repo egységesen UTF-8 (`.editorconfig`, `.gitattributes`, `tests/test_encoding.py`). Régi verzióhoz: `set PYTHONUTF8=1` (CMD) / `$env:PYTHONUTF8=1` (PowerShell) / `export PYTHONUTF8=1` |
| **`push_config.py` nem csatlakozik SSH-n** | Az eszközön nincs érvényes RSA-kulcs (a baseline nem lett feltöltve, vagy a kulcsgenerálás megszakadt) | Töltsd fel újra a baseline-t: `python push_config.py inventory.yml configs/baseline.yml` (a baseline mindhárom eszközön generál RSA-kulcsot). Ha így is hiányzik, a konzolon: `crypto key generate rsa modulus 1024` |
| **`Incompatible ssh peer (no acceptable kex algorithm)`** | Az R1 IOS-a csak SHA-1 kex-et ajánl; a paramiko ≥5.x már nem támogatja | Maradj a `requirements.txt`-ben rögzített `paramiko>=3.5,<5` verziónál. Rendszer-ssh-hoz add hozzá a `~/.ssh/config`-hoz a README „SSH kompatibilitás" szakaszában lévő blokkot |
| **Telnet próba nem működik** | A baseline `transport input telnet ssh`-t állít be; ha a 8. fázis `hardening` szekciója már fel van töltve, a VTY szándékosan SSH-only. Egyéb esetben régi konfig fut az eszközön. | Baseline alatt töltsd fel újra: `python push_config.py inventory.yml configs/baseline.yml`, majd `show running-config | section line vty`. A 8. fázis után a Telnet letiltása **várt viselkedés** — SSH-t használj. |
| **IP Source Guard minden forgalmat blokkol** | DHCP snooping még nincs bekapcsolva | Pusheld előbb a `dhcp-snooping` szekciót |
| **DAI statistics 0 dropped** | ARP forgalom nincs szimulálva | Futass `arp_spoof.py`-t újra a támadó gépen |
| **`verify.py` hibát jelez LLDP-nél** | Platformspecifikus LLDP szintaxis | Írj át a `no lldp transmit/receive` parancsokra |
| **STP port nem megy err-disabled-be** | BPDU Guard nincs aktiválva | Ellenőrizd: `spanning-tree bpduguard enable` a porton |
| **Double-tagging nem működik** | Natív VLAN még mindig 1 | Pusheld a `native-vlan-hardening` szekciót (VLAN 999) |
| **ICMP redirect nem települ route-t** | A Linux kernel alapból rejecteli | **Csak Linux PC-V-n:** `sudo sysctl -w net.ipv4.conf.all.accept_redirects=1 && sudo sysctl -w net.ipv4.conf.eth0.accept_redirects=1`. macOS/Windows áldozat helyett Linux VM |

### 3.2 Platformspecifikus szintaxisok (ellenőrizd a saját IOS-eddel)

| Funkció | Cisco IOS változat | Parancs |
|---|---|---|
| **LLDP TX/RX tiltása** | Régi (pre-15.x) | `no lldp run` (globális) |
| | Új (15.x+) | `no lldp transmit` / `no lldp receive` (interfészen) |
| **IP Source Guard** | 12.2(50)SE+ | `ip verify source` (access porton) |
| **DAI rate limit** | 15.x | `ip arp inspection limit rate 15` |
| **STP BPDU Guard** | Minden | `spanning-tree bpduguard enable` |
| **Native VLAN hardening** | Minden | `switchport trunk native vlan 999` |

---

## 4. Deployment checklist (oktató számára)

### 4.1 Labor előkészítés (2–3 órával előtte)

- [ ] Fizikai eszközök összeállítása (2× switch, 1× router, 4× PC/gép: PC-A admin, PC-V, PC-W, ATTACKER)
- [ ] Topológia bekötve (S1–S2 trunk, PC-V, PC-W, PC-A, ATTACKER)
- [ ] R1-en DHCP pool konfigurálva (VLAN 10, 172.16.10.0/24)
- [ ] PC-A (admin) IP-cím: 10.0.99.10/8, SSH elérhető
- [ ] ATTACKER (Linux / macOS / Windows) rendszergazda/root jog + scapy; Windowson Npcap, macOS-en libpcap
- [ ] **baseline.yml** feltöltve (Telnet nyitva — sebezhető kiinduló állapot)
- [ ] `verify.py` futási teszt (legalább S1-en)

### 4.2 Labor előtt 15 perc (hallgatók érkezése előtt)

- [ ] Fázisonkénti reset elérhető (`python push_config.py inventory.yml --prepare 1 --dry-run`), baseline tiszta
- [ ] A 10. fázishoz a PC-W MAC-címét **a hallgató adja meg** a push közben (oktató ne töltse ki előre)
- [ ] SSH kulcsok frissítése (ha szükséges)
- [ ] `clear mac address-table dynamic` (S1, S2)
- [ ] `clear ip dhcp snooping binding` (S1)
- [ ] `clear ip arp inspection statistics` (S1)
- [ ] Baseline konfiguráció mentése (`write memory`)

### 4.3 Labor végén (csoport átkötés előtt)

- [ ] `clear ip dhcp binding *` (R1)
- [ ] `clear ip dhcp snooping binding` (S1)
- [ ] `clear ip arp inspection statistics` (S1)
- [ ] `clear spanning-tree detected-protocols` (S1, S2)
- [ ] Baseline újbóli feltöltése (vagy manuális reset)
- [ ] **tcpdump / Wireshark .pcap fájlok törlése** (adatvédelem!)
- [ ] Hallgatók reflexiós lapjainak begyűjtése

### 4.4 Adatvédelmi checklist

- [ ] Hallgatók tájékoztatva a MITM demonstrációról (informed consent)
- [ ] Valódi felhasználói adatok NEM vannak a laborban
- [ ] Tcpdump fájlok **nem** kerülnek ki a laborból
- [ ] MAC-címek (ha dokumentálva) pszeudonimizálva (csak az OUI marad, pl. `00:1A:2B:xx:xx:xx`)
- [ ] Naplók (syslog, show-kimenetek) törlése legkésőbb 1 héten belül (a .pcap fájlok már a labor végén törlendők)

---

## 5. Fejlesztési lehetőségek (haladóknak)

### 5.1 Automatizált labor értékelés (CI/CD)

```bash
#!/bin/bash
# CI pipeline példány (Linux/macOS shell; Windowson PowerShellben ugyanez
# & .\.venv\Scripts\python.exe ... alakban, emelt szintű terminál nélkül a push/verify részhez)
echo "=== SRWE Labor Automatizált Értékelés ==="
python push_config.py inventory.yml configs/baseline.yml
sleep 30
# automatikus támadás-futtatás — pl. sudo python attacker/mac_flood.py eth0 10000 (Linux/macOS)
# Windows: & .\.venv\Scripts\python.exe attacker\mac_flood.py "Ethernet" 10000
sleep 30
python verify.py inventory.yml --json eredmeny.json
cat eredmeny.json | jq '.summary'
```

### 5.2 Ansible playbook – alternatív megközelítés

```yaml
# ansible/srwe_baseline.yml
- hosts: switches
  become: yes
  tasks:
    - name: Apply baseline config
      ios_config:
        src: baseline.yml
    - name: Save config
      ios_save:
```

### 5.3 Grafikus monitoring dashboard

- **Grafana + Prometheus + snmp_exporter** → valós idejű port statisztikák
- **Wireshark dissector plugin** → L2 támadások vizualizálása

---

## 6. Kapcsolódó anyagok

| Téma | Forrás |
|---|---|
| Cisco SRWE v7.0 Curriculum | [netacad.com](https://www.netacad.com/courses/ccna-switching-routing-wireless-essentials) |
| DHCP Snooping Deep Dive | [cisco.com/security/dhcp-snooping](https://www.cisco.com/c/en/us/support/docs/switches/catalyst-6500-series-switches/85770-configure-dhcp-guard.html) |
| DAI & ARP Inspection | [cisco.com/dai-guide](https://www.cisco.com/c/en/us/support/docs/security/52299-configure-inspection.html) |
| DoH & Privacy Debate | [ietf.org/rfc8484](https://tools.ietf.org/html/rfc8484) + [cloudflare.com/learning/dns/doe-vs-doh](https://www.cloudflare.com/learning/dns/what-is-doh/) |
| ECH (Encrypted Client Hello) | [rfc8484bis](https://datatracker.ietf.org/doc/html/draft-ietf-tls-esni) |

---

## 7. Kontakt és visszajelzés

Ha hibát találsz a dokumentumban, vagy fejlesztést javasolsz:

- **GitHub Issues** (ha a labor repo-ban van)
- **Email**: [oktatas@intezetet.hu](mailto:oktatas@intezetet.hu)
- **Verziókezelés**: A laborcsomag jelenlegi verziója `v3.10` (lásd `AGENTS.md`) — a változtatási napló ott és a GitHub commit message-ekben található


