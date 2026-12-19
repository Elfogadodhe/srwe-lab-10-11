# SRWE Modul 10–11 — Hallgatói Feladatlap (VÉGLEGES, 12 fázis)
## 12 Layer 2 támadás és védelem | Python automatizálással

**Kitöltendő a labor során | A fázisszámok megegyeznek az összevont labor könyv (`srwe-labor-konyv.md`) fázistáblájával**

---

## 0. Alapadatok

| Elem | Kitöltendő |
|---|---|
| Hallgató neve | _________________________ |
| Neptun/azonosító | _________________________ |
| Laborvezető | _________________________ |
| Labor dátuma | _________________________ |
| Partner neve (ha van) | _________________________ |

---

## Platformi előkészületek (Windows / Linux / macOS)

A feladatlap parancsai **platform-semlegesek**: a `<IFACE>` jelöli a laborhálózathoz csatlakozó kártyát. A pontos nevet minden rendszeren ezzel nézheted meg:

```bash
python -c "from scapy.all import get_if_list; print(get_if_list())"
```

| Platform | `<IFACE>` példa | Jog a támadó szkriptekhez | Előfeltétel (scapy) | Venv aktiválása |
|---|---|---|---|---|
| Linux | `eth0`, `ens33` | `sudo` | root vagy `CAP_NET_RAW` | `source .venv/bin/activate` |
| macOS | `en0` | `sudo` | `brew install libpcap` | `source .venv/bin/activate` |
| Windows | `Ethernet` | emelt szintű PowerShell/CMD | **Npcap** (WinPcap API-kompatibilis mód) | `.venv\Scripts\Activate.ps1` |

**Támadó parancsok értelmezése.** A `sudo python attacker/<szkript>.py <IFACE> ...` alak Linux/macOS-ra vonatkozik. Windowson ugyanaz emelt szintű PowerShellben:

```powershell
& .\.venv\Scripts\python.exe attacker\<szkript>.py "Ethernet" ...
```

Ha Linux/macOS-en a `sudo` miatt `ModuleNotFoundError: scapy`-t kapsz, a venv Pythonjának teljes útját használd: `sudo .venv/bin/python attacker/<szkript>.py <IFACE> ...`.

**Megfigyelő parancsok.** Linux/macOS: `sudo tcpdump -i <IFACE> ...`; Windows: Wiresharkban a Display filter (`arp`, `icmp`, `bootp`), vagy `tshark -i "Ethernet" -f icmp`. A könyvben szereplő `tcpdump`-parancsok Windowson a megadott Wireshark-szűrővel egyenértékűek.

**Kódolás.** A repository egységesen **UTF-8**. Ha Windowson `UnicodeDecodeError: 'charmap' codec...` hibát kapsz, **ne** mentd át a fájlt Latin-1/cp1250-re — frissítsd a szkripteket (explicit `encoding="utf-8"`), illetve régi verzióhoz használj `PYTHONUTF8=1`-et.

---

## Fázis 0 — Alapkonfiguráció (baseline) feltöltése

Minden fázist tiszta kiinduló állapotról indítunk. A fázis előtt futtasd:

```bash
python push_config.py inventory.yml --prepare <N>   # N = az aktuális fázis száma (1–12)
```

Ez a parancs: reset → baseline → az 1..N-1 fázisok védelmei (a fázisonkénti egymásra-hatás kizárása). Az első fázishoz (vagy csak a sebezhető alapállapothoz) elég:

```bash
python push_config.py inventory.yml configs/baseline.yml
```

| Eszköz | IP-cím | SSH-elérés (I/N) | Telnet-elérés (I/N) | Megjegyzés |
|---|---|---|---|---|
| S1 | 10.0.99.1 | _____ | _____ | ________ |
| S2 | 10.0.99.2 | _____ | _____ | ________ |
| R1 | 10.0.99.254 | _____ | _____ | ________ |

**Kérdés:** Miért nem kapcsolunk be a baseline-ban egyetlen védelmet sem?

```
_________________________________________________________________________
```

---

## Fázis 1 – MAC address table overflow (MAC flooding)

**Támadás:** `sudo python attacker/mac_flood.py <IFACE> 10000`

**Megfigyelés (S1):** `show mac address-table count`

| Metrika | Támadás előtt | Támadás után |
|---|---|---|
| Bejegyzések száma | ______ | ______ |
| Szabad bejegyzések | ______ | ______ |
| Teljes kapacitás | ______ | ______ |

**Megfigyelés (PC‑V):** a támadás **előtt** indíts csomagfigyelőt: `sudo tcpdump -i <IFACE> -n ether host <GW‑MAC>` (macOS: `en0`; Windows/Wireshark: `ether host <GW‑MAC>`). A szűrő a gateway MAC‑ét forrásként és célként is illeszti, így a véletlen MAC‑ekre visszaküldött ICMP‑válaszokat is mutatja. `<GW‑MAC>` = az R1 Gi0/1 MAC‑címe (`show interfaces GigabitEthernet0/1 | include Hardware`), vagy a PC‑V-n `ping 172.16.10.1` után az `arp -a` alapján. A szkript induláskor is kiírja a feloldott cél MAC‑et.

| Metrika | Támadás előtt | Támadás után |
|---|---|---|
| PC‑V-n látott, nem neki címzett keretek száma | ______ | ______ |

**Kérdés 1:** Mit tapasztalsz a CAM-tábla szabad kapacitásában a támadás után?

```
_________________________________________________________________________
```

**Kérdés 1/B:** Miért nem lenne bizonyíték, ha a támadó broadcast cél‑MAC‑et használna?

```
_________________________________________________________________________
```

**Kérdés 2:** Mi történik a switchsel, ha a CAM-tábla megtelik? Hogyan érinti ez a biztonságot?

```
_________________________________________________________________________
_________________________________________________________________________
```

**Védelem:** `python push_config.py inventory.yml configs/mitigations.yml port-security`

**Ellenőrzés (S1):** `show port-security` és `show port-security interface fa0/3`

| Paraméter | Fa0/1 (áldozat) | Fa0/3 (támadó) |
|---|---|---|
| Port Security állapot | __________ | __________ |
| Maximum MAC-cím | __________ | __________ |
| Violation mód | __________ | __________ |
| Sticky MAC | __________ | __________ |

**Újratámadás:** `sudo python attacker/mac_flood.py <IFACE> 10000`

**Kérdés:** Miért hiúsult meg most a támadás?

```
_________________________________________________________________________
_________________________________________________________________________
```

**Önértékelés (1–5):** ______

---

## Fázis 2 – MAC spoofing

**Támadás:** `sudo python attacker/mac_spoof.py <IFACE> <PC-V-MAC>`

**Megfigyelés (S1):** `show port-security` + syslog üzenet.

**Kérdés:** Milyen violation-lépést váltott ki a spoofolt MAC, és melyik porton?

```
_________________________________________________________________________
```

**Visszaállítás:** hogyan engeded újra az err-disabled portot? Írd ki a parancsokat!

```
_________________________________________________________________________
_________________________________________________________________________
```

**Önértékelés (1–5):** ______

---

## Fázis 3 – DHCP starvation

**Támadás:** `sudo python attacker/dhcp_starve.py <IFACE> 250`

**Megfigyelés (R1):** `show ip dhcp binding`

**Kérdés:** Hány DHCP-kötés keletkezett? Valódi vagy hamis többségben?

```
_________________________________________________________________________
```

**Megfigyelés (PC-V):** új DHCP-kérés — Linux: `sudo dhclient -v eth0`; macOS: `sudo ipconfig set en0 DHCP`; Windows: `ipconfig /renew` (emelt szintű terminál). Sikeres? _____ Miért nem?

```
_________________________________________________________________________
```

**Védelem:** `python push_config.py inventory.yml configs/mitigations.yml dhcp-snooping`

**Ellenőrzés (S1):** `show ip dhcp snooping` és `show ip dhcp snooping binding`

| Interfész | Trust? | Rate limit? | Állapot |
|---|---|---|---|
| Gi0/1 (R1/DHCP) | _____ | _____ | _____ |
| Fa0/24 (S2 trunk) | _____ | _____ | _____ |
| Fa0/3 (támadó) | _____ | _____ | _____ |
| Fa0/1 (PC-V) | _____ | _____ | _____ |

**Újratámadás + kérdés:** Mi változott a támadó porton a DHCP-üzenetek sorsában?

```
_________________________________________________________________________
_________________________________________________________________________
```

**Önértékelés (1–5):** ______

---

## Fázis 4 – DHCP spoofing (rogue DHCP)

**Támadás:** `sudo python attacker/rogue_dhcp.py <IFACE>` — majd PC-V-n új címkérés:

| Platform | DHCP renew |
|---|---|
| Linux | `sudo dhclient -r eth0 && sudo dhclient -v eth0` |
| macOS | `sudo ipconfig set en0 DHCP` |
| Windows | `ipconfig /release` then `ipconfig /renew` (emelt szintű terminál) |

**Megfigyelés (PC-V):** a gateway és a DNS:

| Platform | Parancs |
|---|---|
| Linux | `ip route get 8.8.8.8` és `cat /etc/resolv.conf` |
| macOS | `route -n get 8.8.8.8` és `scutil --dns` |
| Windows | `ipconfig` (Default Gateway, DNS-szerverek) 

**Kérdés:** Ki a kiosztott gateway és DNS? Egyezik-e a legitim 172.16.10.1-gyel? _____

**Mit jelent ez a pozícióból adódóan (hova kerül a PC-V forgalma)?**

```
_________________________________________________________________________
_________________________________________________________________________
```

**Védelem:** a `dhcp-snooping` szekció már aktív a 3. fázisból.

**Ellenőrzés (S1):** `show ip dhcp snooping binding` — csak legitim lease van?

**Kérdés:** A rogue OFFER-eket miért dobta el a switch, és milyen porton?

```
_________________________________________________________________________
_________________________________________________________________________
```

**Önértékelés (1–5):** ______

---

## Fázis 5 – ARP poisoning (kétirányú MITM)

**Támadás:** `sudo python attacker/arp_spoof.py <IFACE> <PC-V-IP> 172.16.10.1` (a PC-V IP-jét Linuxon `ip addr show`, Windowson `ipconfig` alapján olvasd le — DHCP miatt nem garantáltan `.20`)

**Megfigyelés (PC-V):** `arp -a | grep 172.16.10.1` (Linux/macOS) vagy `arp -a | findstr 172.16.10.1` (Windows CMD) / `Get-NetNeighbor -IPAddress 172.16.10.1` (PowerShell)

**Kérdés:** Milyen MAC-cím tartozik a gateway-hez? Egyezik-e a támadó MAC-jével? _____

**Védelem:** `python push_config.py inventory.yml configs/mitigations.yml dai`

**Ellenőrzés (S1):** `show ip arp inspection statistics vlan 10`

**Kérdés:** Nő-e az eldobott (dropped) ARP-csomagok száma? Mennyivel?

```
_________________________________________________________________________
```

**Újratámadás + kérdés:** Megváltozott-e a PC-V ARP-táblája? Miért / miért nem?

```
_________________________________________________________________________
_________________________________________________________________________
```

**Önértékelés (1–5):** ______

---

## Fázis 6 – STP manipuláció

**Támadás:** `sudo python attacker/stp_takeover.py <IFACE>` (a BPDU 802.3/LLC keretként megy ki; a scapy-s módszer Linuxon, macOS-en és Windowson is használható).

**Megfigyelés (S1):** `show spanning-tree root`

**Kérdés:** Ki a root bridge a támadás alatt? MAC-cím?

```
_________________________________________________________________________
```

**Védelem:** `python push_config.py inventory.yml configs/mitigations.yml stp-guard`

**Ellenőrzés (S1):** `show spanning-tree summary` és `show interfaces status err-disabled`

**Kérdés:** Melyik port került err-disabled állapotba, és melyik védelem lépett működésbe (BPDU Guard / Root Guard)?

```
_________________________________________________________________________
_________________________________________________________________________
```

**Port helyreállítása — írd ki a parancsokat:**

```
_________________________________________________________________________
_________________________________________________________________________
```

**Önértékelés (1–5):** ______

---

## Fázis 7 – VLAN hopping és DTP

**Felderítés:** `sudo python attacker/vlan_hop_recon.py <IFACE>`

**Kérdés:** Láttál DTP-keretet? Mit jelent ez a port működési módjára nézve?

```
_________________________________________________________________________
```

**Védelem:** `python push_config.py inventory.yml configs/mitigations.yml vlan-hop`

**Ellenőrzés (S1):** `show interfaces fa0/3 switchport` és `show interfaces status`

**Kérdések:** A Fa0/3 üzemmódja? ___________ | DTP-egyeztetés? ___________
A nem használt portok (pl. Fa0/4) állapota? Miért fontos ez?

```
_________________________________________________________________________
_________________________________________________________________________
```

**Önértékelés (1–5):** ______

---

## Fázis 8 – CDP felderítés és Telnet

**Felderítés:** `sudo python attacker/cdp_telnet_recon.py <IFACE> 10.0.99.1`

**Kérdés:** Milyen információkat árult el a CDP a switchről? (Sorolj fel hármat!)

```
1. ______________________________  2. ______________________________  3. ______________________________
```

**Telnet próba eredménye (baseline-ban):** _______________________

**Védelem:** `python push_config.py inventory.yml configs/mitigations.yml hardening`

**Ellenőrzés (S1):** `show cdp`, `show ip ssh`, `show running-config | section line vty`

| Paraméter | Baseline | Hardening után |
|---|---|---|
| CDP fut? | _____ | _____ |
| SSH-verzió | _____ | _____ |
| VTY-átvitel | _____ | _____ |

**Telnet próba újra:** `telnet 10.0.99.1` (ha a kliens nincs telepítve: Linux/macOS `nc -zv 10.0.99.1 23`, Windows PowerShell `Test-NetConnection 10.0.99.1 -Port 23`) — Sikerül-e csatlakozni? Miért?

```
_________________________________________________________________________
```

**Önértékelés (1–5):** ______

---

## Fázis 9 – 802.1Q double-tagging

**Támadás:** `sudo python attacker/vlan_double_tag.py <IFACE> 172.16.20.10`

**Megfigyelés (PC-W, VLAN 20):** Linux/macOS `sudo tcpdump -i <IFACE> -n icmp`; Windows Wireshark display filter: `icmp`

**Kérdés:** Megérkezett-e az ICMP echo request a VLAN 10-es támadótól? _____

**Magyarázd el a double-tagging elvét:** mit tesz a külső tag a trunkon, és mit értelmez a második switch?

```
_________________________________________________________________________
_________________________________________________________________________
```

**Védelem:** `python push_config.py inventory.yml configs/mitigations.yml native-vlan-hardening`

**Ellenőrzés (S1):** `show interfaces trunk` — Natív VLAN előtte / utána: ______ / ______

**Újratámadás + kérdés:** Eljutott-e a keret a VLAN 20-ba? Miért nem?

```
_________________________________________________________________________
_________________________________________________________________________
```

**Kérdés:** Miért csak egyirányú ez a támadás?

```
_________________________________________________________________________
```

**Önértékelés (1–5):** ______

---

## Fázis 10 – IP spoofing

**Támadás:** `sudo python attacker/ip_spoof.py <IFACE> 172.16.10.50`

**Kérdés:** A hamis 172.16.10.50 szerepel-e a DHCP snooping binding táblában? _____

**Miért nem fogja meg a DHCP snooping önmagában ezt a forgalmat?**

```
_________________________________________________________________________
_________________________________________________________________________
```

**Védelem (csak a dhcp-snooping után!):** `python push_config.py inventory.yml configs/mitigations.yml ip-source-guard`

> **Hallgatói feladat (kötelező):** a PC-W statikus IP-t használ (nincs DHCP-bindingja). Ezért a `--prepare 10` és az `ip-source-guard` feltöltésekor a Python szkript **bekéri a PC-W NIC MAC-címét** — ezt neked kell megadnod.
> Olvasd le a MAC-et: Linux/macOS `ip link show` / `ifconfig`, Windows `ipconfig /all` („Physical Address"), majd írd be, amikor a szkript kéri (pl. `aa:bb:cc:dd:ee:ff`). A szkript ezt statikus source-bindingként állítja be az S2 Fa0/1-re, hogy az `ip verify source` ne dobja el a PC-W jogos forgalmát.

**Ellenőrzés (S1):** `show ip verify source` és `show ip source binding`

| Interfész | Filter-type | Filter-mode | Állapot |
|---|---|---|---|
| Fa0/1 | __________ | __________ | _____ |
| Fa0/3 | __________ | __________ | _____ |

**Ellenőrzés (S2, PC-W statikus binding):** `show ip source binding` és `show ip verify source` — szerepel-e a 172.16.20.10 statikus binding a Fa0/1-en? _____

**Újratámadás + kérdés:** Elfordul-e a hamis forrású csomag? Melyik táblát ellenőrzi a switch hozzá?

```
_________________________________________________________________________
_________________________________________________________________________
```

**Önértékelés (1–5):** ______

---

## Fázis 11 – LLDP felderítés

**Felderítés:** `sudo python attacker/lldp_recon.py <IFACE> --inject`

**Kérdés:** Láttál LLDPDU-t? Mit árul el az LLDP a hálózatról? (Három elem!)

```
1. ______________________________  2. ______________________________  3. ______________________________
```

**Védelem:** `python push_config.py inventory.yml configs/mitigations.yml lldp-hardening`

**Ellenőrzés (S1):** `show lldp interface FastEthernet0/1` — Tx: _____ Rx: _____

**Kérdés:** Sorolj fel két különbséget a CDP és az LLDP között! (tulajdonos, szabvány, hatókör)

```
1. ______________________________________________  2. ______________________________________________
```

**Önértékelés (1–5):** ______

---

## Fázis 12 – ICMP redirect (gateway MITM)

**Előkészület (PC-V, CSAK LINUX!):** `sudo sysctl -w net.ipv4.conf.all.accept_redirects=1 && sudo sysctl -w net.ipv4.conf.eth0.accept_redirects=1`

> macOS-en és Windowson nincs linuxos `sysctl`; a 12. fázishoz használj **Linux áldozat VM-et**. A támadógép lehet Windows, Linux vagy macOS.

**Kérdés:** Miért tiltja ezt alapértelmezetten a modern Linux-kernel? Miről árulkodik ez a beállítás?

```
_________________________________________________________________________
_________________________________________________________________________
```

**Támadás:** `sudo python attacker/icmp_redirect.py <IFACE> <PC-V-IP> 172.16.10.1` (a PC-V IP-jét Linuxon `ip addr show`, Windowson `ipconfig` alapján olvasd le — DHCP miatt nem garantáltan `.20`)

**Megfigyelés (PC-V):** Linux `ip route get 8.8.8.8`, macOS `netstat -rn`, Windows `route print` — Települt-e a támadón át vezető route? _____

**Védelem:** `python push_config.py inventory.yml configs/mitigations.yml icmp-redirect`

**Ellenőrzés (R1):** `show ip interface GigabitEthernet0/1.10 | include redirects` — Kimenet: _______________

**Újratámadás + kérdés:** Települ-e most a redirect-route? Miért nem?

```
_________________________________________________________________________
_________________________________________________________________________
```

**Kérdés:** Hasonlítsd össze az ARP-poisoning-MITM-t (5. fázis) és az ICMP-redirect-MITM-t: milyen extra feltétele van az utóbbinak a kliens oldalon?

```
_________________________________________________________________________
_________________________________________________________________________
```

**Önértékelés (1–5):** ______

---

## Automatikus ellenőrzés (a labor végén)

```bash
python verify.py inventory.yml
```

**Eredmények átmásolása** (a `verify.py` összesen 30 ellenőrzést futtat a 12 fázis védelmeire; az alábbi sorok ezek csoportjai):

| Ellenőrzés | Várt | Tényleges | OK (I/N) |
|---|---|---|---|
| Port Security aktív, sticky MAC (S1, S2) | Igen | _____ | ___ |
| DHCP Snooping aktív, trust-ok megfelelőek | Igen | _____ | ___ |
| DAI aktív VLAN 10-en | Igen | _____ | ___ |
| BPDU Guard / Root Guard aktív | Igen | _____ | ___ |
| DTP tiltva, natív VLAN = 999 | Igen | _____ | ___ |
| CDP letiltva, SSHv2-only, VTY csak SSH (S1, S2) | Igen | _____ | ___ |
| IP Source Guard aktív | Igen | _____ | ___ |
| LLDP TX/RX letiltva user-portokon | Igen | _____ | ___ |
| ICMP redirect letiltva (R1, VLAN 10 és 20 alinterfész) | Igen | _____ | ___ |

**Átment ellenőrzések:** ___ / 30

**Teljesített fázisok száma:** ___ / 12

**Laborvezető aláírása:** ____________________ **Dátum:** ______________

---

## Záró reflexiós kérdések

**1. Melyik támadás volt a legmeglepőbb számodra, és miért?**

```
_________________________________________________________________________
_________________________________________________________________________
```

**2. Miért nem elég egyetlen védelem? Nevezz meg három támadást, amit a port security egymagában NEM véd ki!**

```
1. ______________  2. ______________  3. ______________
```

**3. Hogyan kapcsolódnak ezek a Layer 2-védelmek a magasabb rétegek adatvédelméhez (HTTP, HTTPS, DNS, DoH)?**

```
_________________________________________________________________________
_________________________________________________________________________
_________________________________________________________________________
```

**4. Adatvédelmi dilemma: ha a laborban valós felhasználói forgalmat fogtunk volna, hogyan kellett volna eljárni?**

```
_________________________________________________________________________
_________________________________________________________________________
_________________________________________________________________________
```

*A protokoll- és adatvédelmi mélyelemzés a külön reflexiós és adatvédelmi lapon folytatódik.*
