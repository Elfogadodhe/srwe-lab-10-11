# Packet Tracer kompatibilitás — SRWE 10–11 labor

> **Cél:** megmutatni, mely labor-elemek játszhatók el Cisco **Packet Tracerben**,
> melyek igényelnek valós IOS-t / GNS3-t / EVE-NG-t / CML-t, és hol kell a
> konfigurációt vagy a megfigyelést adaptálni. A táblázat **iránymutató**, mert a
> támogatottság Packet Tracer-verziónként változik — a labor előtt mindig
> ellenőrizd a saját verziódon (CLI-ben `?`, illetve a parancs beadása után a
> hibaüzenet).

## 1. Gyors összefoglaló

- **Topológia, VLAN-ok, trunk, port security, DHCP snooping, DAI, BPDU/Root Guard,
  VTP:** Packet Tracerben jellemzően működnek.
- **A scapy-s támadószkriptek NEM futnak Packet Tracerben.** A PT egy szimulátor,
  nem ad raw socketet. A támadásokat vagy valós/emulált (GNS3/EVE-NG/CML) környezetben,
  külső ATTACKER gépről (Linux, macOS vagy Windows + Npcap) kell futtatni, vagy PT-ben a beépített eszközökkel kell
  helyettesíteni (lásd 3. pont).
- **IPv6 RA Guard, DHCPv6 Guard, `vlan dot1q tag native`, LLDP finomhangolás:**
  Packet Tracerben többnyire nem (vagy csak részben) támogatott → ezekhez valós IOS
  vagy emulátor kell.

## 2. Fázisonkénti támogatottság

Jelmagyarázat: **Igen** = jellemzően működik; **Részben** = verziófüggő / korlátozott;
**Nem** = PT-ben nem (vagy nem értelmesen) elérhető.

| Fázis | Támadás | Védelem / parancs | PT | Megjegyzés |
|---|---|---|---|---|
| 1 | MAC flood | `switchport port-security` | Igen | A flood magát PT-ben nehéz hitelesen szimulálni; a védelem konfigurálható és `show`-val ellenőrizhető. |
| 2 | MAC spoofing | `port-security ... sticky` | Igen | Sticky MAC tanulás működik. |
| 3 | DHCP starvation | `ip dhcp snooping` + `limit rate` | Részben | Snooping igen; a tömeges starvation valós forgalmat igényel. |
| 4 | Rogue DHCP | `ip dhcp snooping trust` | Részben | Rogue szervert PT-ben nehéz létrehozni; a trust/untrust viselkedés konfigolható. |
| 5 | ARP poisoning | `ip arp inspection vlan` | Igen | DAI és statisztika jellemzően elérhető; a támadó ARP-t valós gépről küldd. |
| 6 | STP root takeover | `bpduguard`, `guard root` | Igen | BPDU Guard/Root Guard támogatott. |
| 7 | VLAN hopping (DTP) | `switchport nonegotiate`, fix access | Igen | DTP-viselkedés PT-ben egyszerűsített, de a védelem ellenőrizhető. |
| 8 | CDP + Telnet | `no cdp run`, `transport input ssh`, `ip ssh version 2` | Igen | SSH-kulcsgenerálás (`crypto key generate rsa`) működik. |
| 9 | 802.1Q double-tagging | `switchport trunk native vlan 999` + pruning | Részben | A natív VLAN állítható; a dupla tagelt keret injektálása valós gépet igényel. `vlan dot1q tag native` jellemzően **nem** elérhető. |
| 10 | IP spoofing | `ip verify source` (IPSG) | Részben | Újabb PT-verziókban elérhető; régebbiekben hiányozhat. |
| 11 | LLDP recon | `no lldp transmit/receive` | Nem / Részben | A PT LLDP-támogatása erősen korlátozott; valós IOS javasolt. |
| 12 | ICMP redirect | `no ip redirects` | Részben | A parancs a routeren beadható; a redirect viselkedés szimulációja pontatlan lehet. |

### Roadmap (13–16. fázis) PT-vonatkozása

| Fázis | Támadás | PT |
|---|---|---|
| 13 | HSRP/VRRP/GLBP eltérítés | Részben — HSRP konfigurálható, a takeover szimulációja korlátozott. |
| 14 | IPv6 RA spoofing | Nem — `ipv6 nd raguard` általában nem támogatott. |
| 15 | DHCPv6 starvation/spoofing | Nem — `ipv6 dhcp guard` általában nem támogatott. |
| 16 | VTP injection | Igen — VTP és `vtp mode transparent` konfigurálható; az injektálás valós/emulált környezetet igényel. |

## 3. Hogyan támadjunk Packet Tracerben?

A PT nem futtat scapy-t, ezért három reális út van:

1. **Valós / emulált mag, PT csak demonstracióra:** a támadásokat GNS3/EVE-NG/CML
   vagy fizikai eszközökön futtatod, a PT-t csak a topológia és a védelmi konfig
   bemutatására használod.
2. **PT + külső Linux VM híd:** a PT `Cloud`/`PT-Empty` eszközével és a host gép
   hálózati áthidalásával (bridge) egy Linux VM-et kötsz a virtuális switchhez.
   Ez platformonként (VMware/VirtualBox/hypervisor) eltérő, és a L2-átengedést
   (promiscuous/trunk) külön be kell állítani.
3. **Beépített helyettesítés:** ahol lehet, a támadást PT-n belül szimuláld
   (pl. statikus ARP-bejegyzés, hamis DHCP-pool, kézi STP-prioritás), és a
   tanulságot a `show`-kimeneteken keresztül vond le. Ez oktatásilag hasznos,
   de nem azonos a valódi csomaginjektálással.

## 4. Ismert eltérések és buktatók

- **`show`-kimenet formátuma** eltérhet a valós IOS-től → a `verify.py` regexei
  bukhatnak. Ilyenkor `--verbose`-szal nézd meg a nyers kimenetet, és igazítsd a
  mintát (vagy használd valós IOS-t az ellenőrzéshez).
- **`crypto key generate rsa`**: a PT-ben is működik, de a kulcsméret/támogatott
  algoritmusok eltérhetnek. SSH-hoz előbb `ip domain-name` kell.
- **DAI statisztika**: a „dropped" számláló csak tényleges ARP-forgalom mellett nő;
  PT-ben a támadó ARP-t külső gépről küldd, különben 0 marad.
- **IPSG** a DHCP snooping binding-táblára épül → a sorrend (előbb snooping, utána
  IPSG) PT-ben is kötelező, különben minden user-forgalom elesik.
- **Natív VLAN / double-tagging**: a `vlan dot1q tag native` hiányában a NATIVE_BLACKHOLE
  (VLAN 999) módszert használd, és a dupla tagelt keretet valós gépről küldd.
- **IPv6-os védelmek** (RA Guard, DHCPv6 Guard) hiányozhatnak → ezekhez valós IOS
  vagy emulátor kell.

## 5. Javasolt munkafolyamat

1. **PT-ben:** építsd fel a topológiát és a sebezhető baseline-t kézzel (a
   `configs/baseline.yml` parancsait követve), majd játszd végig a konfigurálható
   védelmeket.
2. **Valós/emulált környezetben:** futtasd a `push_config.py`-t és a scapy-s
   támadószkripteket, és ott futtasd a `verify.py`-t is — ez adja a hiteles
   támadás→védelem→újratámadás élményt.
3. **Oktatásban:** a PT kiváló a topológia és a CLI-gyakorlás szemléltetésére; a
   tényleges L2-támadásokat külön, izolált laborban mutasd be.

> **Biztonsági emlékeztető:** a támadó szkripteket kizárólag izolált, oktatási célú
> szegmensen futtasd — soha éles vagy intézményi hálózaton.
