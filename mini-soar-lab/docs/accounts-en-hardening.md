# Persoonlijke accounts en hardening van het management (deel 16)

Versie 0.5 lost de twee laatste restrisico's van niveau **middel** uit het [threat model](threat-model.md#6-samenvatting-van-de-restrisicos) op:

| Restrisico | Bedreigingen | Oplossing in versie 0.5 |
|---|---|---|
| Eén gedeeld admin-token: een goedkeuring is niet aan een persoon te koppelen | S-5, R-1 | **persoonlijke accounts** met een rol, en het **vier-ogenprincipe** |
| wazuh en soar zitten in één subnet; hun verkeer wordt niet gefilterd door pfSense | S-1, D-1 | **ufw op wazuh** (soar had al ufw), en een smallere **LAN-regel in pfSense** |

**Status:** in het lab uitgevoerd op 02/12/2026 (L20–L26, AppSec-controle 32/32), en met 75 unittests getest.

## 1. Persoonlijke accounts

### Rollen

| Recht | lezer | analist | admin |
|---|:---:|:---:|:---:|
| cases, alerts en acties lezen | ✓ | ✓ | ✓ |
| CTI opvragen bij AbuseIPDB | – | ✓ | ✓ |
| blokkering voorstellen, goedkeuren, weigeren, opheffen | – | ✓ | ✓ |
| een **eigen** voorstel goedkeuren (vier-ogenprincipe overschrijven) | – | – | ✓, en dat staat in de audittrail |

Het Wazuh- en het fixture-token geven nooit leesrechten; ze kunnen alleen alerts insturen.

### Vier-ogenprincipe
Een analist die zelf een blokkering voorstelt, kan ze niet zelf goedkeuren. Een andere analist of een admin moet dat doen. Een admin mag het overschrijven, maar dan staat in de audittrail *vier-ogenprincipe overschreven door admin*. Voorstellen van het **systeem** (hoog risico) mag elke analist goedkeuren: er is dan al een tweede "paar ogen", het risicomodel.

Zo is een blokkering altijd het werk van twee partijen, en kan één gecompromitteerd account niet alleen de firewall sturen (zie R-1 en S-5 in het threat model).

### Hoe het werkt

| Onderdeel | Ontwerp |
|---|---|
| Token | 256 bit willekeurig (`secrets.token_hex(32)`), één keer getoond bij het aanmaken |
| Opslag | `/etc/minisoar/accounts.json` (`root:minisoar`, `0640`) bevat alleen **naam, rol en SHA-256** van het token, nooit het token zelf |
| Vergelijken | de hash van het aangeboden token wordt met **alle** accounts vergeleken met `hmac.compare_digest`, altijd volledig (constante tijd) |
| Beheer | `deploy/manage-accounts.sh add | rotate | remove | list`; het script controleert het bestand met dezelfde code als de dienst, schrijft het atomair weg en herstart de dienst |
| Audittrail | `actions.proposed_by`, `decided_by` en `ended_by` (databank versie 4) en elk event met naam en rol |
| Gedeeld admin-token | blijft bestaan als **noodtoegang** (`gedeeld-admin`), maar zodra er persoonlijke accounts zijn, wordt het **alleen nog vanaf soar zelf** (127.0.0.1) aanvaard, niet over het netwerk |
| Dashboard | toont *naam · rol* bovenaan, verbergt knoppen die je rol niet mag gebruiken, toont *Beslist door*. De API controleert alles opnieuw: verborgen knoppen zijn gemak, geen beveiliging. |

### Token doorgeven
Het token verschijnt één keer in de terminal op soar. Kopieer het meteen naar een wachtwoordbeheerder (bv. die van de browser of KeePassXC) en voer daarna `clear` uit. Nooit via chat, e-mail, Git of een screenshot. Ben je een token kwijt of is het gelekt: `manage-accounts.sh rotate <naam>`. Het oude werkt dan meteen niet meer.

## 2. Hardening van het management-netwerk

### ufw op wazuh
`deploy/wazuh/setup-ufw-wazuh.sh` laat binnenkomend alleen dit toe:

| Poort | Vanaf | Waarvoor |
|---|---|---|
| 22/tcp | 10.10.40.10 | beheer (SSH) |
| 443/tcp | 10.10.40.10 | Wazuh-dashboard |
| 1514/tcp, 1515/tcp | 10.10.30.0/24 | Wazuh-agents (events en registratie) |

Alles op 127.0.0.1 (indexer, Wazuh-API) blijft lokaal. Uitgaand blijft open, onder andere voor de Integrator naar soar. Het script zet ufw na **5 minuten automatisch weer uit** tenzij je bevestigt dat SSH en het dashboard nog werken; zo sluit je jezelf nooit buiten.

### Smallere LAN-regel in pfSense
Vandaag mag het management-netwerk alles (*Default allow LAN to any*). Nieuw: het management mag naar de labsegmenten alleen nog **SSH en ping**; naar internet en naar pfSense zelf blijft alles zoals het was.

## 3. Stappen in het lab

Nodig: pfSense, wazuh, soar, attack en server. `ben` en `timo` zijn de gebruikers op soar en wazuh, en ook de namen van de accounts hieronder: pas ze aan aan jullie team.

### Stap 1: versie 0.5 naar soar
In PowerShell, in je clone (`mini-soar-lab`):
```powershell
scp -r minisoar ben@10.10.40.30:~/minisoar-v05
```
Op **soar**:
```bash
sudo bash ~/minisoar-v05/deploy/update.sh
```
`update.sh` maakt eerst een back-up van de databank; bij het starten krijgt die databank twee extra kolommen (versie 4). Het dashboard werkt nog met het gedeelde admin-token tot je het eerste persoonlijke account aanmaakt.

### Stap 2: accounts aanmaken
Op **soar**, één per persoon:
```bash
sudo bash ~/minisoar-v05/deploy/manage-accounts.sh add timo admin
sudo bash ~/minisoar-v05/deploy/manage-accounts.sh add ben analist
sudo bash ~/minisoar-v05/deploy/manage-accounts.sh add docent lezer
sudo bash ~/minisoar-v05/deploy/manage-accounts.sh list
```
Na elke `add` toont het script eerst de controle (`{"naam":"timo","rol":"admin",…}`) en dan het token in een kader. Kopieer het naar je wachtwoordbeheerder en voer `clear` uit.

### Stap 3: aanmelden
Open `https://10.10.40.30`, klik op **Afmelden** en meld je aan met het token van **timo**. Rechtsboven staat nu **timo · admin**. Doe hetzelfde in een privévenster met **docent**: daar staat *alleen lezen* bij de acties, en in een casedetail *Je rol (lezer) mag geen blokkering voorstellen*.

### Stap 4: ufw op wazuh
In PowerShell:
```powershell
scp minisoar\deploy\wazuh\setup-ufw-wazuh.sh timo@10.10.40.20:~
```
Op **wazuh**:
```bash
sudo bash ~/setup-ufw-wazuh.sh
```
Test wat het script vraagt (een nieuw SSH-venster en het Wazuh-dashboard) en typ dan `ja`. Controle vanaf **soar**: soar mag niet meer via SSH naar wazuh, want dat is alleen voor de beheerder.
```bash
nc -zv -w 3 10.10.40.20 22
```
Verwacht: *timed out*. Op **wazuh** moet de agent nog actief zijn:
```bash
sudo /var/ossec/bin/agent_control -l
```

### Stap 5: LAN-regel in pfSense
In `https://10.10.40.1`:
1. **Firewall → Aliases → Add**: naam `LAB_SEGMENTS`, type *Network(s)*, netwerken `10.10.20.0/24` en `10.10.30.0/24`, beschrijving *Aanvals- en serversegment*. **Save**.
2. **Firewall → Rules → LAN**. Voeg drie regels toe **boven** *Default allow LAN to any rule* (knop **Add** met de pijl omhoog):

   | Actie | Protocol | Bron | Bestemming | Poort | Beschrijving |
   |---|---|---|---|---|---|
   | Pass | TCP | LAN subnets | `LAB_SEGMENTS` | 22 (SSH) | Beheer: SSH naar attack en server |
   | Pass | ICMP (echo request) | LAN subnets | `LAB_SEGMENTS` | – | Beheer: ping |
   | Block | any | LAN subnets | `LAB_SEGMENTS` | – | Management niet naar de labsegmenten (log aanvinken) |

3. **Apply Changes**.

Controle vanaf **soar**, het best **vóór én na** de regels. De server draait geen webserver; een gesloten poort toont het verschil wel:
```bash
nc -zv -w 3 10.10.30.10 80
nc -zv -w 3 10.10.30.10 22
ping -c 1 -W 2 1.1.1.1 >/dev/null && echo "internet ok"
```

| Poort 80 | Betekenis |
|---|---|
| vóór de regels: `Connection refused` (meteen) | het pakket bereikt de server, en die weigert de gesloten poort |
| na de regels: `timed out` (na 3 s) | pfSense laat het pakket vallen; de server ziet het nooit |

Poort 22 blijft `succeeded` (beheer), en internet blijft werken.

### Stap 6: vier-ogenprincipe in de praktijk
De API-tests hieronder gebruiken de kopie van het CA-certificaat in je thuismap op soar (`~/minisoar-lab-ca.crt`, uit [https.md](https.md) stap 3); `/etc/minisoar` is niet leesbaar voor je gewone gebruiker.

**Op attack:** één sessie met 3 foute wachtwoorden voor root:
```bash
ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password root@10.10.30.10
```
Daarmee komen er nieuwe cases voor 5760 en 2502 met risico **middel**. Dat de alerts aankomen, bewijst ook dat de agent en de Integrator na stap 4 en 5 nog werken.

1. Meld je aan als **ben** (analist). Open de nieuwe 5760-case en klik **Blokkering voorstellen**. Bij de actie staat nu *Eigen voorstel: wacht op een andere analist*.
2. Probeer het ook via de API, met het token van ben (wordt niet getoond):
   ```bash
   read -rsp "Token van ben: " T; echo
   printf 'Authorization: Bearer %s\n' "$T" | curl -s --cacert ~/minisoar-lab-ca.crt -H @- \
     -X POST https://10.10.40.30/api/v1/actions/<ACTIE-ID>/approve; echo
   unset T
   ```
   Verwacht: `{"detail":"Vier-ogenprincipe: …"}` (HTTP 403).
3. Meld je aan als **timo** (admin) en keur de actie goed. Bij **Beslist door** staat nu **timo**; de audittrail (▶) toont *goedgekeurd door timo (admin)*.
4. Meld je weer aan als **ben** en klik **Nu opheffen**. De audittrail toont *vroegtijdig opgeheven door ben*.

### Stap 7: een lezer kan niets wijzigen
Op **soar**, met het token van docent:
```bash
read -rsp "Token van docent: " T; echo
printf 'Authorization: Bearer %s\n' "$T" | curl -s -o /dev/null -w '%{http_code}\n' --cacert ~/minisoar-lab-ca.crt -H @- \
  -X POST https://10.10.40.30/api/v1/cases/<CASE-ID>/propose
unset T
```
Verwacht: `403`.

### Stap 8: AppSec-controle
```bash
sudo bash ~/minisoar-v05/deploy/appsec-check.sh
```
Verwacht: **32 geslaagd, 0 mislukt**. Nieuw zijn *Gedeeld admin-token via het netwerk geweigerd* en *Wazuh-token geeft geen leesrechten via HTTPS*.

### Stap 9: back-up controleren
`update.sh` maakte in stap 1 een back-up. Controleer dat die bruikbaar is, zonder de echte databank aan te raken:
```bash
B=$(sudo sh -c 'ls -t /var/lib/minisoar/minisoar-backup-*.db' | head -n 1); echo "$B"
[ -n "$B" ] || echo "geen back-up gevonden"
sudo sqlite3 "$B" "PRAGMA integrity_check; SELECT count(*) FROM alerts; SELECT count(*) FROM actions;"
```
Verwacht: `ok`, en het aantal alerts en acties van vóór stap 1.

## Problemen bij de uitvoering op 02/12/2026

| Probleem | Oorzaak | Oplossing |
|---|---|---|
| `manage-accounts.sh: No such file or directory`; `update.sh` toonde nog het oude adres | De zip was uitgepakt in de map `mini-soar-lab` in plaats van in de root van de repository: er ontstond `mini-soar-lab/mini-soar-lab/` met versie 0.5, en die werd zo gecommit. GitHub Actions testte de oude code en bleef groen (63 tests). | dubbele map met `git rm -r` verwijderd, opnieuw uitgepakt in de root; daarna 75 tests. **Uitpakken altijd in `SecurityAdvancedPE`, `scp` altijd vanuit `SecurityAdvancedPE\mini-soar-lab`.** |
| De HTTP-test naar de server gaf al `000` vóór de nieuwe regel | De server draait geen webserver; `curl` kan dus geen verschil tonen. | test met `nc` op een gesloten poort: `Connection refused` vóór, `timed out` na de regel |
| Poort 80 bleef `Connection refused` na het toevoegen van de regels | een fout in de regels in pfSense (volgorde, poort of alias), door het team zelf gevonden en verbeterd | daarna `timed out` |
| `ls: … Permission denied` bij de back-upcontrole; `sqlite3` opende daardoor een lege databank | `/var/lib/minisoar` is alleen leesbaar voor root | `sudo sh -c 'ls …'` (stap 9 verbeterd) |
| Na `update.sh` verscheen actie #5 *door systeem* voor een oude case met risico hoog | Bij het starten scoort de dienst alle open cases opnieuw en stelt bij hoog een blokkering voor, ook als de aanval uren oud is | bekende beperking, zie [appsec.md](appsec.md#bekende-beperkingen) |

## Terugdraaien

| Wat | Hoe |
|---|---|
| ufw op wazuh | `sudo ufw disable` |
| pfSense-regels | de drie regels uitschakelen of verwijderen in **Firewall → Rules → LAN** |
| persoonlijke accounts | `sudo rm /etc/minisoar/accounts.json` en `sudo systemctl restart minisoar`: dan werkt het gedeelde admin-token weer overal, zoals in versie 0.4 |
