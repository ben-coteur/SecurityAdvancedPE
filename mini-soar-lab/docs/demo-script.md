# Demoscript

Een opname van ongeveer **5 minuten** die de volledige keten toont: van de aanval tot de blokkering en weer terug. Daarnaast een korte opname van het **automatisch vervallen** na 15 minuten. Het script dekt de 15 punten van de demo-checklist uit de review; de nummers (**D1**–**D15**) staan bij elke stap. Daarbovenop tonen we HTTPS, de persoonlijke accounts en het vier-ogenprincipe.

## 1. Wat je nodig hebt

| Wat | Waarvoor |
|---|---|
| **OBS Studio** (gratis) met *Display Capture*, 1920×1080 | het hele scherm opnemen, ook als je tussen vensters wisselt. De Xbox Game Bar (Win+Alt+R) neemt maar één venster op. |
| Windows-meldingen uit (*Niet storen*) | geen pop-ups in beeld |
| Lettergrootte in PowerShell en browser op 125–150 % | leesbaar in de opname |
| Een wachtwoordbeheerder met de tokens van **ben** (analist) en **timo** (admin) | aanmelden zonder dat een token in beeld komt |
| Twee personen, of één persoon die de tekst vooraf inleest | een vlotte opname |

**Nooit in beeld:** tokens, wachtwoorden, `/etc/minisoar/minisoar.env`, de inhoud van de wachtwoordbeheerder. Tokens gaan alleen in het wachtwoordveld van het dashboard (gemaskeerd) of via `read -rs` in de terminal.

## 2. Voorbereiding (30 minuten vóór de opname)

### 2.1 Opstarten en controleren
Start in deze volgorde: **pfSense**, **wazuh** (3–5 minuten wachten), **soar**, **server**, **attack**.

| Waar | Controle | Verwacht |
|---|---|---|
| Windows | `ipconfig` | VMnet1-adapter: 10.10.40.10 |
| pfSense | **Status → Interfaces** | WAN heeft een IPv4-adres; zo niet: **Renew** |
| pfSense | **Diagnostics → Tables → SOAR_BLOCKLIST** | alleen `192.0.2.1`; staat 10.10.20.50 erin, verwijder het daar |
| wazuh | `sudo /var/ossec/bin/agent_control -l` | ubuntu-server **Active** |
| soar | `systemctl is-active minisoar nginx` | twee keer `active` |
| soar | `sudo bash ~/minisoar-v05/deploy/appsec-check.sh \| tail -n 1` | `32 geslaagd, 0 mislukt` |

### 2.2 Met een lege databank beginnen
Een leeg dashboard maakt de demo duidelijk, en oude cases met risico hoog krijgen zo geen nieuw voorstel. De huidige databank blijft bewaard. Op **soar**:
```bash
sudo systemctl stop minisoar
sudo cp -p /var/lib/minisoar/minisoar.db /var/lib/minisoar/minisoar-voor-demo.db
sudo rm -f /var/lib/minisoar/minisoar.db /var/lib/minisoar/minisoar.db-wal /var/lib/minisoar/minisoar.db-shm
sudo systemctl start minisoar
```
De accounts staan in `accounts.json` en blijven gewoon werken. Terugzetten na de demo: zie §6.

### 2.3 Vensters klaarzetten

| # | Venster | Inhoud |
|---|---|---|
| A | PowerShell | `ssh <gebruiker>@10.10.20.50` (attack) |
| B | PowerShell | `ssh <gebruiker>@10.10.40.30` (soar), voor de CTI-opvraging |
| C | Edge, normaal venster | `https://10.10.40.30`, aangemeld als **ben** |
| D | Edge, InPrivate-venster | `https://10.10.40.30`, aangemeld als **timo** |
| E | Edge, tabblad | Wazuh-dashboard `https://10.10.40.20` → **Threat Hunting → Events** |
| F | Edge, tabblad | pfSense `https://10.10.40.1` → **Diagnostics → Tables → SOAR_BLOCKLIST** |

Zet in venster E alvast de filter `data.srcip:10.10.20.50` en een tijdsvenster van **Last 15 minutes**.

## 3. De opname (± 5 minuten)

| Tijd | Stap | Doen | Zeggen (richtlijn) | Checklist |
|---|---|---|---|---|
| 0:00 | Inleiding | Toon kort het netwerkschema (`docs/img/architectuur.png`) | "Een aanvaller in het ATTACK-segment probeert SSH op een server. Wazuh detecteert, onze Mini-SOAR beoordeelt en stelt een blokkering voor, een analist keurt goed, en pfSense blokkeert tijdelijk." | – |
| 0:20 | Beginsituatie | Venster A: `nc -zv -w 3 10.10.30.10 22` | "Vanaf attack is de SSH-poort van de server bereikbaar." | D1 |
| 0:30 | Dashboard | Venster C: wijs het slotje en *ben · analist* aan | "Het dashboard draait over HTTPS met een eigen lab-CA, en ben is aangemeld met een persoonlijk account als analist." | – |
| 0:40 | Aanval | Venster A, **4 keer**: `ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password root@10.10.30.10`, telkens 3 foute wachtwoorden | "Twaalf foute wachtwoorden voor root, binnen twee minuten." *(Versnel dit stuk in de montage.)* | D2 |
| 1:40 | Wazuh | Venster E: vernieuw; open één alert met regel 5760 | "Wazuh ziet elke poging: regel 5760, met bron-IP en doelaccount root, en de MITRE-techniek T1110.001." | D3, D7 |
| 2:00 | Case | Venster C: de cases met 5760, 2502 en 5763 | "Zonder dat iemand iets doet, verschijnen ze in de Mini-SOAR. Elf alerts met dezelfde regel en hetzelfde bron-IP worden één case: deduplicatie." | D4, D5 |
| 2:15 | Risicoscore | Open de 5760-case; wijs de risicotabel en de MITRE-ids aan | "De score is een optelsom die je kan nalezen: ernst 13, volume 30, root 10, asset 5, en 10 voor correlatie, omdat hetzelfde IP ook regel 2502 en 5763 veroorzaakte. Samen 68: hoog." | D5, D6, D7 |
| 2:40 | Voorstel | Responsacties: het voorstel *door systeem* | "Bij hoog risico stelt het systeem zelf een blokkering voor. Uitvoeren doet het niet: daar is een mens voor nodig." | D9 |
| 2:50 | Goedkeuren | **Goedkeuren**, dan **Bevestig** | "Ben keurt goed, met een dubbele bevestiging." | D10 |
| 3:00 | pfSense | Venster F: vernieuw | "Het IP staat nu in de tabel SOAR_BLOCKLIST op pfSense." | D11 |
| 3:10 | Geblokkeerd | Venster A: `nc -zv -w 3 10.10.30.10 22` | "Vanaf attack lukt niets meer: timed out." | D12 |
| 3:20 | Audittrail | Venster C: klap de actie open (▶) | "Elke stap staat in de audittrail, met wie wat deed: voorgesteld door het systeem, goedgekeurd door ben." | D13 |
| 3:35 | Opheffen | **Nu opheffen**; venster A: `nc -zv -w 3 10.10.30.10 22` | "Na het opheffen is de server meteen weer bereikbaar." | D14 |
| 3:50 | Vier-ogenprincipe | Venster C: open de 2502-case → **Blokkering voorstellen**. Bij de actie staat *Eigen voorstel: wacht op een andere analist*. Venster D (timo): **Goedkeuren** → **Bevestig** | "Stelt een analist zelf een blokkering voor, dan moet iemand anders goedkeuren. Ben kan het niet; timo, de admin, wel." | – |
| 4:20 | CTI | Venster B: de opdracht hieronder | "Aanvallen uit het lab komen van privé-adressen, die sturen we nooit naar buiten. Voor publieke adressen vraagt de Mini-SOAR de reputatie op bij AbuseIPDB." | D8 |
| 4:45 | Afsluiter | Venster C: de actie van timo, *nog 15 min* | "Deze blokkering laten we lopen: na vijftien minuten vervalt ze vanzelf." | – |

**CTI-opvraging** (venster B, stap 4:20). Het token wordt niet getoond:
```bash
read -rsp "Token: " T; echo
printf 'Authorization: Bearer %s\n' "$T" | curl -s --cacert ~/minisoar-lab-ca.crt -H @- \
  "https://10.10.40.30/api/v1/cti/118.25.6.39?refresh=true" | python3 -m json.tool
unset T
```
Wijs `abuse_score`, `total_reports` en `country_code` aan. Toon daarna dat een privé-adres niet opgevraagd wordt: dezelfde opdracht met `10.10.20.50` geeft *Niet van toepassing*.

## 4. Korte opname: automatisch vervallen (D15)
De blokkering van timo uit stap 3:50 loopt 15 minuten. Neem twee korte stukjes op en monteer ze achter elkaar:

1. **Begin** (meteen na de hoofdopname, 10 s): venster C met *nog 15 min* bij de actie; venster A: `nc -zv -w 3 10.10.30.10 22` → *timed out*.
2. **Na 15 minuten** (20 s): venster C vernieuwen → status **Verlopen**; audittrail: *vervaltijd bereikt, automatisch opgeheven*; venster F: het IP is weg; venster A: `nc` → *succeeded*.

Zet tussen de twee stukjes een tekst als "15 minuten later".

## 5. Screenshots voor GitHub en het rapport
Neem tijdens of na de opname deze screenshots en zet ze in `docs/screenshots/`. Controleer elke screenshot op tokens vóór je hem commit.

| Bestand | Inhoud |
|---|---|
| `01-dashboard.png` | overzicht met tegels, grafiek en cases, met slotje en *ben · analist* |
| `02-case-risico-mitre.png` | casedetail van de 5760-case: risicotabel en MITRE |
| `03-case-5763-mitre.png` | casedetail van de 5763-case, met de MITRE-id (nog niet gedocumenteerd) |
| `04-wazuh-alert.png` | een alert met regel 5760 in het Wazuh-dashboard |
| `05-responsacties-audit.png` | Responsacties met een opengeklapte audittrail (ben, timo) |
| `06-vier-ogen.png` | *Eigen voorstel: wacht op een andere analist* |
| `07-pfsense-blocklist.png` | SOAR_BLOCKLIST met 10.10.20.50 |
| `08-cti-publiek-ip.png` | de JSON van de CTI-opvraging voor een publiek IP |
| `09-https-certificaat.png` | het certificaatvenster: uitgegeven door *Mini-SOAR lab CA* |
| `10-appsec-check.png` | het einde van `appsec-check.sh`: 32 geslaagd |
| `11-github-actions.png` | de *Summary* van een groene run in GitHub Actions |
| `12-verlopen.png` | een actie met status *Verlopen* |

## 6. Na de demo
- **Oude databank terugzetten** (optioneel). Zo blijven de cases van de tests bewaard; de demo-gegevens vervallen dan:
  ```bash
  sudo systemctl stop minisoar
  sudo cp -p /var/lib/minisoar/minisoar-voor-demo.db /var/lib/minisoar/minisoar.db
  sudo rm -f /var/lib/minisoar/minisoar.db-wal /var/lib/minisoar/minisoar.db-shm
  sudo systemctl start minisoar
  ```
  Dat is meteen een geteste herstelprocedure voor het rapport (NIST CSF *Recover*).
- **MITRE-id van 5763** noteren in [mitre-attack.md](mitre-attack.md), uit screenshot `03`.
- **Afsluiten** in omgekeerde volgorde en, als er iets veranderd is, een nieuwe snapshot nemen.

## 7. Als er iets misloopt tijdens de opname

| Wat je ziet | Oorzaak | Snel oplossen |
|---|---|---|
| Geen nieuwe case na de aanval | agent of Integrator | op wazuh: `sudo tail -n 3 /var/ossec/logs/integrations.log`; agent **Active**? |
| Score blijft middel | minder dan 10 pogingen voor root | nog één sessie met 3 foute wachtwoorden |
| Geen voorstel *door systeem* | er bestaat al een open actie voor dit IP | die actie weigeren of opheffen |
| Goedkeuren geeft *pfSense niet bereikbaar* | pfSense of SSH | pfSense draait? Op soar: `nc -zv -w 3 10.10.40.1 22` |
| `nc` blijft *succeeded* na goedkeuren | lopende verbinding of regelvolgorde | het script breekt states af; de Block-regel met SOAR_BLOCKLIST moet bovenaan op ATTACK staan |
| Dashboard: *Dit token wordt geweigerd* | gedeeld token of tikfout | persoonlijk token uit de wachtwoordbeheerder |
| Wazuh-dashboard laadt niet | de indexer start nog | 2–3 minuten wachten |

Lukt het niet: **Revert** naar de snapshot *na deel 16 – alles werkt* en opnieuw beginnen.
