# Koppeling met NIST Cybersecurity Framework 2.0

Het NIST CSF 2.0 deelt cybersecurity op in zes functies. Deze tabel toont per functie wat het project daar concreet aan bijdraagt, en waar het bewijs staat. De categorie-codes (zoals `ID.RA`) zijn die van CSF 2.0. We noemen alleen categorieën waar we echt iets voor gebouwd of gedocumenteerd hebben.

| Functie | Categorie | Wat het project doet | Bewijs |
|---|---|---|---|
| **Govern** | GV.RR (rollen en verantwoordelijkheden) | Een blokkering vraagt altijd een menselijke beslissing; de rollen van Wazuh, de analist en de beheerder liggen vast. | [response.md](response.md), [incident-response.md](incident-response.md) |
| | GV.PO (beleid) | Vastgelegde regels: alleen ATTACK-adressen, beschermd management, maximaal 15 minuten, geen geheimen in Git. | [response.md](response.md), [appsec.md](appsec.md) |
| **Identify** | ID.AM (assets) | Inventaris van de VM's, netwerken en stromen; asset-belang per agent in `risk.json`. | [architectuur.md](architectuur.md), [threat-model.md](threat-model.md) §2 |
| | ID.RA (risicoanalyse) | STRIDE-threat model met restrisico's; transparante risicoscore per case. | [threat-model.md](threat-model.md), [risicomodel.md](risicomodel.md) |
| | ID.IM (verbetering) | Bekende beperkingen en verbeterplan; opvolging van de feedback. | [appsec.md](appsec.md#bekende-beperkingen), [feedback-opvolging.md](feedback-opvolging.md) |
| **Protect** | PR.AA (identiteit en toegang) | Drie tokens per rol; SSH-sleutel met forced command naar pfSense; ufw op soar. | [appsec.md](appsec.md), L13 |
| | PR.DS (gegevensbeveiliging) | Geheimen alleen op de VM's met beperkte rechten; privé-adressen nooit naar AbuseIPDB; tokens versleuteld onderweg (HTTPS met een lab-CA). | [appsec.md](appsec.md#secretbeheer), [cti.md](cti.md) |
| | PR.PS (platformbeveiliging) | systemd-hardening, eigen dienstgebruiker, code van root, vastgelegde pakketversies. | [appsec.md](appsec.md#hardening-van-de-host) |
| | PR.IR (weerbaarheid van de infrastructuur) | Netwerksegmentatie met pfSense: ATTACK, SERVERS en management gescheiden. | installatiehandleiding, [architectuur.md](architectuur.md) |
| **Detect** | DE.CM (continue monitoring) | Wazuh-agent op de server leest de SSH-logs; Wazuh bewaakt ook zichzelf. | S1, S3 |
| | DE.AE (analyse van gebeurtenissen) | Correlatie in Wazuh (2502, 5763) en in de Mini-SOAR (zelfde bron binnen 60 min); deduplicatie; MITRE ATT&CK-context. | S2, L8, [mitre-attack.md](mitre-attack.md) |
| **Respond** | RS.MA (incidentbeheer) | Cases met prioriteit (laag, middel, hoog); automatisch voorstel bij hoog risico. | S2, [incident-response.md](incident-response.md) |
| | RS.AN (analyse) | Risicotabel per case, ruwe logregels, CTI voor publieke IP's. | [risicomodel.md](risicomodel.md), [cti.md](cti.md) |
| | RS.MI (inperking) | Tijdelijke blokkering in `SOAR_BLOCKLIST`, lopende verbindingen worden afgebroken. | L4, L6 |
| **Recover** | RC.RP (herstelplan uitvoeren) | Automatisch opheffen na 15 minuten; *Nu opheffen*; herstel van een verdwenen blokkering; VMware-snapshots voor de VM's. | L5, L6, L11 |

## Waar het framework gaten toont

| Functie | Wat ontbreekt | Waarom aanvaardbaar of wat we doen |
|---|---|---|
| Govern | geen formeel goedgekeurd beleidsdocument | labproject; de regels staan in de documentatie en in de code |
| Protect | één gedeeld admin-token | gepland: tokens per analist ([threat-model.md](threat-model.md) §6). De versleuteling op het management-netwerk is opgelost met HTTPS (versie 0.4). |
| Respond | geen automatische melding (RS.CO) naar een analist | optioneel; nu moet de analist het dashboard openen |
| Recover | geen geteste back-up en herstel van de databank | `update.sh` maakt een back-up vóór een update; herstel is niet getest |
