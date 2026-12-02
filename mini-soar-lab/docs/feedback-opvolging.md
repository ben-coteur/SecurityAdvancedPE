# Opvolging van de feedback op het voorstel

Feedback van Dominique, per punt: waar het behandeld wordt en wat de status is.

- **Klaar:** gedocumenteerd en aangetoond in het lab, of met tests waar een labtest niet zinvol is.
- **Deels:** gedocumenteerd en gebouwd; één of meer labtests staan nog open.

| # | Feedbackpunt | Waar | Status | Wat nog open staat |
|---|---|---|---|---|
| 1 | Exact beschrijven hoe Wazuh-alerts naar de Mini-SOAR worden doorgestuurd | [wazuh-naar-minisoar.md](wazuh-naar-minisoar.md) | **Klaar** | – |
| 2 | Per scenario: aanval → detectie → alertdata → CTI → risicoscore → response | [scenarios.md](scenarios.md) | **Deels** | S2 (brute force op root), S4 (dubbele alert) en S6 (fixture via het Wazuh-token) in het lab uitvoeren |
| 3 | Risicomodel transparant: welke velden tellen mee en waarom | [risicomodel.md](risicomodel.md) | **Klaar** | – |
| 4 | CTI realistisch afbakenen; privé-IP's niet als publiek; testdata gemarkeerd | [cti.md](cti.md) | **Klaar** | – |
| 5 | MITRE ATT&CK beperken tot gedetecteerd of gesimuleerd gedrag | [mitre-attack.md](mitre-attack.md) | **Deels** | MITRE-ids van regel 2502 noteren uit het dashboard; 5763 na S2 |
| 6 | Response veilig: goedkeuring, logging, uitzonderingen, automatische opheffing | [response.md](response.md) | **Klaar** | – |
| 7 | False positives en foutafhandeling testen (ontbrekende CTI, API-fouten, dubbele alerts) | [tests-en-foutafhandeling.md](tests-en-foutafhandeling.md) | **Deels** | labtests L8–L12 |
| 8 | AppSec aantonen: authenticatie, inputvalidatie, secretbeheer, autorisatie, logging | [appsec.md](appsec.md) | **Deels** | `appsec-check.sh` uitvoeren en de uitvoer toevoegen (L13) |
| 9 | Automatisatie en setupscripts in GitHub | [automatisatie-en-scripts.md](automatisatie-en-scripts.md), map `minisoar/` | **Klaar** | – |
| 10 | AI-log, architectuurschema, datastroomdiagram, installatiehandleiding | [ai-log.md](ai-log.md), [architectuur.md](architectuur.md), [installatiehandleiding/](installatiehandleiding/) | **Klaar** | het team leest het AI-log na |

## Volgende stappen

1. In het lab uitvoeren en noteren in [tests-en-foutafhandeling.md](tests-en-foutafhandeling.md):
   - `appsec-check.sh` (L13);
   - de dubbele alert (L8);
   - de brute force op root (L9);
   - de Mini-SOAR gestopt tijdens een aanval (L10);
   - pfSense herladen tijdens een actieve blokkering (L11);
   - een foute AbuseIPDB-sleutel (L12).
2. Uit het dashboard noteren in [mitre-attack.md](mitre-attack.md): de MITRE-ids van 2502 en, na L9, die van 5763.
3. Beslissen welke [bekende beperkingen](appsec.md#bekende-beperkingen) nog aangepakt worden, bv. TLS of accounts per analist, en welke als beperking in het verslag blijven.
