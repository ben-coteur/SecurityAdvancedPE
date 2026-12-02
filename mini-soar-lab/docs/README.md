# Documentatie

| Document | Onderwerp | Feedbackpunt |
|---|---|---|
| [architectuur.md](architectuur.md) | netwerkinfrastructuur, applicatiearchitectuur, netwerkstromen, datastroomdiagram | 10 |
| [threat-model.md](threat-model.md) | STRIDE-analyse: assets, actoren, DFD met trust boundaries, restrisico's | review 02/12 |
| [wazuh-naar-minisoar.md](wazuh-naar-minisoar.md) | hoe Wazuh-alerts doorgestuurd en gecontroleerd worden | 1 |
| [scenarios.md](scenarios.md) | per scenario: aanval → detectie → alertdata → CTI → risico → respons | 2 |
| [risicomodel.md](risicomodel.md) | welke velden meetellen, hoeveel, en waarom | 3 |
| [cti.md](cti.md) | afbakening van CTI, AbuseIPDB, foutafhandeling, markering van testdata | 4 |
| [mitre-attack.md](mitre-attack.md) | MITRE ATT&CK beperkt tot gedetecteerd gedrag | 5 |
| [response.md](response.md) | goedkeuring, uitzonderingen, logging, automatische opheffing | 6 |
| [incident-response.md](incident-response.md) | playbook: wanneer goedkeuren, weigeren, onderzoeken of escaleren | review 02/12 |
| [nist-csf.md](nist-csf.md) | koppeling met de zes functies van NIST CSF 2.0 | review 02/12 |
| [../TESTING.md](../TESTING.md) | overzicht van alle tests: verwacht, effectief, status, bewijs, meetresultaten | 7 |
| [tests-en-foutafhandeling.md](tests-en-foutafhandeling.md) | unittests, AppSec-controles, labtests, false positives (details) | 7 |
| [appsec.md](appsec.md) | authenticatie, autorisatie, inputvalidatie, secretbeheer, logging | 8 |
| [demo-script.md](demo-script.md) | demoscript van ± 5 minuten: voorbereiding, opname met tijdlijn, automatisch vervallen, screenshotlijst | presentatie |
| [accounts-en-hardening.md](accounts-en-hardening.md) | persoonlijke accounts met rollen en vier-ogenprincipe; ufw op wazuh; smallere LAN-regel in pfSense (deel 16) | review 02/12 |
| [https.md](https.md) | HTTPS via NGINX met een eigen lab-CA, rate limiting, stappen in het lab (deel 15) | review 02/12 |
| [automatisatie-en-scripts.md](automatisatie-en-scripts.md) | alle scripts en configuratie | 9 |
| [ai-log.md](ai-log.md) | AI-gebruik: tools, toepassingen, validatie, fouten, securityrisico's, eigen bijdrage | 10 |
| [installatiehandleiding/](installatiehandleiding/) | volledige installatiehandleiding v1.5, deel 1–16 | 10 |
| [feedback-opvolging.md](feedback-opvolging.md) | status per feedbackpunt en volgende stappen | – |

De diagrammen zijn in Mermaid geschreven; GitHub toont ze automatisch als afbeelding. Voor het verslag staan ze ook als PNG in [img/](img/): `architectuur.png`, `applicatiearchitectuur.png`, `datastroom.png`, `dfd-threat-model.png`, `incident-response.png` en `response-levenscyclus.png`.
