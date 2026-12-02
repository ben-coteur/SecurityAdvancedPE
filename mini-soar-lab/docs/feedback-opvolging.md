# Opvolging van de feedback op het voorstel

Feedback van Dominique, per punt: waar het behandeld wordt en wat de status is.

- **Klaar:** gedocumenteerd en aangetoond in het lab, of met tests waar een labtest niet zinvol is.
- **Deels:** gedocumenteerd en gebouwd; één of meer labtests staan nog open.

| # | Feedbackpunt | Waar | Status | Wat nog open staat |
|---|---|---|---|---|
| 1 | Exact beschrijven hoe Wazuh-alerts naar de Mini-SOAR worden doorgestuurd | [wazuh-naar-minisoar.md](wazuh-naar-minisoar.md) | **Klaar** | – |
| 2 | Per scenario: aanval → detectie → alertdata → CTI → risicoscore → response | [scenarios.md](scenarios.md) | **Klaar** | S2, S4, S6 en S7 aangetoond op 02/12/2026. S5 bewust alleen via unittest (geen publiek IP in het lab) |
| 3 | Risicomodel transparant: welke velden tellen mee en waarom | [risicomodel.md](risicomodel.md) | **Klaar** | – |
| 4 | CTI realistisch afbakenen; privé-IP's niet als publiek; testdata gemarkeerd | [cti.md](cti.md) | **Klaar** | – |
| 5 | MITRE ATT&CK beperken tot gedetecteerd of gesimuleerd gedrag | [mitre-attack.md](mitre-attack.md) | **Deels** | MITRE-ids van regel 2502 noteren uit het dashboard; 5763 na S2 |
| 6 | Response veilig: goedkeuring, logging, uitzonderingen, automatische opheffing | [response.md](response.md) | **Klaar** | – |
| 7 | False positives en foutafhandeling testen (ontbrekende CTI, API-fouten, dubbele alerts) | [tests-en-foutafhandeling.md](tests-en-foutafhandeling.md) | **Klaar** | alle labtests L1–L16 geslaagd ([TESTING.md](../TESTING.md)) |
| 8 | AppSec aantonen: authenticatie, inputvalidatie, secretbeheer, autorisatie, logging | [appsec.md](appsec.md) | **Klaar** | – (L13: 21/21 PASS op 02/12/2026) |
| 9 | Automatisatie en setupscripts in GitHub | [automatisatie-en-scripts.md](automatisatie-en-scripts.md), map `minisoar/` | **Klaar** | – |
| 10 | AI-log, architectuurschema, datastroomdiagram, installatiehandleiding | [ai-log.md](ai-log.md), [architectuur.md](architectuur.md), [installatiehandleiding/](installatiehandleiding/) | **Klaar** | het team leest het AI-log na |

## Review van 2 december 2026

Een tweede beoordeling, van de handleiding v1.4 tegenover de beoordelingschecklist, gaf een prioriteitenlijst. Die review kende de repository niet; een deel was dus al klaar.

### Prioriteit 1

| Punt | Status | Waar |
|---|---|---|
| STRIDE-threat model | **Klaar** | [threat-model.md](threat-model.md) |
| Data Flow Diagram met trust boundaries | **Klaar** | [threat-model.md](threat-model.md#4-datastroomdiagram-met-trust-boundaries) |
| HTTPS | **Klaar** (versie 0.4): in het lab aangetoond op 02/12, AppSec-controle 30/30 | [https.md](https.md) |
| AppSec-scans (Bandit, pip-audit, Gitleaks) | **Klaar**: alle vier de jobs groen op 02/12 | [automatisatie-en-scripts.md](automatisatie-en-scripts.md#continue-integratie-github-actions) |
| Securitytests en negatieve tests | **Klaar**: L13 21/21; L10, L12, L14–L16 geslaagd op 02/12 | [TESTING.md](../TESTING.md) |
| Automatisch responsvoorstel bij hoog risico valideren | **Klaar** (S2, 02/12) | [scenarios.md](scenarios.md) |
| Infrastructuur- en architectuurschema's | **Klaar**: netwerk, applicatie, datastroom, DFD | [architectuur.md](architectuur.md) |
| GitHub-documentatie vervolledigen | **Klaar** voor de huidige stand; bijwerken na HTTPS | deze map |
| AI-gebruik documenteren | **Klaar** in de structuur van de review; het team vult §1 en §9 aan | [ai-log.md](ai-log.md) |

### Prioriteit 2 en verder

| Punt | Status |
|---|---|
| Tokens per analist met een rol (RBAC) | **Gebouwd** (versie 0.5): rollen lezer, analist, admin en het vier-ogenprincipe; labtest gepland ([accounts-en-hardening.md](accounts-en-hardening.md)) |
| Managementnetwerk verder beveiligen (ufw op wazuh en soar, LAN-regel versmallen) | **Gebouwd** (versie 0.5): script voor ufw op wazuh, stappen voor pfSense; labtest gepland |
| GitHub Actions met tests en securityscans | **Klaar**, groen op 02/12 |
| Incident response playbook | **Klaar**: [incident-response.md](incident-response.md) |
| Meetbare testresultaten | **Deels**: vertraging tot de Mini-SOAR (mediaan 1 s over 34 alerts), alerts tegenover cases; tijd van goedkeuring tot blokkering nog af te lezen ([TESTING.md](../TESTING.md#meetresultaten)) |
| NIST CSF 2.0 | **Klaar**: [nist-csf.md](nist-csf.md) |
| Onderbouwing van 120 punten, de begrenzing en de drempels | **Klaar**: [risicomodel.md](risicomodel.md) |
| CTI: welke gegevens en waarom; waarom reputatie niet volstaat; aparte test vermelden | **Klaar**: [cti.md](cti.md); screenshot van een publieke opvraging nog toe te voegen |
| Voorbeeldconfiguratie zonder geheimen | **Klaar**: `minisoar/config/` |
| Notificaties, tweede detectiescenario | alleen als er tijd over is |
| Installatiehandleiding v1.5 met de verbeterpunten uit de review | gepland |
| Eindrapport, presentatie, demo-opname | na HTTPS |

## Volgende stappen

1. Deel 16 in het lab uitvoeren volgens [accounts-en-hardening.md](accounts-en-hardening.md) (L20–L26).
2. De MITRE-id van 5763 (case #11) en de tijd tussen goedkeuring en blokkering uit de audittrail noteren.
3. Optioneel: `requirements.lock` van soar toevoegen, zodat pip-audit de exacte versies controleert.
4. Handleiding v1.5, eindrapport, presentatie en demo.
