# Mini-SOAR lab

Een kleine, zelfgebouwde SOAR voor een geïsoleerd VMware-lab met pfSense en Wazuh. Een gecontroleerde SSH-aanval wordt door Wazuh gedetecteerd. De Mini-SOAR ontvangt de alert, maakt er een case van, berekent een uitlegbare risicoscore en verrijkt met CTI waar dat zinvol is. Na menselijke goedkeuring blokkeert ze het aanvallende IP tijdelijk op pfSense.

```
attack ──SSH──► server ──agent──► Wazuh ──Integrator──► Mini-SOAR ──goedkeuring──► pfSense
10.10.20.50     10.10.30.10       10.10.40.20           10.10.40.30                 SOAR_BLOCKLIST
```

Schema's: [netwerk, applicatie en datastroom](docs/architectuur.md) en het [DFD met trust boundaries](docs/threat-model.md#4-datastroomdiagram-met-trust-boundaries).

## Status (2 december 2026, versie 0.5)

| Fase | Wat | Aangetoond in het lab |
|---|---|---|
| Lab | pfSense, attack, server, Wazuh, Wazuh-agent | regel 5760 met bron-IP 10.10.20.50 |
| 1 | Ontvanger: tokens, validatie, SQLite, deduplicatie, dashboard | ja |
| 2 | Wazuh Integrator stuurt alerts automatisch door | case met herkomst Wazuh |
| 3 | Risicoscore met uitleg, AbuseIPDB-CTI voor publieke IP's | scores 38 en 40 (middel); CTI-opvraging ok |
| 4 | Goedgekeurde blokkering van 15 minuten via `SOAR_BLOCKLIST` | ping en SSH geblokkeerd; opheffen en automatisch vervallen werken |

75 unittests en 32 AppSec-controles op de draaiende dienst slagen. Sinds versie 0.4 loopt alle verkeer naar de Mini-SOAR via **HTTPS** met een eigen lab-CA ([docs/https.md](docs/https.md)). Op 2 december zijn ook de brute force op root (hoog 68, automatisch voorstel), de dubbele alert en het herladen van pfSense in het lab aangetoond. Versie 0.5 voegt **persoonlijke accounts** met rollen en het vier-ogenprincipe toe, en ufw op wazuh en een smallere LAN-regel in pfSense ([docs/accounts-en-hardening.md](docs/accounts-en-hardening.md)); in het lab aangetoond, AppSec-controle 32/32. Alle tests met verwacht en effectief resultaat: **[TESTING.md](TESTING.md)**.

## Security

| Onderwerp | Document |
|---|---|
| Threat model (STRIDE, DFD, trust boundaries, restrisico's) | [docs/threat-model.md](docs/threat-model.md) |
| Application security en de AppSec-controle | [docs/appsec.md](docs/appsec.md) |
| HTTPS via NGINX met een eigen lab-CA, rate limiting | [docs/https.md](docs/https.md) |
| Persoonlijke accounts, vier-ogenprincipe, ufw op wazuh | [docs/accounts-en-hardening.md](docs/accounts-en-hardening.md) |
| Risicomodel en de onderbouwing van de drempels | [docs/risicomodel.md](docs/risicomodel.md) |
| CTI, en waarom reputatie alleen niet volstaat | [docs/cti.md](docs/cti.md) |
| MITRE ATT&CK en NIST CSF 2.0 | [docs/mitre-attack.md](docs/mitre-attack.md), [docs/nist-csf.md](docs/nist-csf.md) |
| Incident response playbook | [docs/incident-response.md](docs/incident-response.md) |

## Inhoud van deze repository

| Map | Inhoud |
|---|---|
| [`docs/`](docs/README.md) | alle documentatie, één document per onderwerp uit de feedback |
| [`docs/installatiehandleiding/`](docs/installatiehandleiding/) | installatiehandleiding v1.5, deel 1–16 (Word en Markdown) |
| [`minisoar/app/`](minisoar/app/) | Mini-SOAR (Python 3.12, FastAPI, SQLite) en dashboard |
| [`minisoar/deploy/`](minisoar/deploy/) | installatie-, update-, respons- en AppSec-scripts, systemd-unit, risicoconfiguratie, pfSense-script |
| [`minisoar/integrations/`](minisoar/integrations/) | Wazuh Integrator-script `custom-minisoar` |
| [`minisoar/tests/`](minisoar/tests/) | unittests |
| [`minisoar/fixtures/`](minisoar/fixtures/) | gemarkeerde testalerts (`"minisoar_fixture": true`) |
| [`minisoar/config/`](minisoar/config/) | voorbeeldconfiguratie zonder geheimen: `minisoar.env.example`, `ossec.conf.example` |

## Snel starten

1. Bouw het lab op volgens de [installatiehandleiding](docs/installatiehandleiding/), deel 1–9.
2. Mini-SOAR op soar: deel 11 (`deploy/install-demo.sh`).
3. Wazuh koppelen: deel 12 en 13 (`integrations/custom-minisoar`).
4. Risico en CTI: deel 13 (`deploy/update.sh`).
5. Respons: deel 14 (`deploy/pfsense/soar-blocklist`, `deploy/setup-response.sh`).
6. Controleren: `deploy/appsec-check.sh` en de labtests.

Meer over elk script: [docs/automatisatie-en-scripts.md](docs/automatisatie-en-scripts.md).

## Geheimen

Deze repository bevat **geen** tokens, sleutels, wachtwoorden of databases. Die worden op de VM's zelf aangemaakt; zie [docs/appsec.md](docs/appsec.md#secretbeheer). Voorbeelden zonder geheimen staan in [`minisoar/config/`](minisoar/config/). Zet `/etc/minisoar/minisoar.env`, `ossec.conf`, sleutelbestanden en `*.db` nooit in Git. `.gitignore` helpt daarbij, maar controleer altijd met `git status` voor je commit.

## Feedback

De opvolging van de feedback op het projectvoorstel staat in [docs/feedback-opvolging.md](docs/feedback-opvolging.md). Hoe AI gebruikt werd, staat in [docs/ai-log.md](docs/ai-log.md).
