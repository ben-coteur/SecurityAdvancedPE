# Automatisatie en setupscripts

Alle scripts staan in `minisoar/`. Ze zijn idempotent: opnieuw uitvoeren is veilig en overschrijft geen tokens, sleutels of gegevens.

| Script | Waar uitvoeren | Wanneer | Wat het doet |
|---|---|---|---|
| `deploy/install-demo.sh` | soar, met sudo | eerste installatie | installeert de pakketten (`python3-venv`, `sqlite3`, `jq`, `curl`); maakt de systeemgebruiker `minisoar`; zet de code in `/opt/minisoar/app` (eigendom van root); maakt een venv met FastAPI en Uvicorn en schrijft `requirements.lock`; maakt drie tokens in `/etc/minisoar/minisoar.env` (640); zet `risk.json`; installeert en start de systemd-dienst; laadt vier testfixtures; toont de dashboard-URL en het admin-token |
| `deploy/update.sh` | soar, met sudo | bij elke nieuwe versie | maakt eerst een back-up van de database (`sqlite3 .backup`); vervangt de code; installeert de pakketten; zet `risk.json` als die ontbreekt; vraagt eenmalig en onzichtbaar de AbuseIPDB-sleutel; herstart de dienst en controleert `/health`. Laadt **geen** testfixtures. |
| `deploy/setup-response.sh` | soar, met sudo | eenmalig voor fase 4 | maakt een ed25519-sleutel voor `minisoar`; haalt de hostsleutel van pfSense op; toont de beperkte regel voor *Authorized SSH Keys*; test `list`, de weigering van `id` en de weigering van een management-adres; schakelt de koppeling zelf uit als een controle faalt; herstart de dienst |
| `deploy/appsec-check.sh` | soar, met sudo | om de AppSec aan te tonen | 21 controles op authenticatie, autorisatie, inputvalidatie, scheiding van testdata en headers; PASS/FAIL per controle; slaat niets op |
| `deploy/pfsense/soar-blocklist` | pfSense, `/usr/local/sbin/` (755) | eenmalig voor fase 4 | forced command voor de SSH-sleutel van soar: alleen `add`/`del`/`list` voor `10.10.20.2`–`.254`; breekt states af; logt naar syslog |
| `integrations/custom-minisoar` | wazuh, `/var/ossec/integrations/` (`root:wazuh` 750) | eenmalig voor fase 2 | wordt door de Wazuh Integrator aangeroepen; stuurt de alert-JSON met het Wazuh-token naar de Mini-SOAR; logt het resultaat zonder token |
| `deploy/minisoar.service` | soar, `/etc/systemd/system/` | via de scripts | systemd-unit met hardening, `StateDirectory=minisoar` |
| `deploy/risk.json` | soar, `/etc/minisoar/risk.json` | via de scripts | gewichten en drempels van het risicomodel |
| `config/minisoar.env.example` | referentie | bij handmatige installatie of controle | alle variabelen van `/etc/minisoar/minisoar.env`, zonder geheimen |
| `config/ossec.conf.example` | referentie | bij deel 12–13 | de twee integratieblokken voor `ossec.conf`, zonder token |

## Volgorde voor een volledige opbouw

1. Lab volgens de installatiehandleiding, deel 1–9 (`docs/installatiehandleiding/`).
2. soar en `install-demo.sh` (deel 11), daarna de verhuizing naar VMnet1 en ufw.
3. `custom-minisoar` en `ossec.conf` op wazuh (deel 12 en 13).
4. `update.sh` met de AbuseIPDB-sleutel (deel 13).
5. SSH op pfSense, `soar-blocklist` plaatsen, `setup-response.sh` (deel 14).
6. `appsec-check.sh` en de labtests uit [tests-en-foutafhandeling.md](tests-en-foutafhandeling.md).

## Configuratie via omgevingsvariabelen (`/etc/minisoar/minisoar.env`)

| Variabele | Standaard | Betekenis |
|---|---|---|
| `MINISOAR_WAZUH_TOKEN`, `MINISOAR_FIXTURE_TOKEN`, `MINISOAR_ADMIN_TOKEN` | – (verplicht) | tokens per rol |
| `MINISOAR_DB` | `/var/lib/minisoar/minisoar.db` | SQLite-database |
| `MINISOAR_DEDUP_WINDOW_SECONDS` | `600` | venster om alerts tot één case te groeperen |
| `MINISOAR_MAX_BODY_BYTES` | `65536` | maximale grootte van een alert |
| `MINISOAR_ABUSEIPDB_KEY` | leeg | AbuseIPDB-sleutel; leeg = CTI uit |
| `MINISOAR_RISK_CONFIG` | `/etc/minisoar/risk.json` | gewichten van het risicomodel |
| `MINISOAR_BLOCK_MINUTES` | `15` | duur van een blokkering (1–1440) |
| `MINISOAR_BLOCKABLE_NETWORKS` | `10.10.20.0/24` | netwerken die geblokkeerd mogen worden |
| `MINISOAR_PFSENSE_HOST`, `MINISOAR_PFSENSE_USER` | `10.10.40.1`, `admin` | doel van de SSH-koppeling |
| `MINISOAR_PFSENSE_KEY`, `MINISOAR_PFSENSE_KNOWN_HOSTS` | `/etc/minisoar/pfsense_ed25519`, `/etc/minisoar/pfsense_known_hosts` | de respons staat pas aan als beide bestaan |
