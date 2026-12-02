# Automatisatie en setupscripts

Alle scripts staan in `minisoar/`. Ze zijn idempotent: opnieuw uitvoeren is veilig en overschrijft geen tokens, sleutels of gegevens.

| Script | Waar uitvoeren | Wanneer | Wat het doet |
|---|---|---|---|
| `deploy/install-demo.sh` | soar, met sudo | eerste installatie | installeert de pakketten (`python3-venv`, `sqlite3`, `jq`, `curl`); maakt de systeemgebruiker `minisoar`; zet de code in `/opt/minisoar/app` (eigendom van root); maakt een venv met FastAPI en Uvicorn en schrijft `requirements.lock`; maakt drie tokens in `/etc/minisoar/minisoar.env` (640); zet `risk.json`; installeert en start de systemd-dienst; laadt vier testfixtures; toont de dashboard-URL en het admin-token |
| `deploy/update.sh` | soar, met sudo | bij elke nieuwe versie | maakt eerst een back-up van de database (`sqlite3 .backup`); vervangt de code; installeert de pakketten; zet `risk.json` als die ontbreekt; vraagt eenmalig en onzichtbaar de AbuseIPDB-sleutel; herstart de dienst en controleert `/health`. Laadt **geen** testfixtures. |
| `deploy/setup-response.sh` | soar, met sudo | eenmalig voor fase 4 | maakt een ed25519-sleutel voor `minisoar`; haalt de hostsleutel van pfSense op; toont de beperkte regel voor *Authorized SSH Keys*; test `list`, de weigering van `id` en de weigering van een management-adres; schakelt de koppeling zelf uit als een controle faalt; herstart de dienst |
| `deploy/manage-accounts.sh` | soar, met sudo | per persoon (`add`), bij verlies of lek (`rotate`), bij vertrek (`remove`) | persoonlijke accounts in `/etc/minisoar/accounts.json`: alleen de SHA-256 van het token; toont het token één keer; controleert het bestand met de code van de dienst en herstart die. Details: [accounts-en-hardening.md](accounts-en-hardening.md) |
| `deploy/wazuh/setup-ufw-wazuh.sh` | wazuh, met sudo | eenmalig (deel 16) | ufw op de Wazuh-manager: SSH en dashboard alleen vanaf 10.10.40.10, agents alleen vanaf 10.10.30.0/24; zet ufw na 5 minuten automatisch terug uit tenzij bevestigd |
| `deploy/setup-https.sh` | soar, met sudo | eenmalig voor deel 15; `--finish` daarna; `--renew` bij verval | fase A: installeert NGINX, maakt een lab-CA met name constraints en een servercertificaat, configureert NGINX op 443 met rate limiting, opent 443 in ufw. Fase B (`--finish`): alleen als er al een alert van wazuh via HTTPS binnenkwam; zet Uvicorn op 127.0.0.1 en sluit 8000. Details: [https.md](https.md) |
| `deploy/nginx/minisoar.conf` | soar, via `setup-https.sh` | – | NGINX-configuratie: TLS 1.2/1.3, HSTS, `client_max_body_size 64k`, rate limiting per bron-IP, proxy naar 127.0.0.1:8000 |
| `deploy/appsec-check.sh` | soar, met sudo | om de AppSec aan te tonen | 23 controles op authenticatie, autorisatie, inputvalidatie, scheiding van testdata, headers en de uitgeschakelde API-documentatie; na deel 15 nog 7 op TLS, HSTS, de body-limiet in NGINX, poort 8000 en rate limiting (30 in totaal); PASS/FAIL per controle; slaat niets op |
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
| `MINISOAR_BIND` | `0.0.0.0` | adres waarop Uvicorn luistert; `setup-https.sh --finish` zet `127.0.0.1` |
| `MINISOAR_ACCOUNTS` | `/etc/minisoar/accounts.json` | persoonlijke accounts; ontbreekt het bestand, dan werkt alleen het gedeelde admin-token |
| `MINISOAR_API_DOCS` | leeg (uit) | `1` zet `/docs` en `/openapi.json` aan, alleen voor ontwikkeling |
| `MINISOAR_BLOCK_MINUTES` | `15` | duur van een blokkering (1–1440) |
| `MINISOAR_BLOCKABLE_NETWORKS` | `10.10.20.0/24` | netwerken die geblokkeerd mogen worden |
| `MINISOAR_PFSENSE_HOST`, `MINISOAR_PFSENSE_USER` | `10.10.40.1`, `admin` | doel van de SSH-koppeling |
| `MINISOAR_PFSENSE_KEY`, `MINISOAR_PFSENSE_KNOWN_HOSTS` | `/etc/minisoar/pfsense_ed25519`, `/etc/minisoar/pfsense_known_hosts` | de respons staat pas aan als beide bestaan |

## Continue integratie: GitHub Actions

De workflow `.github/workflows/mini-soar-lab.yml` staat in de **root** van de repository (GitHub zoekt workflows alleen daar), niet in de map `mini-soar-lab`. Hij draait bij elke push of pull request die iets in `mini-soar-lab/` wijzigt, en kan ook met de hand gestart worden (**Actions → Mini-SOAR tests en securityscans → Run workflow**).

| Job | Wat | Faalt als |
|---|---|---|
| Unittests | `python -m unittest discover -s tests -v` met Python 3.12 | een test faalt |
| Bandit | statische analyse van `app/` en `integrations/custom-minisoar`; eerst een volledig rapport ter info, dan de controle | een bevinding van niveau **middel of hoog** met minstens middelmatige zekerheid |
| pip-audit | bekende kwetsbaarheden in de Python-pakketten; gebruikt `requirements.lock` (de exacte versies van soar) als die in de repository staat, anders `requirements.txt` | een pakket een bekende kwetsbaarheid heeft |
| Gitleaks | geheimen in **de volledige Git-historiek** van de repository, niet alleen in de huidige bestanden; de binary wordt gecontroleerd met de officiële checksum | er een token, sleutel of wachtwoord gevonden wordt |

De workflow heeft alleen leesrechten (`permissions: contents: read`) en gebruikt geen geheimen. Het resultaat per job staat in de samenvatting van de run; dat is het bewijs voor de AppSec-scans.

### Bewust gemarkeerde Bandit-meldingen

Bandit meldt sommige patronen die hier veilig zijn. Die zijn in de code gemarkeerd met `# nosec` en een reden, zodat een nieuwe, echte melding niet tussen de valse verdwijnt:

| Plaats | Melding | Waarom veilig |
|---|---|---|
| `store.py`, migratie | B608: SQL met f-string | kolomnaam en type komen uit de vaste lijst `CASE_RISK_COLUMNS` |
| `store.py`, `PRAGMA user_version` | B608 | vaste integer `SCHEMA_VERSION` |
| `store.py`, alertlijsten | B608 | vaste kolomlijst; alle waarden gaan als `?`-parameter |
| `response.py`, open actie per IP | B608 | alleen `?`-plaatshouders worden ingevoegd |
| `cti.py`, opvraging | B310: URL openen | vaste https-URL van AbuseIPDB; alleen de querystring varieert, via `urlencode` |
| `custom-minisoar`, verzending | B310 | `hook_url` wordt vooraf beperkt tot `http://` of `https://` |

Meldingen van niveau laag, zoals het gebruik van `subprocess` voor `ssh` naar pfSense (zonder shell, met een vaste argumentenlijst), blijven zichtbaar in het volledige rapport.

