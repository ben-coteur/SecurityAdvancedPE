# Mini-SOAR (code)

Python 3.12, FastAPI, Uvicorn, Pydantic 2, SQLite. Er zijn geen andere afhankelijkheden: de CTI-client en het Integrator-script gebruiken alleen de standaardbibliotheek.

| Bestand | Rol |
|---|---|
| `app/main.py` | API, authenticatie en rechten per rol, dashboardroutes, achtergrondtaak voor de respons |
| `app/accounts.py` | persoonlijke accounts: rollen lezer/analist/admin, tokens als SHA-256, noodtoegang alleen lokaal |
| `app/models.py` | validatie van Wazuh-alerts (Pydantic) |
| `app/store.py` | SQLite: schema met migratie, deduplicatie, cases, CTI-cache, risico-opslag |
| `app/risk.py` | risicomodel (optelsom met uitleg) |
| `app/cti.py` | AbuseIPDB-client, alleen voor publieke IP's |
| `app/scoring.py` | verbindt opslag, CTI en risicomodel |
| `app/response.py` | voorstel, goedkeuring (vier-ogenprincipe), verval en herstel van blokkeringen; SSH naar pfSense |
| `app/static/` | dashboard (geen externe bronnen, strikte CSP) |
| `deploy/` | scripts, systemd-unit, `risk.json`, pfSense-script |
| `integrations/custom-minisoar` | Wazuh Integrator-script |
| `fixtures/` | testalerts, gemarkeerd met `"minisoar_fixture": true` |
| `tests/` | 75 unittests |

## Tests

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests -v
```

## Installeren en bijwerken

Zie [../docs/automatisatie-en-scripts.md](../docs/automatisatie-en-scripts.md) en de [installatiehandleiding](../docs/installatiehandleiding/), deel 11–14.
