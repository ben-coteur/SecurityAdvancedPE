# Testoverzicht

Per test: wat we verwachtten, wat we effectief zagen, de status en waar het bewijs staat. De details staan in [docs/tests-en-foutafhandeling.md](docs/tests-en-foutafhandeling.md) (labtests L1–L16), [docs/scenarios.md](docs/scenarios.md) (scenario's S1–S7) en [docs/appsec.md](docs/appsec.md#resultaat-in-het-lab) (AppSec-controle).

**Statussen:**
- **Geslaagd**: in het lab uitgevoerd en zoals verwacht.
- **Unittest**: alleen automatisch getest, omdat een labtest niet kan of niet zinvol is.
- **Gepland**: nog uit te voeren.

## Keten: detectie, verwerking en respons

| # | Test | Verwacht | Effectief | Status | Bewijs |
|---|---|---|---|---|---|
| 1 | Mislukte SSH-aanmelding vanaf attack | alert in Wazuh (5760) | 5760 met `srcip` 10.10.20.50 en `dstuser` | Geslaagd 23/11 | S1, L1 |
| 2 | Alert doorsturen | case in de Mini-SOAR | `HTTP 201` in `integrations.log`, case zichtbaar | Geslaagd 23/11 | L1, L2 |
| 3 | Meerdere gelijkaardige alerts | samengevoegd in één case | 11× 5760 → één case (#9) | Geslaagd 02/12 | S2, L9 |
| 4 | Dubbele alert-id | geen dubbele registratie | 2× `HTTP 200 duplicate`, `alert_row_id` 16 bleef, 3 alerts bleven 3 | Geslaagd 02/12 | S4, L8 |
| 5 | Verschillende gerelateerde alerts | correlatie en hogere score | case 5760: 28 → 38 zodra 2502 binnenkwam; case 5710: 28 → 38 na S2 | Geslaagd 23/11 en 02/12 | S1, S2, S7 |
| 6 | Brute force op root | risico hoog | case #9: **68 hoog** (13 + 30 + 10 + 5 + 10) | Geslaagd 02/12 | S2, L9 |
| 7 | Case met hoog risico | automatisch responsvoorstel | actie #2 *door systeem*, één voorstel voor twee hoge cases | Geslaagd 02/12 | S2 |
| 8 | Blokkering zonder goedkeuring | geen firewallwijziging | actie #2 bleef *Voorgesteld* tot de analist goedkeurde; pas daarna stond het IP in `SOAR_BLOCKLIST` | Geslaagd 02/12 | S2, L11 |
| 9 | Goedgekeurde blokkering | verkeer geblokkeerd | ping 100% packet loss, poort 22 time-out | Geslaagd 23/11 | L4 |
| 10 | Manuele opheffing | verkeer opnieuw toegestaan | meteen weer bereikbaar | Geslaagd 23/11 en 02/12 | L5, L11 |
| 11 | Verstrijken van 15 minuten | automatische opheffing | status *Verlopen*, verkeer terug | Geslaagd 23/11 | L6 |
| 12 | pfSense-regels herladen | blokkering opnieuw gesynchroniseerd | event *hersteld*, IP terug in de tabel | Geslaagd 02/12 | L11 |
| 13 | Herstart van de Mini-SOAR tijdens een blokkering | blokkering blijft actief | na de herstart nog *Actief*, IP in de tabel, ping geblokkeerd | Geslaagd 02/12 | L15 |
| 14 | pfSense onbereikbaar tijdens goedkeuring | status *mislukt*, geen valse succesmelding | actie #4 *Mislukt* (`Connection timed out`), IP niet in de tabel | Geslaagd 02/12 | L16 |
| 15 | Mini-SOAR onbereikbaar voor Wazuh | fout in `integrations.log`, Wazuh blijft werken | zoals verwacht; alert van die poging niet in de Mini-SOAR (bekende beperking) | Geslaagd 02/12 | L10 |

## False positives en uitzonderingen

| # | Test | Verwacht | Effectief | Status | Bewijs |
|---|---|---|---|---|---|
| 16 | Beheerder typt een fout wachtwoord | laag, geen voorstel | case #3: **18 laag** | Geslaagd 23/11 | S3, L7 |
| 17 | Blokkering van een management-IP | geweigerd | case #13 (middel 40, bron 10.10.40.10): *Geen voorstel mogelijk: beschermd adres* | Geslaagd 02/12 | L14, `test_management_ip_never_blockable` |
| 18 | Onbestaande gebruiker (5710) | eigen case, laag | case #8: 18 → 23 → 28 laag | Geslaagd 02/12 | S7 |
| 19 | Blokkering vanuit een testfixture | geweigerd | fixture met Wazuh-token: 422; fixtures nooit naar respons | Geslaagd 02/12 | S6, L13, `test_fixture_never_proposed` |

## CTI

| # | Test | Verwacht | Effectief | Status | Bewijs |
|---|---|---|---|---|---|
| 20 | CTI bij een publiek IP | reputatiegegevens | 118.25.6.39: `status ok`, score 0, 2 meldingen | Geslaagd 23/11 | L3 |
| 21 | CTI bij een privé-IP | geen externe opvraging | HTTP 400, niets verstuurd; cases: "niet van toepassing" | Geslaagd 23/11 en 02/12 | L3, L13 |
| 22 | AbuseIPDB-sleutel fout | gecontroleerde foutafhandeling | `status error`, geen crash; met de juiste sleutel weer `ok` | Geslaagd 02/12 | L12, `test_rate_limit_and_errors` |
| 23 | AbuseIPDB-limiet (429) of time-out | `rate_limited`/`error`, eerder resultaat blijft | in de unittests zoals verwacht | Unittest | `test_rate_limit_and_errors`, `test_enrich_uses_cache_and_keeps_good_value_on_error` |

## Application security

| # | Test | Verwacht | Effectief | Status | Bewijs |
|---|---|---|---|---|---|
| 24 | Geen of ongeldig API-token | 401 | 401 (4 controles) | Geslaagd 02/12 | L13 |
| 25 | Token van de verkeerde rol | 401 | Wazuh- en fixture-token kunnen niet lezen of goedkeuren; admin-token kan geen alerts sturen | Geslaagd 02/12 | L13 |
| 26 | Ongeldige JSON, verkeerd type, te groot, ongeldige waarden, SQL-tekens | 400 / 413 / 415 / 422 | zoals verwacht (8 controles) | Geslaagd 02/12 | L13 |
| 27 | Security headers dashboard | strikte CSP, `nosniff` | aanwezig | Geslaagd 02/12 | L13 |
| 28 | HTML in een logregel | niet uitgevoerd | als tekst getoond | Geslaagd | [appsec.md](docs/appsec.md#webbeveiliging-van-het-dashboard) |
| 29 | SSH-sleutel naar pfSense misbruiken (`id`, management-adres) | geweigerd | geweigerd | Geslaagd 23/11 | `setup-response.sh` |
| 30 | Onleesbaar alertbestand bij de Integrator | fout gelogd, geen crash | `ERROR alertbestand niet leesbaar` | Geslaagd 02/12 | L8 (voorbereiding) |

## HTTPS (versie 0.4)

| # | Test | Verwacht | Effectief | Status | Bewijs |
|---|---|---|---|---|---|
| 35 | Alert van Wazuh via HTTPS | `HTTP 201`, zichtbaar in de access-log van NGINX | 2 alerts (5710) met 201, case #14 | Geslaagd 02/12 | L17 |
| 36 | Dashboard via HTTPS in Windows | slotje, uitgever *Mini-SOAR lab CA* | slotje, geen waarschuwing | Geslaagd 02/12 | [https.md](docs/https.md) stap 3 |
| 37 | Poort 8000 van buitenaf | niet bereikbaar | `000` (geen verbinding) | Geslaagd 02/12 | L18, L19 |
| 38 | HTTPS zonder de lab-CA | verbinding geweigerd | curl-fout 60 | Geslaagd 02/12 | L19 |
| 39 | Integrator met een andere CA of verkeerde hostnaam | niets verstuurd, `TLS-fout` gelogd | zoals verwacht | Unittest | `test_other_ca_refused`, `test_hostname_mismatch_refused` |
| 40 | Lab-CA buiten het lab-netwerk | certificaat ongeldig (name constraints) | `openssl verify` faalt | Unittest | `test_name_constraints_block_foreign_address` |
| 41 | Rate limiting | 429 boven de limiet | 111 van 150 snelle verzoeken: 429 | Geslaagd 02/12 | L19 |
| 42 | `/docs` en `/openapi.json` | 404 | 404 | Geslaagd 02/12 | L19, `test_docs_disabled_by_default` |

## Persoonlijke accounts en hardening (versie 0.5)

| # | Test | Verwacht | Effectief | Status | Bewijs |
|---|---|---|---|---|---|
| 43 | Analist keurt eigen voorstel goed | geweigerd (403), niets op pfSense | actie #7: *Vier-ogenprincipe: …* via de API; dashboard: *wacht op een andere analist* | Geslaagd 02/12 | `test_analyst_cannot_approve_own_proposal` |
| 44 | Andere analist of admin keurt goed | actief, naam in *Beslist door* en in de audittrail | actie #7 goedgekeurd door timo (admin); actie #5 (systeem) door ben (analist) | Geslaagd 02/12 | `test_other_analyst_approves_and_is_recorded`, `test_admin_override_is_visible_in_audit` |
| 45 | Lezer probeert een voorstel | 403 | 403 | Geslaagd 02/12 | `test_role_permissions` |
| 46 | Gedeeld admin-token via het netwerk | 401 zodra er persoonlijke accounts zijn | 401 | Geslaagd 02/12 (L25) | `test_shared_token_only_local_once_accounts_exist` |
| 47 | ufw op wazuh | beheer werkt, soar → wazuh:22 geblokkeerd, agent actief | zoals verwacht | Geslaagd 02/12 (L21) | – |
| 48 | Management naar de labsegmenten | alleen SSH en ping | poort 80: van `refused` naar `timed out`; 22 open | Geslaagd 02/12 (L22) | – |
| 49 | Back-up van de databank bruikbaar | `integrity_check` = ok | ok, 38 alerts, 5 acties | Geslaagd 02/12 (L26) | – |

## Automatische scans (GitHub Actions)

| # | Scan | Verwacht | Effectief | Status | Bewijs |
|---|---|---|---|---|---|
| 31 | Unittests bij elke push | alle OK | 56 OK; vanaf versie 0.4: 63 OK | Geslaagd 02/12 | tabblad Actions |
| 32 | Bandit | geen bevindingen middel of hoog | geen; de gemarkeerde meldingen staan verantwoord in [automatisatie-en-scripts.md](docs/automatisatie-en-scripts.md#bewust-gemarkeerde-bandit-meldingen) | Geslaagd 02/12 | tabblad Actions |
| 33 | pip-audit | geen bekende kwetsbaarheden | geen (gecontroleerd: `requirements.txt`) | Geslaagd 02/12 | tabblad Actions |
| 34 | Gitleaks over de volledige historiek | geen geheimen | geen geheimen gevonden | Geslaagd 02/12 | tabblad Actions |

De eerste run faalde op twee punten, en die zijn bewust in het bewijs opgenomen:

- **Bandit** meldde drie patronen van niveau middel in een oudere versie van de code, zonder verantwoording. Na de verantwoording met `# nosec` (zie hierboven) bleef er niets over van niveau middel of hoog.
- **Gitleaks** kon niet downloaden: de link in de workflow wees naar een vals domein, en het certificaat werd geweigerd. De URL komt nu uit `github.server_url` ([ai-log.md](docs/ai-log.md#6-fouten-van-de-ai-en-hoe-ze-opgevangen-werden)).

## Unittests

75 tests, allemaal OK (lokaal wordt de test op `/docs` overgeslagen als FastAPI ontbreekt; in GitHub Actions draait hij wel). Lijst per onderwerp in [docs/tests-en-foutafhandeling.md](docs/tests-en-foutafhandeling.md#1-unittests).

## Meetresultaten

| Meting | Waarde | Bron |
|---|---|---|
| Alerts tegenover cases (S2) | 16 alerts → 3 cases (11× 5760, 4× 2502, 1× 5763) | dashboard 02/12 |
| Dubbele alerts tegengehouden (L8) | 2 van 2 | `integrations.log` 02/12 |
| Tijd van alert in Wazuh tot antwoord van de Mini-SOAR | **mediaan 1 s**, maximum 5 s; 32 van de 34 alerts binnen 1 s | 34 automatisch doorgestuurde alerts van 22/11 tot 02/12: het alert-id begint met het tijdstip van de alert, de logregel van de Integrator wordt geschreven na het antwoord. Resolutie: 1 s. |
| Alerts die de Mini-SOAR bereikten | 34 van 34 automatisch doorgestuurd, alle met HTTP 201 (buiten L10, waar de dienst bewust gestopt was) | `integrations.log` |
| Tijd van goedkeuring tot blokkering in pfSense | **minder dan 1 s** bij 3 van 3 acties (#5, #6, #7): `decided_at` en `activated_at` in dezelfde seconde | `actions`-tabel, resolutie 1 s |
