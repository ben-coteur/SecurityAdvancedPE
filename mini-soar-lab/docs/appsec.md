# AppSec van de Mini-SOAR

De Mini-SOAR kan een IP blokkeren op de firewall en is daarom zelf een aantrekkelijk doelwit. Deze pagina beschrijft per AppSec-thema welke maatregel er is, waar die zit, en hoe je ze aantoont.

Aantonen op soar: `sudo bash deploy/appsec-check.sh` (zie [tests-en-foutafhandeling.md](tests-en-foutafhandeling.md)).

## Resultaat in het lab

Uitgevoerd op 02/12/2026 op soar (10.10.40.30), met de dienst `minisoar` actief. Labtest L13 in [tests-en-foutafhandeling.md](tests-en-foutafhandeling.md).

```text
== Authenticatie
PASS  Alert zonder token                                             401
PASS  Alert met verkeerd token                                       401
PASS  Alert met verkeerd schema (Basic)                              401
PASS  Cases zonder token                                             401
== Autorisatie (rol volgt uit het token)
PASS  Cases lezen met Wazuh-token                                    401
PASS  Cases lezen met fixture-token                                  401
PASS  Actie goedkeuren met Wazuh-token                               401
PASS  Alert insturen met admin-token                                 401
PASS  Cases lezen met admin-token                                    200
== Inputvalidatie
PASS  Verkeerd Content-Type (text/plain)                             415
PASS  Geen geldige JSON                                              400
PASS  JSON-lijst in plaats van object                                422
PASS  Ongeldig rule.level (99)                                       422
PASS  Body groter dan 64 KiB                                         413
PASS  Alert-id met SQL-tekens                                        422
PASS  Case-id geen getal                                             422
PASS  CTI voor privé-IP wordt niet opgevraagd                        400
== Scheiding echte alerts en testdata
PASS  Testfixture met Wazuh-token geweigerd                          422
== Beveiligingsheaders dashboard
PASS  Content-Security-Policy aanwezig en strikt                     1
PASS  X-Content-Type-Options: nosniff                                1
PASS  Dashboard bevat zelf geen gegevens (geen token nodig)          200

Resultaat: 21 geslaagd, 0 mislukt (2026-12-02T12:11:47+00:00)
```

Wat dit aantoont:

- **Authenticatie:** zonder geldig Bearer-token wordt elk verzoek geweigerd, ook met het juiste token in een ander schema.
- **Autorisatie:** elk token kan alleen zijn eigen rol uitvoeren. Het Wazuh-token kan geen cases lezen en geen acties goedkeuren. Het admin-token kan geen alerts insturen.
- **Inputvalidatie:** fout type, kapotte JSON, verkeerde structuur, waarden buiten bereik, te grote body en SQL-tekens worden geweigerd voordat er iets wordt opgeslagen.
- **CTI-afbakening:** een privé-adres wordt nooit naar AbuseIPDB gestuurd.
- **Testdata:** een fixture kan niet als echte Wazuh-alert binnenkomen.
- **Headers:** het dashboard krijgt een strikte CSP en `nosniff`. De pagina zelf bevat geen gegevens; die komen pas met het admin-token via de API.

Het script test alleen weigeringen en leesverzoeken, dus er werd niets in de database opgeslagen.

## Dreigingen waar we rekening mee houden

| Dreiging | Maatregel |
|---|---|
| Iemand stuurt valse alerts om een onschuldig IP te laten blokkeren | tokens per rol; blokkering alleen na menselijke goedkeuring; alleen ATTACK-adressen |
| Iemand misbruikt de Mini-SOAR om pfSense over te nemen | SSH-sleutel met een forced command die alleen `add`/`del`/`list` voor ATTACK-adressen aanvaardt |
| Aanvaller-gestuurde tekst in logregels (bv. een gebruikersnaam met HTML) | tekst wordt nooit als HTML weergegeven; strikte CSP |
| Geheimen lekken via Git, logs of screenshots | geheimen alleen op de VM's, nooit gelogd, `.gitignore` |
| Testdata vermengt met echte data | herkomst volgt uit het token; testfixtures met het Wazuh-token worden geweigerd |

## Authenticatie

| Maatregel | Detail |
|---|---|
| Drie aparte tokens | `MINISOAR_WAZUH_TOKEN`, `MINISOAR_FIXTURE_TOKEN`, `MINISOAR_ADMIN_TOKEN`, elk 64 hex-tekens (`openssl rand -hex 32`) |
| Sterkte afgedwongen | de dienst start niet als een token korter is dan 32 tekens of als twee tokens gelijk zijn |
| Vergelijking in constante tijd | `hmac.compare_digest` |
| Alleen `Authorization: Bearer` | andere schema's geven 401 |
| Dashboard | de pagina zelf bevat geen gegevens; de gegevens komen via de API met het admin-token, dat alleen in `sessionStorage` van dat tabblad staat |

## Autorisatie

| Endpoint | Wazuh-token | Fixture-token | Admin-token |
|---|---|---|---|
| `POST /api/v1/alerts` | ja (origin `wazuh`) | ja (origin `fixture`) | nee |
| `GET /api/v1/cases`, `/cases/{id}`, `/alerts` | nee | nee | ja |
| `GET /api/v1/cti/{ip}` | nee | nee | ja (alleen publieke IP's) |
| `GET /api/v1/response`, `/actions` | nee | nee | ja |
| `POST /api/v1/cases/{id}/propose`, `/actions/{id}/approve`/`reject`/`release` | nee | nee | ja |
| `GET /`, `/health`, `/docs` | open | open | open |

Bijkomende regels: testfixtures krijgen nooit CTI en nooit een respons. Een fixture met het Wazuh-token wordt geweigerd.

## Inputvalidatie

| Laag | Controle |
|---|---|
| Transport | `Content-Type: application/json`, anders 415; maximaal 64 KiB, ook bij chunked verzending, anders 413 |
| Formaat | geldige JSON en een object, anders 400/422 |
| Schema (Pydantic) | `id` volgens `^\d{1,12}\.\d{1,20}$`; `rule.id` alleen cijfers; `rule.level` 0–16; `agent.id` 3–6 cijfers; IP-adressen geparst met `ipaddress`; maximale lengtes voor tekstvelden |
| Database | alleen geparametriseerde SQL-query's; `CHECK` op origin en status; unieke index tegen dubbele data |
| Padparameters | `case_id` en `action_id` als integer, `origin` als `wazuh`/`fixture` |
| pfSense-script | strikte controle van IP en opdracht; geen shell-uitbreiding (`set -f`) |

## Secretbeheer

| Geheim | Waar | Rechten | Nooit in |
|---|---|---|---|
| drie API-tokens, AbuseIPDB-sleutel | `/etc/minisoar/minisoar.env` op soar | `root:minisoar 640` | Git, logs, schermafbeeldingen |
| Wazuh-token (kopie) | `/var/ossec/etc/ossec.conf` op wazuh | `root:wazuh 660` | Git |
| geheime SSH-sleutel naar pfSense | `/etc/minisoar/pfsense_ed25519` | `minisoar:minisoar 600` | Git |
| hostsleutel van pfSense | `/etc/minisoar/pfsense_known_hosts` | `root:minisoar 640` | – |
| Wazuh-wachtwoorden | `wazuh-install-files.tar` op wazuh | root | Git |

- Tokens worden op de VM zelf aangemaakt (`install-demo.sh`), niet in deze repository.
- De AbuseIPDB-sleutel wordt onzichtbaar ingelezen (`read -rs` in `update.sh`).
- Het Integrator-script en de CTI-module loggen nooit tokens of sleutels.
- `.gitignore` sluit `*.env`, `*.db`, sleutelbestanden en `wazuh-install-files.tar` uit.

## Logging en audit

| Bron | Inhoud |
|---|---|
| `journalctl -u minisoar` | start met configuratiestatus; per alert: herkomst, id, regel, bron-IP, resultaat; afgewezen alerts met de reden; voorstellen, blokkeringen, CTI-fouten |
| `action_events` (SQLite) | audittrail per respons met tijdstip, gebeurtenis en detail |
| `/var/ossec/logs/integrations.log` | per doorgestuurde alert: regel, niveau, HTTP-status, antwoord |
| pfSense syslog `soar-blocklist` en firewalllog | elke `add`/`del` en elk geblokkeerd pakket |
| ruwe alert met SHA-256 | onveranderd bewijs per alert in de tabel `alerts` |

## Webbeveiliging van het dashboard

- Alle gegevens worden met `textContent` ingevoegd, nooit als HTML. Getest met een logregel `<img src=x onerror=…>` en een gebruikersnaam `<b id=pwn>`: er werd niets uitgevoerd.
- `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; …; frame-ancestors 'none'`. Geen inline scripts, geen externe bronnen.
- `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- Geen cookies: de token gaat mee als header, dus CSRF is hier niet van toepassing.

## Hardening van de host

- systemd: eigen gebruiker `minisoar`, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `PrivateDevices`, beperkte adresfamilies.
- De code in `/opt/minisoar/app` is van root; de dienst kan ze niet wijzigen.
- ufw op soar: SSH alleen vanaf 10.10.40.10; HTTPS (443) alleen vanaf 10.10.40.20 en 10.10.40.10. Poort 8000 luistert alleen op 127.0.0.1 (sinds versie 0.4).
- pfSense blokkeert de endpoint-netwerken richting management (Block PRIVATE_NETWORKS).
- Python-pakketten worden vastgelegd in `/opt/minisoar/requirements.lock`.

## Resultaat na HTTPS (versie 0.4)

Uitgevoerd op 02/12/2026 op soar, na `setup-https.sh --finish`. Labtest L19. De eerste 21 controles zijn dezelfde als hierboven en slaagden opnieuw; nieuw zijn:

```text
PASS  API-documentatie /docs uitgeschakeld                           404
PASS  API-schema /openapi.json uitgeschakeld                         404
== Transport (HTTPS via NGINX)
PASS  HTTPS met de lab-CA: certificaat geldig                        200
PASS  HTTPS zonder de lab-CA: geweigerd (curl 60)                    60
PASS  HSTS-header aanwezig                                           1
PASS  API via HTTPS zonder token                                     401
PASS  Body groter dan 64 KiB via NGINX                               413
PASS  Poort 8000 niet bereikbaar op 10.10.40.30                      000
PASS  Rate limiting: 150 snelle verzoeken geven 429                  1
      (111 van de 150 verzoeken kregen 429)

Resultaat: 30 geslaagd, 0 mislukt (2026-12-02T15:39:25+00:00)
```

De rate limiting liet 39 van de 150 verzoeken door: de burst van 40 plus wat er in de korte duur bijkwam. De rest kreeg 429 en bereikte de applicatie niet.

## Resultaat na de persoonlijke accounts (versie 0.5)

Uitgevoerd op 02/12/2026 op soar (L25): **32 geslaagd, 0 mislukt**. Nieuw ten opzichte van de 30 controles van versie 0.4:

```text
PASS  Gedeeld admin-token via het netwerk geweigerd                  401
PASS  Wazuh-token geeft geen leesrechten via HTTPS                   401
...
Resultaat: 32 geslaagd, 0 mislukt (2026-12-02T17:19:26+00:00)
```

De controles op de rollen zelf (een lezer kan niets voorstellen, een analist kan zijn eigen voorstel niet goedkeuren) staan in L23 en L24: daarvoor zijn persoonlijke tokens nodig, en die slaat het script bewust niet op.

## Automatische securityscans

Bij elke push draaien in GitHub Actions: de unittests, **Bandit** (statische analyse), **pip-audit** (kwetsbare pakketten) en **Gitleaks** (geheimen in de volledige historiek). Details en de verantwoording van de gemarkeerde Bandit-meldingen: [automatisatie-en-scripts.md](automatisatie-en-scripts.md#continue-integratie-github-actions).

## Bekende beperkingen

| Beperking | Risico | Mogelijke verbetering |
|---|---|---|
| ~~Verkeer naar poort 8000 gaat over HTTP~~ | – | **opgelost in versie 0.4**: HTTPS via NGINX met een lab-CA ([https.md](https.md)) |
| ~~Eén admin-token voor alle analisten~~ | – | **opgelost in versie 0.5**: persoonlijke accounts met rollen en het vier-ogenprincipe ([accounts-en-hardening.md](accounts-en-hardening.md)) |
| Oude cases met risico hoog krijgen na een herstart opnieuw een automatisch voorstel | na `update.sh` verscheen actie #5 voor case #10 van uren eerder | automatisch voorstellen alleen als de laatste alert recent is; cases kunnen afsluiten |
| ~~Geen rate limiting~~ | – | **opgelost in versie 0.4**: `limit_req` per bron-IP in NGINX |
| ~~`/docs` (Swagger) is open~~ | – | **opgelost in versie 0.4**: uitgeschakeld, alleen aan met `MINISOAR_API_DOCS=1` |
| Integrator houdt geen wachtrij bij | alerts gaan verloren als soar onbereikbaar is | wachtrij of opnieuw inlezen uit `alerts.json` |
