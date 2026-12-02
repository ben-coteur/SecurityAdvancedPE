# AppSec van de Mini-SOAR

De Mini-SOAR kan een IP blokkeren op de firewall en is daarom zelf een aantrekkelijk doelwit. Deze pagina beschrijft per AppSec-thema welke maatregel er is, waar die zit, en hoe je ze aantoont.

Aantonen op soar: `sudo bash deploy/appsec-check.sh` (zie [tests-en-foutafhandeling.md](tests-en-foutafhandeling.md)).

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
- ufw op soar: SSH alleen vanaf 10.10.40.10; TCP 8000 alleen vanaf 10.10.40.20 en 10.10.40.10.
- pfSense blokkeert de endpoint-netwerken richting management (Block PRIVATE_NETWORKS).
- Python-pakketten worden vastgelegd in `/opt/minisoar/requirements.lock`.

## Bekende beperkingen

| Beperking | Risico | Mogelijke verbetering |
|---|---|---|
| Verkeer naar poort 8000 gaat over HTTP, niet HTTPS | tokens zijn leesbaar voor wie het management-netwerk kan afluisteren | TLS met een eigen certificaat in Uvicorn |
| Eén admin-token voor alle analisten | goedkeuringen zijn niet aan een persoon gekoppeld | accounts per analist, of tokens per persoon |
| Geen rate limiting | iemand met een geldig token kan de dienst overspoelen | limiet per token, of een reverse proxy |
| `/docs` (Swagger) is open | toont de API-structuur, geen gegevens | uitschakelen buiten de labomgeving |
| Integrator houdt geen wachtrij bij | alerts gaan verloren als soar onbereikbaar is | wachtrij of opnieuw inlezen uit `alerts.json` |
