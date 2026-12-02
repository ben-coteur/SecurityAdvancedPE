# CTI-verrijking (Cyber Threat Intelligence)

## Afbakening

| Regel | Waarom |
|---|---|
| CTI alleen voor **publieke** IP-adressen (`ipaddress.is_global`) | Een reputatiedienst kent geen privé-adressen. 10.10.20.50 bestaat duizenden keren in andere netwerken; een score daarvoor zou zinloos of misleidend zijn. |
| Privé-adressen **nooit** naar buiten sturen | De interne adressering lekt dan niet naar een externe dienst. |
| Privé-adressen **niet kunstmatig als publiek behandelen** | Er is geen "nep-publiek IP" voor 10.10.20.50. De case toont eerlijk *CTI: niet van toepassing: privé-adres* en krijgt 0 CTI-punten. |
| Testfixtures **nooit** bevragen | Testdata mag geen echte quota verbruiken en geen externe sporen nalaten. De case toont *niet bevraagd: testfixture*. |
| CTI is aanvullend | maximaal 20 van de 100 punten; een case wordt nooit alleen door CTI "hoog" |

Code: `minisoar/app/cti.py`, `minisoar/app/scoring.py`. Configuratie: `MINISOAR_ABUSEIPDB_KEY` in `/etc/minisoar/minisoar.env`.

## Bron: AbuseIPDB APIv2 `check`

| Onderdeel | Waarde |
|---|---|
| Verzoek | `GET https://api.abuseipdb.com/api/v2/check?ipAddress=<ip>&maxAgeInDays=90` |
| Headers | `Key: <sleutel>`, `Accept: application/json` |
| Gebruikt veld | `abuseConfidenceScore` (0–100) → `score × 0,2` punten |
| Bewaard ter info | `totalReports`, `countryCode`, `isp`, `usageType`, `lastReportedAt`, `isWhitelisted` |
| Cache | 24 uur per IP in SQLite-tabel `cti_cache` |
| Tijdstip | na het HTTP-antwoord aan Wazuh (achtergrondtaak), daarna wordt de score herberekend |

## Foutafhandeling

| Situatie | Status in de cache | Effect op de score |
|---|---|---|
| geen sleutel ingesteld | `not_configured` | 0 punten, uitleg "niet geconfigureerd" |
| HTTP 429 (limiet bereikt) | `rate_limited` | 0 punten; een eerder geldig resultaat blijft behouden |
| time-out, DNS-fout, 5xx | `error` | 0 punten; een eerder geldig resultaat blijft behouden |
| onverwacht antwoord | `error` | 0 punten |
| privé-IP aangeboden | wordt niet verstuurd | – |

De dienst gooit bij CTI-fouten nooit een fout naar Wazuh: de alert is op dat moment al opgeslagen en beantwoord.

## Hoe aangetoond

Het lab gebruikt alleen privé-adressen, dus een echte CTI-verrijking kan in de keten niet voorkomen. De koppeling is daarom apart getest.

| Test | Resultaat |
|---|---|
| `GET /api/v1/cti/118.25.6.39` (voorbeeld-IP uit de AbuseIPDB-documentatie), 23/11/2026 | `status: ok`, `abuse_score: 0`, `total_reports: 2`, `CN`, Tencent Cloud. Een tweede opvraging kwam uit de cache. |
| `GET /api/v1/cti/10.10.20.50` | HTTP 400 "Niet van toepassing", niets verstuurd |
| Lab-cases met bron 10.10.20.50 | CTI-onderdeel: "niet van toepassing: privé-adres", 0 punten |
| Unittests | antwoord correct verwerkt, juiste headers, 429 → `rate_limited`, time-out → `error`, privé-IP nooit verstuurd, cache en behoud van een geldig resultaat bij een fout, testfixtures nooit bevraagd |

## Testdata duidelijk gemarkeerd

- Elk fixturebestand in `minisoar/fixtures/` bevat `"minisoar_fixture": true`.
- Fixtures worden alleen met het **fixture-token** ingestuurd. De herkomst in de database is dan `fixture`.
- Een fixture met het Wazuh-token wordt geweigerd (HTTP 422).
- Op het dashboard draagt elke fixture-case het gestippelde label **TEST**. Er is ook een filter *Testfixtures*.
- Fixture-cases en Wazuh-cases worden nooit samengevoegd. Fixtures krijgen nooit CTI en nooit een responsvoorstel.
