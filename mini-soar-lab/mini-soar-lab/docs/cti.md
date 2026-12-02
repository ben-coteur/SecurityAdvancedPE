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

## Welke gegevens we verzamelen en waarom

| Gegeven | Gebruikt voor | Waarom |
|---|---|---|
| `abuseConfidenceScore` (0–100) | de risicoscore (× 0,2, max. 20 punten) | het enige samengevatte oordeel van AbuseIPDB; transparant en na te rekenen |
| `totalReports`, `lastReportedAt` | alleen ter info, opvraagbaar via `GET /api/v1/cti/{ip}` | toont of een score op veel recente meldingen steunt of op een paar oude |
| `countryCode`, `isp`, `usageType` | alleen ter info, opvraagbaar via `GET /api/v1/cti/{ip}` | context, bv. een cloudprovider of een telecomoperator; **telt bewust niet mee**, om geen vooroordeel per land of provider in de score te bouwen |
| `isWhitelisted` | alleen ter info, opvraagbaar via `GET /api/v1/cti/{ip}` | waarschuwt dat het om een bekende, legitieme dienst kan gaan |

We sturen alleen het IP-adres naar AbuseIPDB, nooit gebruikersnamen, logregels of interne adressen. We melden zelf niets aan AbuseIPDB (alleen `check`, geen `report`).

## Waarom een hoge reputatiescore op zich geen reden is om te blokkeren

Een slechte reputatie is een aanwijzing, geen bewijs. Daarom telt CTI voor maximaal 20 punten, en kan een case nooit alleen door CTI middel (30) of hoog (60) worden.

| Reden | Toelichting |
|---|---|
| **Gedeelde adressen** | Achter één publiek IP zitten vaak veel gebruikers: NAT bij bedrijven, carrier-grade NAT bij mobiele operatoren, VPN-diensten, Tor-exits. Een slechte score kan van iemand anders komen. |
| **Hergebruikte cloudadressen** | Cloudproviders geven IP's opnieuw uit. Wie vandaag een IP krijgt, erft de meldingen van de vorige huurder. |
| **Verouderde of valse meldingen** | Meldingen zijn crowdsourced en worden niet allemaal gecontroleerd. Een concurrent of een fout ingestelde honeypot kan een IP onterecht laten scoren. |
| **Het omgekeerde gebeurt ook** | Een aanvaller op een nieuw of schoon IP heeft score 0. Zonder intern bewijs zou CTI hem doorlaten; met ons model blijft het interne bewijs doorslaggevend. |
| **Geen verband met wat hier gebeurde** | De score zegt wat een IP elders deed, niet wat het in ons netwerk doet. Een blokkering moet gebaseerd zijn op gedrag dat Wazuh hier zag. |

In deze opstelling is een publiek IP bovendien **nooit blokkeerbaar**: alleen 10.10.20.0/24 kan in `SOAR_BLOCKLIST` komen ([response.md](response.md)). CTI beïnvloedt dus de prioriteit van een case, nooit rechtstreeks de firewall.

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

**Belangrijk voor het verslag:** de aanval in het lab komt van het privé-adres 10.10.20.50. De echte SSH-aanval in de keten krijgt dus nooit CTI-punten. De koppeling met AbuseIPDB is **apart getest**, met een publiek voorbeeld-IP via de API, en de volledige keten met CTI-punten alleen met unittests. Dat is een bewuste keuze: het lab openstellen voor echte aanvallen van op internet doen we niet.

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
