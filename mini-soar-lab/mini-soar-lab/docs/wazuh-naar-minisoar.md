# Hoe Wazuh-alerts naar de Mini-SOAR gaan

Deze pagina beschrijft exact de weg van een Wazuh-alert naar de Mini-SOAR: welke alerts geselecteerd worden, hoe ze verstuurd worden, en wat de Mini-SOAR controleert voor ze worden opgeslagen.

## 1. Selectie in Wazuh (`ossec.conf`)

De Wazuh Integrator (`wazuh-integratord`) leest elke nieuwe alert en vergelijkt die met de `<integration>`-blokken in `/var/ossec/etc/ossec.conf` op de manager. Er zijn twee blokken met dezelfde naam:

```xml
<ossec_config>
  <integration>
    <name>custom-minisoar</name>
    <hook_url>https://10.10.40.30/api/v1/alerts</hook_url>
    <api_key>WAZUH_TOKEN</api_key>
    <group>sshd</group>
    <level>5</level>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>

<ossec_config>
  <integration>
    <name>custom-minisoar</name>
    <hook_url>https://10.10.40.30/api/v1/alerts</hook_url>
    <api_key>WAZUH_TOKEN</api_key>
    <rule_id>2502</rule_id>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
```

| Blok | Filter | Wat er doorgaat | Waarom |
|---|---|---|---|
| 1 | groep `sshd` en niveau 5 of hoger | o.a. 5760 (authentication failed), 5763 (brute force), 5710 (onbestaande gebruiker) | SSH-aanvallen; geslaagde aanmeldingen (niveau 3) gaan niet mee |
| 2 | regel 2502 | "User missed the password more than one time" (niveau 10) | correlatieregel die niet in groep `sshd` zit, maar wel bij dezelfde aanval hoort |

`WAZUH_TOKEN` is `MINISOAR_WAZUH_TOKEN` uit `/etc/minisoar/minisoar.env` op soar. Het staat niet in deze repository.

Sinds versie 0.4 (deel 15, [https.md](https.md)) is de `hook_url` **https://** zonder poort; tot dan was het `http://10.10.40.30:8000/api/v1/alerts`.

De Wazuh-documentatie beschrijft niet hoe meerdere filters in één blok gecombineerd worden. Daarom heeft regel 2502 een eigen blok. Dat beide blokken werken, is op 23 november 2026 in het lab bevestigd: `integrations.log` toonde zowel `rule=5760` als `rule=2502` met HTTP 201.

## 2. Het integratiescript (`/var/ossec/integrations/custom-minisoar`)

| Eigenschap | Waarde |
|---|---|
| Bron in de repo | `minisoar/integrations/custom-minisoar` |
| Rechten | `root:wazuh`, `0750` (de naam moet met `custom-` beginnen) |
| Taal | Python 3, alleen de standaardbibliotheek |
| Aanroep door Wazuh | `custom-minisoar <alertbestand> <api_key> <hook_url>` |
| Verzoek | `POST`, `Content-Type: application/json`, `Authorization: Bearer <api_key>`, time-out 5 s |
| TLS | bij `https://` altijd certificaat- en IP-controle, minimaal TLS 1.2; bestaat `/var/ossec/etc/minisoar-ca.pem` (`root:wazuh`, `0640`), dan wordt **alleen** die lab-CA vertrouwd. Geen terugval naar HTTP. |
| Inhoud | de volledige alert-JSON, ongewijzigd |
| Log | `/var/ossec/logs/integrations.log`: alert-id, regel, niveau, HTTP-status en antwoord. Het token wordt nooit gelogd. |
| Exitcodes | 0 = verstuurd; 1 = HTTP-fout, TLS-fout (`TLS-fout, niets verstuurd`), Mini-SOAR onbereikbaar of ongeldig alertbestand; 2 = verkeerde aanroep |

Voorbeeld uit het lab (23/11/2026):

```
custom-minisoar: alert=1795443220.282273 rule=2502 level=10 -> HTTP 201 {"origin":"wazuh","result":"created","case_id":5,"case_new":true,"case_alert_count":1,"srcip_scope":"private","risk_score":40,"risk_level":"middel"}
```

**Beperking:** de Integrator houdt geen wachtrij bij. Is de Mini-SOAR onbereikbaar, dan staat de fout in `integrations.log` en komt die alert niet in de Mini-SOAR. In Wazuh zelf blijft hij wel bewaard. Zie [tests-en-foutafhandeling.md](tests-en-foutafhandeling.md).

## 3. Ontvangst in de Mini-SOAR (`POST /api/v1/alerts`)

De controles gebeuren in deze volgorde. Faalt er één, dan wordt niets opgeslagen.

| # | Controle | Antwoord bij falen |
|---|---|---|
| 1 | Bearer-token is het Wazuh- of het fixture-token (vergelijking in constante tijd). Het token bepaalt de herkomst: `wazuh` of `fixture`. | 401 |
| 2 | `Content-Type: application/json` | 415 |
| 3 | Body hoogstens 64 KiB, ook zonder `Content-Length` | 413 |
| 4 | Body is geldige JSON en een object | 400 / 422 |
| 5 | Schema (Pydantic): `id` als `<epoch>.<offset>`, `timestamp`, `rule.id` (cijfers), `rule.level` 0–16, `agent.id`, `agent.name`, maximale lengtes | 422 met de afgewezen velden |
| 6 | Een testfixture (`"minisoar_fixture": true`) met het Wazuh-token | 422 |

Daarna volgen de verwerkingsstappen:

1. **Uitpakken.** Een export uit het Wazuh-dashboard (`_source`-wrapper) wordt uitgepakt. Dat gebeurt alleen voor testdata.
2. **Bron-IP.** `data.srcip` wordt als IP-adres geparst. Een ongeldige waarde wordt `null`, maar blijft zichtbaar in de ruwe JSON. Het label wordt `private`, `public`, `special` of `none`.
3. **Exacte deduplicatie.** Dezelfde `(origin, manager, alert-id)` wordt één keer opgeslagen. Een herhaling geeft HTTP 200 met `"result":"duplicate"`.
4. **Case vormen.** Zelfde herkomst, agent, regel en bron-IP binnen 10 minuten vormen dezelfde case; anders ontstaat een nieuwe case.
5. **Score berekenen.** De risicoscore van de case wordt berekend, en ook die van gerelateerde cases met hetzelfde bron-IP op dezelfde machine ([risicomodel.md](risicomodel.md)).
6. **Respons voorstellen.** Bij hoog risico stelt de Mini-SOAR automatisch een blokkering voor ([response.md](response.md)).
7. **Antwoord.** HTTP 201 met het case-id, de score en eventueel het id van het voorstel.
8. **CTI na het antwoord.** Alleen voor een publiek IP van een echte Wazuh-alert haalt de Mini-SOAR na het antwoord de CTI op, zodat Wazuh niet hoeft te wachten ([cti.md](cti.md)).

## 4. Wat wordt opgeslagen

| Tabel | Inhoud |
|---|---|
| `alerts` | gevalideerde velden (regel, niveau, groepen, MITRE-ids, agent, bron-IP en label, doelgebruiker, location, full_log), de ruwe JSON en een SHA-256 ervan |
| `cases` | herkomst, sleutel voor deduplicatie, eerste en laatste tijdstip, aantal alerts, hoogste niveau, risicoscore met opbouw |

Origin `wazuh` en `fixture` worden in elke tabel en in elke sleutel voor deduplicatie apart gehouden. Een database-`CHECK` laat geen andere waarde toe.
