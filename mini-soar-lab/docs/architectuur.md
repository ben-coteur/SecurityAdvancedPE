# Architectuur en datastroom

Drie schema's, elk met een eigen doel:

1. **Netwerkinfrastructuur**: welke machines er zijn en hoe ze verbonden zijn.
2. **Applicatiearchitectuur**: uit welke onderdelen de Mini-SOAR zelf bestaat.
3. **Datastroomdiagram**: wat er gebeurt van aanval tot opheffing van de blokkering.

Het DFD met trust boundaries, dat de basis is voor de STRIDE-analyse, staat in [threat-model.md](threat-model.md).

## 1. Netwerkinfrastructuur

Vijf VM's in VMware Workstation, gescheiden door pfSense. Wazuh en de Mini-SOAR staan samen op het management-netwerk (VMnet1); de aanvaller en het doelwit zitten elk in een eigen LAN Segment.

```mermaid
flowchart LR
    internet(("Internet"))
    abuse["AbuseIPDB API<br/>(alleen publieke IP's)"]

    subgraph WANNET["WAN - VMware NAT"]
        wan["pfSense WAN<br/>DHCP"]
    end

    subgraph PF["pfSense CE 2.9.2"]
        fw["Firewallregels<br/>alias PRIVATE_NETWORKS<br/>tabel SOAR_BLOCKLIST"]
        bl["soar-blocklist<br/>(forced command)"]
    end

    subgraph ATTACKNET["ATTACK - 10.10.20.0/24"]
        attack["attack<br/>10.10.20.50<br/>Ubuntu 24.04"]
    end

    subgraph SERVERSNET["SERVERS - 10.10.30.0/24"]
        server["server<br/>10.10.30.10<br/>Ubuntu 24.04 + Wazuh-agent"]
    end

    subgraph MGMT["Management - VMnet1 10.10.40.0/24"]
        win["Windows-host<br/>10.10.40.10<br/>browser, SSH"]
        wazuh["wazuh<br/>10.10.40.20<br/>manager, indexer, dashboard<br/>Integrator custom-minisoar"]
        soar["soar<br/>10.10.40.30<br/>NGINX :443 → Mini-SOAR<br/>FastAPI + SQLite"]
    end

    attack -- "SSH 22 (toegelaten)" --> fw
    fw --> server
    server -- "TCP 1514/1515 agentverkeer" --> wazuh
    wazuh -- "HTTPS 443 POST /api/v1/alerts<br/>Wazuh-token, lab-CA" --> soar
    soar -- "HTTPS (CTI)" --> fw
    fw --> wan --> internet --> abuse
    soar -- "SSH 22, sleutel met forced command<br/>add / del / list" --> bl
    bl -- "pfctl -T add / delete<br/>pfctl -k (states)" --> fw
    win -- "HTTPS 443 dashboard Wazuh" --> wazuh
    win -- "HTTPS 443 dashboard Mini-SOAR" --> soar
```

### Componenten

| Component | Adres | Rol in de keten |
|---|---|---|
| attack | 10.10.20.50 | Voert de gecontroleerde aanval uit (mislukte SSH-aanmeldingen). Ubuntu, geen Kali. |
| server | 10.10.30.10 | Doelwit; de Wazuh-agent leest de SSH-logs via journald. |
| pfSense | 10.10.20.1 / 10.10.30.1 / 10.10.40.1 | Routeert en filtert tussen de segmenten; voert de blokkering uit via de pf-tabel `SOAR_BLOCKLIST`. |
| wazuh | 10.10.40.20 | Decodeert, correleert en maakt alerts (regels 5760, 2502, 5763). De Integrator stuurt geselecteerde alerts door. |
| soar | 10.10.40.30 | Mini-SOAR: ontvangt, valideert, dedupliceert, scoort, verrijkt (CTI), stelt een respons voor en voert die na goedkeuring uit. |
| Windows-host | 10.10.40.10 | Beheer: SSH naar alle VM's, beide dashboards. |

### Netwerkstromen

| Van | Naar | Poort | Waarom | Afgedwongen door |
|---|---|---|---|---|
| attack | server | TCP 22, ICMP echo | gecontroleerde aanval | pfSense-regels op ATTACK |
| attack | management | – | geblokkeerd | standaard deny op ATTACK |
| server | wazuh | TCP 1514, 1515 | agentverkeer en registratie | pfSense-regels op SERVERS; ufw op wazuh (alleen vanaf 10.10.30.0/24) |
| server | soar | – | geblokkeerd (Block PRIVATE_NETWORKS) | pfSense en ufw op soar |
| management | ATTACK, SERVERS | alleen TCP 22 en ICMP | beheer | LAN-regels in pfSense (alias `LAB_SEGMENTS`, versie 0.5) |
| Windows | wazuh | TCP 22, 443 | beheer, Wazuh-dashboard | ufw op wazuh (versie 0.5) |
| wazuh | soar | TCP 443 (HTTPS) | alerts doorsturen | zelfde subnet; ufw op soar laat 443 alleen toe vanaf 10.10.40.20 en 10.10.40.10; Uvicorn luistert alleen op 127.0.0.1:8000 |
| Windows | soar | TCP 443 (HTTPS) | dashboard Mini-SOAR | ufw op soar; Windows vertrouwt de lab-CA |
| soar | pfSense | TCP 22 | blokkering beheren | SSH alleen met publieke sleutels; sleutel beperkt tot `soar-blocklist` en bron 10.10.40.30 |
| soar | AbuseIPDB | TCP 443 | CTI voor publieke IP's | standaard LAN-regel en NAT op pfSense |

## 2. Applicatiearchitectuur van de Mini-SOAR

Vereenvoudigd: de onderdelen en hun verantwoordelijkheid, geen volledige codestructuur. Eén proces (Uvicorn) onder de gebruiker `minisoar`, met één SQLite-bestand.

```mermaid
flowchart TB
    integ["Integrator custom-minisoar<br/>(op wazuh)"]
    browser["Browser analist"]
    pfs["pfSense<br/>soar-blocklist"]
    abuse["AbuseIPDB"]

    subgraph SOAR["Mini-SOAR op soar · FastAPI + Uvicorn · systemd-dienst minisoar"]
        direction TB
        auth["Authenticatie en rollen<br/>3 tokens, hmac.compare_digest"]
        valid["Validatie<br/>models.py: Pydantic-schema,<br/>415 / 413 / 400 / 422"]
        ingest["Ontvangst en deduplicatie<br/>store.py: alert-id uniek,<br/>case per bron binnen 600 s"]
        risk["Risicoscore<br/>risk.py + risk.json:<br/>6 onderdelen, 0–100"]
        cti["CTI-verrijking<br/>cti.py + scoring.py:<br/>alleen publieke IP's, cache 24 u"]
        resp["Respons<br/>response.py: voorstel, goedkeuring,<br/>is_blockable, audittrail"]
        worker["Achtergrond-worker<br/>elke 30 s: vervallen, herstellen"]
        ui["Dashboard<br/>static/: HTML, CSS, JS<br/>CSP, textContent"]
        db[("SQLite (WAL)<br/>alerts, cases, cti_cache,<br/>actions, action_events")]
    end

    integ -- "POST /api/v1/alerts" --> auth
    browser -- "GET / en /api/v1/..." --> auth
    browser -. "laadt" .-> ui
    auth --> valid --> ingest --> db
    ingest --> risk --> db
    risk -- "hoog" --> resp
    ingest -. "achtergrondtaak" .-> cti --> abuse
    cti --> risk
    auth -- "admin: propose / approve /<br/>reject / release" --> resp
    resp --> db
    resp -- "SSHBlocker: add / del" --> pfs
    worker -- "list / del" --> pfs
    worker --> db
```

| Onderdeel | Bestand | Verantwoordelijkheid |
|---|---|---|
| Authenticatie en rollen | `app/main.py` | token controleren, rol bepalen (wazuh, fixture, admin), herkomst vastleggen |
| Validatie | `app/models.py` | elk veld van de alert controleren voordat er iets opgeslagen wordt |
| Ontvangst en deduplicatie | `app/store.py` | alert opslaan met SHA-256, dubbele alerts herkennen, cases vormen, schema-migraties |
| Risicoscore | `app/risk.py`, `deploy/risk.json` | de zes onderdelen berekenen, met uitleg per onderdeel |
| CTI-verrijking | `app/cti.py`, `app/scoring.py` | AbuseIPDB bevragen, cache, opnieuw scoren |
| Respons | `app/response.py` | voorstellen, goedkeuren, weigeren, opheffen; controle op blokkeerbare adressen; audittrail |
| Achtergrond-worker | `app/main.py` (lifespan) | verlopen blokkeringen opheffen, verdwenen blokkeringen herstellen |
| Dashboard | `app/static/` | cases, risicotabel, MITRE, respons; geen gegevens zonder token |
| Integrator | `integrations/custom-minisoar` | alert van Wazuh naar de API sturen, resultaat loggen |
| pfSense-script | `deploy/pfsense/soar-blocklist` | forced command: alleen `add`/`del`/`list` voor ATTACK-adressen |

## 3. Datastroomdiagram

Van aanval tot en met de automatische opheffing van de blokkering.

```mermaid
sequenceDiagram
    autonumber
    participant A as attack 10.10.20.50
    participant S as server (sshd + agent)
    participant W as Wazuh-manager
    participant I as Integrator custom-minisoar
    participant M as Mini-SOAR
    participant C as AbuseIPDB
    participant N as Analist (dashboard)
    participant P as pfSense

    A->>S: SSH met foutief wachtwoord (3x)
    S->>W: logregel "Failed password ... from 10.10.20.50" via agent (TCP 1514)
    W->>W: decoder sshd, regel 5760 (niveau 5), correlatie 2502 (niveau 10)
    W->>I: alert als JSON-bestand (filter: groep sshd en niveau >= 5, of regel 2502)
    I->>M: POST /api/v1/alerts met Wazuh-token
    M->>M: authenticatie, validatie, deduplicatie, case vormen
    M->>M: risicoscore berekenen
    alt bron-IP is publiek en herkomst is Wazuh
        M-->>C: GET /api/v2/check (na het antwoord, met cache)
        C-->>M: abuseConfidenceScore
        M->>M: score opnieuw berekenen
    else privé-IP of testfixture
        M->>M: CTI "niet van toepassing"
    end
    M-->>I: HTTP 201 met case-id en score
    alt risico hoog
        M->>M: automatisch voorstel tot blokkering
    else risico middel
        N->>M: voorstel maken vanuit het casedetail
    end
    N->>M: Goedkeuren + Bevestig
    M->>P: ssh soar-blocklist "add 10.10.20.50"
    P->>P: pfctl -T add, pfctl -k (lopende states afbreken)
    A--xS: verkeer naar SERVERS geblokkeerd
    loop elke 30 seconden
        M->>P: list, ontbrekend IP opnieuw toevoegen
    end
    M->>P: na 15 minuten of "Nu opheffen": del 10.10.20.50
    M->>M: status verlopen of opgeheven, audittrail bijgewerkt
```

### Wat er onderweg met de gegevens gebeurt

| Stap | Gegevens | Waar opgeslagen |
|---|---|---|
| Wazuh-alert | volledige alert-JSON (regel, agent, `data.srcip`, `data.dstuser`, `full_log`, MITRE) | Wazuh-indexer en `/var/ossec/logs/alerts/alerts.json` |
| Doorsturen | dezelfde JSON, onveranderd | `/var/ossec/logs/integrations.log` (alleen samenvatting en HTTP-status, nooit het token) |
| Ontvangst | gevalideerde velden + ruwe JSON en SHA-256 | SQLite-tabel `alerts` |
| Case | origin, agent, regel, bron-IP, tellers, tijden, risicoscore met opbouw | SQLite-tabel `cases` |
| CTI | score, meldingen, land, provider, tijdstip | SQLite-tabel `cti_cache` (24 uur geldig) |
| Respons | IP, status, tijden, reden, fout | SQLite-tabellen `actions` en `action_events` |
| Blokkering | IP in actieve pf-tabel | pfSense (`pfctl -t SOAR_BLOCKLIST`), syslog-tag `soar-blocklist` |
