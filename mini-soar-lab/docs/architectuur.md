# Architectuur en datastroom

## Architectuurschema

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
        soar["soar<br/>10.10.40.30<br/>Mini-SOAR FastAPI + SQLite<br/>dashboard :8000"]
    end

    attack -- "SSH 22 (toegelaten)" --> fw
    fw --> server
    server -- "TCP 1514/1515 agentverkeer" --> wazuh
    wazuh -- "HTTP POST /api/v1/alerts<br/>Wazuh-token" --> soar
    soar -- "HTTPS (CTI)" --> fw
    fw --> wan --> internet --> abuse
    soar -- "SSH 22, sleutel met forced command<br/>add / del / list" --> bl
    bl -- "pfctl -T add / delete<br/>pfctl -k (states)" --> fw
    win -- "HTTPS 443 dashboard Wazuh<br/>HTTP 8000 dashboard Mini-SOAR" --> wazuh
    win --> soar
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
| server | wazuh | TCP 1514, 1515 | agentverkeer en registratie | pfSense-regels op SERVERS |
| server | soar | – | geblokkeerd (Block PRIVATE_NETWORKS) | pfSense en ufw op soar |
| wazuh | soar | TCP 8000 | alerts doorsturen | zelfde subnet; ufw op soar laat alleen 10.10.40.20 en 10.10.40.10 toe |
| soar | pfSense | TCP 22 | blokkering beheren | SSH alleen met publieke sleutels; sleutel beperkt tot `soar-blocklist` en bron 10.10.40.30 |
| soar | AbuseIPDB | TCP 443 | CTI voor publieke IP's | standaard LAN-regel en NAT op pfSense |

## Datastroomdiagram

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
