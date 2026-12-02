# Threat model (STRIDE)

De Mini-SOAR kan een IP-adres blokkeren op de firewall. Daardoor is ze zelf een aantrekkelijk doelwit: wie de Mini-SOAR misleidt of overneemt, kan de firewall sturen. Deze pagina analyseert dat systematisch met **STRIDE**, toegepast op een datastroomdiagram (DFD) met trust boundaries. Per bedreiging staat de maatregel die al gebouwd is, het bewijs, en het risico dat overblijft.

De meeste maatregelen bestonden al voor deze analyse (zie [appsec.md](appsec.md) en [response.md](response.md)). Het threat model onderbouwt waarom ze er zijn, en maakt zichtbaar waar nog gaten zitten.

## 1. Scope en methode

| | |
|---|---|
| **In scope** | de Mini-SOAR (API, dashboard, risicoscore, CTI, respons), de Integrator `custom-minisoar` op wazuh, de koppeling met pfSense (`soar-blocklist`), de geheimen en de gegevens die daarbij horen |
| **Buiten scope** | de interne werking van Wazuh en pfSense, de VMware-host, fysieke toegang, de Windows-host zelf |
| **Methode** | STRIDE per element van het DFD: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege |
| **Risico** | **H**oog, **M**iddel of **L**aag: kans × impact in deze labopstelling, ná de bestaande maatregelen |

## 2. Assets

| # | Asset | Waarom belangrijk |
|---|---|---|
| A1 | **Integriteit van de firewall** (pfSense, tabel `SOAR_BLOCKLIST`) | Een valse blokkering sluit een legitieme host af; misbruik van de koppeling kan de firewall overnemen. |
| A2 | **Bereikbaarheid van het management** (10.10.40.0/24, pfSense) | Als de Mini-SOAR het management blokkeert, sluiten we onszelf buiten. |
| A3 | **Geheimen**: de drie API-tokens, de AbuseIPDB-sleutel, de SSH-sleutel naar pfSense, de Wazuh-wachtwoorden | Wie die heeft, kan zich voordoen als Wazuh, als analist of als de Mini-SOAR. |
| A4 | **Integriteit van alerts, cases, scores en audittrail** (SQLite op soar) | Hierop baseert de analist zijn beslissing; de audittrail is het bewijs achteraf. |
| A5 | **Beschikbaarheid van de detectieketen** (agent → Wazuh → Integrator → Mini-SOAR) | Als de keten stilvalt, worden aanvallen niet meer opgemerkt of opgevolgd. |
| A6 | **Logdata** (gebruikersnamen, IP-adressen) | Persoonsgegevens in beperkte mate; mogen niet naar externe diensten. |

## 3. Actoren

| Actor | Positie | Wat hij controleert |
|---|---|---|
| Externe aanvaller | ATTACK (10.10.20.50) | SSH-verkeer naar de server, en daarmee **de inhoud van logregels**, zoals de gebruikersnaam |
| Gecompromitteerde server | SERVERS (10.10.30.10) | alles wat de agent naar Wazuh stuurt |
| Aanvaller of insider op het management-netwerk | 10.10.40.0/24 | verkeer afluisteren, rechtstreeks verzoeken naar de Mini-SOAR sturen |
| Externe dienst | AbuseIPDB op internet | het antwoord op een CTI-opvraging |
| Het team zelf | GitHub, chats, screenshots | per ongeluk geheimen publiceren |

## 4. Datastroomdiagram met trust boundaries

De gestippelde kaders zijn trust boundaries: overal waar gegevens zo'n grens oversteken, moet de ontvanger ze als onbetrouwbaar behandelen.

```mermaid
flowchart LR
    attacker["Aanvaller<br/>(externe entiteit)"]
    analist["Analist<br/>browser op 10.10.40.10"]
    abuse["AbuseIPDB<br/>(externe dienst)"]

    subgraph TB1["TB1 · ATTACK 10.10.20.0/24"]
        attacker
    end

    subgraph TB2["TB2 · SERVERS 10.10.30.0/24"]
        sshd(("sshd +<br/>Wazuh-agent"))
    end

    subgraph TB3["TB3 · Management 10.10.40.0/24"]
        analist
        subgraph H1["host wazuh"]
            mgr(("Wazuh-<br/>manager"))
            alerts[("alerts.json<br/>indexer")]
            integ(("Integrator<br/>custom-minisoar"))
        end
        subgraph H2["host soar · gebruiker minisoar, systemd-sandbox"]
            nginx(("NGINX :443<br/>TLS, rate limiting"))
            api(("Mini-SOAR API<br/>+ dashboard<br/>127.0.0.1:8000"))
            worker(("respons-<br/>worker"))
            db[("SQLite<br/>alerts, cases,<br/>actions, audit")]
            env[("minisoar.env<br/>tokens, sleutels")]
        end
    end

    subgraph TB4["TB4 · pfSense (control plane)"]
        bl(("soar-blocklist<br/>forced command"))
        pf[("pf-tabel<br/>SOAR_BLOCKLIST")]
    end

    subgraph TB5["TB5 · Internet"]
        abuse
    end

    attacker -- "F1 · SSH 22<br/>geen authenticatie<br/>bevat aanvaller-tekst" --> sshd
    sshd -- "F2 · TCP 1514<br/>versleuteld met agentsleutel" --> mgr
    mgr --> alerts
    mgr -- "F3 · lokaal JSON-bestand" --> integ
    integ -- "F4 · HTTPS 443<br/>Bearer Wazuh-token<br/>alleen lab-CA vertrouwd" --> nginx
    analist -- "F5 · HTTPS 443<br/>Bearer admin-token" --> nginx
    nginx -- "lokaal HTTP" --> api
    api <--> db
    env -.-> api
    api -- "F6 · HTTPS 443<br/>API-sleutel, alleen publieke IP's" --> abuse
    worker -- "F7 · SSH 22<br/>ed25519-sleutel, from=10.10.40.30<br/>hostsleutel vastgepind" --> bl
    bl -- "F8 · pfctl add / del / list<br/>alleen 10.10.20.0/24" --> pf
    pf -. "blokkeert F1" .-> attacker

    style TB1 stroke-dasharray: 6 4,fill:#fdecea
    style TB2 stroke-dasharray: 6 4,fill:#fff4e0
    style TB3 stroke-dasharray: 6 4,fill:#e8f1fb
    style TB4 stroke-dasharray: 6 4,fill:#eaf6ec
    style TB5 stroke-dasharray: 6 4,fill:#f2f2f2
```

Notatie: rechthoek = externe entiteit, cirkel = proces, cilinder = gegevensopslag. Ook als PNG: [img/dfd-threat-model.png](img/dfd-threat-model.png).

### Stromen die een trust boundary oversteken

| Stroom | Grens | Protocol en authenticatie | Belangrijkste aandachtspunt |
|---|---|---|---|
| F1 | TB1 → TB2 | SSH, geen authenticatie (het is de aanval) | De aanvaller bepaalt een deel van de logregel, bv. de gebruikersnaam. Die tekst reist mee tot in het dashboard. |
| F2 | TB2 → TB3 | Wazuh-agentprotocol, AES met een sleutel per agent | Een gecompromitteerde server kan willekeurige logregels sturen. |
| F4 | binnen TB3, host → host | HTTPS (TLS 1.2/1.3), Bearer-token; de Integrator vertrouwt alleen de lab-CA | Zelfde subnet, dus niet gefilterd door pfSense. Tot versie 0.3: HTTP naar poort 8000, onversleuteld. |
| F5 | binnen TB3, host → host | HTTPS, Bearer-token; Windows vertrouwt de lab-CA | Het admin-token geeft het recht om blokkeringen goed te keuren. Tot versie 0.3 onversleuteld. |
| F6 | TB3 → TB5 | HTTPS, API-sleutel | Gegevens verlaten het lab; het antwoord komt van buiten. |
| F7 | TB3 → TB4 | SSH, publieke sleutel | De enige weg van de Mini-SOAR naar de firewall. |

## 5. STRIDE-analyse

Kolom **Bewijs** verwijst naar labtests (L…) en scenario's (S…) in [tests-en-foutafhandeling.md](tests-en-foutafhandeling.md) en [scenarios.md](scenarios.md), of naar unittests.

### Spoofing: zich voordoen als iemand anders

| # | Element | Bedreiging | Bestaande maatregel | Bewijs | Restrisico |
|---|---|---|---|---|---|
| S-1 | F4, API | Iemand stuurt valse alerts rechtstreeks naar de API, zogezegd van Wazuh. | Wazuh-token van 64 hex-tekens, vergeleken in constante tijd; ufw laat 443 alleen toe vanaf 10.10.40.20 en 10.10.40.10; Uvicorn alleen op 127.0.0.1; het token gaat versleuteld over het netwerk. | L13, L19 (zonder of met fout token: 401; poort 8000 dicht) | **L** |
| S-2 | F1 → F2 | De aanvaller verstopt een vals bron-IP in een logregel, bv. in de gebruikersnaam, zodat Wazuh een ander IP als bron ziet. Doel: een onschuldige host laten blokkeren. | Blokkeren kan alleen binnen 10.10.20.0/24; management en de gateways zijn beschermd; elke blokkering vraagt menselijke goedkeuring, en de analist ziet de ruwe logregel in het casedetail. | L14 (management-IP geweigerd); unittest `test_management_ip_never_blockable` | **L**: binnen ATTACK kan hij in theorie een andere ATTACK-host laten verdenken. Niet apart getest. |
| S-3 | F2 | Een gecompromitteerde server stuurt verzonnen logregels naar Wazuh. | zelfde als S-2: de schade beperkt zich tot een voorstel, en alleen voor ATTACK-adressen | L14 | **L** |
| S-4 | F7 | Iemand doet zich voor als pfSense (man-in-the-middle) en vangt de opdrachten op. | `StrictHostKeyChecking=yes` met een vastgepinde hostsleutel in `pfsense_known_hosts` | `setup-response.sh` (keyscan bij installatie) | **L** |
| S-5 | F5 | Iemand met een gestolen token doet zich voor als analist. | Persoonlijke tokens per persoon en rol (versie 0.5), alleen als SHA-256 opgeslagen; `rotate` maakt een gelekt token meteen ongeldig; het gedeelde admin-token werkt alleen nog op soar zelf; vier-ogenprincipe: één token alleen kan geen eigen voorstel uitvoeren | L20, L23–L25 | **L** |
| S-6 | API | Een testfixture komt binnen alsof het een echte Wazuh-alert is. | De herkomst volgt uit het token, niet uit de inhoud; de marker `minisoar_fixture` met het Wazuh-token geeft 422. | S6, L13 | **L** |

### Tampering: gegevens of systemen wijzigen

| # | Element | Bedreiging | Bestaande maatregel | Bewijs | Restrisico |
|---|---|---|---|---|---|
| T-1 | F4, F5 | Een alert of een goedkeuring wordt onderweg gewijzigd. | TLS met certificaatcontrole; de Integrator weigert elk ander certificaat en valt niet terug op HTTP | L17, L19; unittests `test_other_ca_refused`, `test_hostname_mismatch_refused` | **L** |
| T-2 | API → SQLite | SQL-injectie via alertvelden of padparameters | Pydantic-schema met strikte patronen; alleen geparametriseerde query's; integer-padparameters | L13 (alert-id met SQL-tekens, case-id als tekst: 422) | **L** |
| T-3 | SQLite | Cases, scores of de audittrail worden achteraf aangepast. | Databank alleen schrijfbaar door de dienstgebruiker; systemd `ProtectSystem=strict`; ruwe alert met SHA-256 bewaard | unittests (opslag) | **L**: root op soar kan alles wijzigen; de audittrail is niet ondertekend of extern bewaard. |
| T-4 | code op soar | De dienst wijzigt zijn eigen code of configuratie na een compromittering. | code in `/opt/minisoar/app` is van root; de dienst draait als `minisoar` | `minisoar.service` | **L** |
| T-5 | F7 → F8 | Misbruik van de SSH-sleutel om andere firewallregels te wijzigen | forced command `soar-blocklist`: alleen `add`/`del`/`list`, alleen geldige ATTACK-adressen; `from="10.10.40.30"`, `no-pty`, geen forwarding | `setup-response.sh` test `id` (geweigerd) en een management-adres (geweigerd) | **L** |
| T-6 | F1 → dashboard | Aanvaller-tekst in een logregel (HTML of script) wordt uitgevoerd in de browser van de analist. | alles via `textContent`; strikte CSP zonder inline scripts | test met `<img src=x onerror=…>` en `<b id=pwn>`; L13 (CSP) | **L** |

### Repudiation: een handeling achteraf ontkennen

| # | Element | Bedreiging | Bestaande maatregel | Bewijs | Restrisico |
|---|---|---|---|---|---|
| R-1 | goedkeuring | Een analist ontkent dat hij een blokkering goedkeurde. | persoonlijke accounts; `proposed_by`, `decided_by`, `ended_by` per actie en naam en rol in elk event; dubbele bevestiging in het dashboard | L23 (actie #7: voorgesteld door ben, goedgekeurd door timo (admin), opgeheven door ben) | **L** |
| R-2 | automatische voorstellen | Onduidelijk of een voorstel van een mens of van het systeem kwam | voorstellen dragen *systeem* of *analist*; elke `add`/`del` wordt ook gelogd in de syslog van pfSense | S2 (actie #2 *door systeem*) | **L** |
| R-3 | alerts | Betwisting of een alert echt zo binnenkwam | ruwe JSON met SHA-256 per alert; `integrations.log` op wazuh met HTTP-status | L2, L8 | **L** |

### Information disclosure: gegevens lekken

| # | Element | Bedreiging | Bestaande maatregel | Bewijs | Restrisico |
|---|---|---|---|---|---|
| I-1 | F4, F5 | Tokens worden afgeluisterd op het management-netwerk. | HTTPS via NGINX met een eigen lab-CA; HSTS; poort 8000 van buitenaf dicht ([https.md](https.md)) | L17–L19 (30/30) | **L**: tot versie 0.3 **hoog**. Wat overblijft: de CA-sleutel staat op soar zelf, beperkt door name constraints. |
| I-2 | Git, logs, screenshots | Geheimen komen in de repository of in een chat terecht. | `.gitignore` voor `*.env`, `*.db`, sleutels; tokens worden nooit gelogd; voorbeeldconfiguratie zonder geheimen | grep op de repository bij elke oplevering | **L**: Gitleaks scant bij elke push de volledige historiek (GitHub Actions). |
| I-3 | browser | Het admin-token lekt via een XSS-aanval. | token alleen in `sessionStorage`; geen HTML-injectie mogelijk (T-6); CSP | L13 | **L** |
| I-4 | F6 | Interne adressen of testdata gaan naar AbuseIPDB. | alleen publieke IP's; testfixtures krijgen nooit CTI | L13 (privé-IP: 400), [cti.md](cti.md) | **L** |
| I-5 | `/docs` | De Swagger-pagina toont de structuur van de API. | `/docs`, `/redoc` en `/openapi.json` uitgeschakeld | L19 (404); unittest `test_docs_disabled_by_default` | **L** |

### Denial of service: de dienst onbruikbaar maken

| # | Element | Bedreiging | Bestaande maatregel | Bewijs | Restrisico |
|---|---|---|---|---|---|
| D-1 | API | De alert-API wordt overspoeld. | rate limiting per bron-IP in NGINX (HTTP 429); body maximaal 64 KiB in NGINX én in de applicatie; authenticatie vóór de verwerking; ufw-bronbeperking | L13, L19 (111 van 150 snelle verzoeken: 429) | **L** |
| D-2 | keten | Een alertstorm maakt duizenden cases of verbruikt het CTI-quotum. | deduplicatie; cases gegroepeerd per bron binnen 600 s; CTI-cache van 24 uur, op de achtergrond | L8; S2 (16 alerts → 3 cases) | **L** |
| D-3 | F4 | De Mini-SOAR valt weg. | Wazuh werkt gewoon door; de Integrator logt de fout | L10 | **M**: de alert komt niet meer in de Mini-SOAR (geen wachtrij). |
| D-4 | respons | De respons zelf wordt het wapen: een aanvaller laat een legitieme host blokkeren. | menselijke goedkeuring; alleen ATTACK-adressen; management beschermd; maximaal 15 minuten | L6, L14 | **L** |
| D-5 | F7 | pfSense is onbereikbaar tijdens een goedkeuring. | time-out na 5 s; status *mislukt*, nooit een valse status *actief*; nieuw voorstel mogelijk | L16 (actie #4 *Mislukt*); unittest | **L** |
| D-6 | pf-tabel | pfSense laadt de tabel opnieuw en de blokkering verdwijnt stilletjes. | de worker controleert elke 30 s en zet het IP terug (event *hersteld*) | L11 | **L** |

### Elevation of privilege: meer rechten krijgen dan toegestaan

| # | Element | Bedreiging | Bestaande maatregel | Bewijs | Restrisico |
|---|---|---|---|---|---|
| E-1 | API | Met het Wazuh- of fixture-token admin-functies gebruiken | de rol volgt uit het token; elk endpoint controleert de rol | L13 (Wazuh-token kan niet goedkeuren of lezen) | **L** |
| E-2 | F7 | Met de SSH-sleutel een shell op pfSense krijgen | forced command, `no-pty`, `from=` | `setup-response.sh` (opdracht `id` geweigerd) | **L** |
| E-3 | soar | Na een lek in de applicatie root worden op soar | eigen gebruiker `minisoar`; `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, beperkte adresfamilies | `minisoar.service` | **L** |
| E-4 | respons | Een testfixture of een privé-IP buiten ATTACK leidt tot een blokkering | fixtures nooit naar respons; `is_blockable` bij voorstel én bij goedkeuring | S6; unittests | **L** |

## 6. Samenvatting van de restrisico's

| Restrisico | Bedreigingen | Niveau | Aanpak |
|---|---|---|---|
| ~~Tokens en goedkeuringen gaan onversleuteld over het netwerk~~ | I-1, T-1, S-1 | ~~Hoog~~ → **opgelost** | HTTPS via NGINX met een eigen CA, Uvicorn alleen op 127.0.0.1 (versie 0.4, 02/12/2026) |
| ~~Eén gedeeld admin-token~~ | S-5, R-1 | ~~Middel~~ → **opgelost** | persoonlijke accounts met rollen en het vier-ogenprincipe (versie 0.5, [accounts-en-hardening.md](accounts-en-hardening.md)) |
| ~~Geen rate limiting~~ | D-1 | ~~Middel~~ → **opgelost** | `limit_req` in NGINX (versie 0.4) |
| CA-sleutel op dezelfde host als de dienst | I-1 | Laag | name constraints beperken de CA tot het lab; in productie een offline CA |
| Alerts gaan verloren als de Mini-SOAR wegvalt | D-3 | Middel | aanvaarde beperking voor het lab; verbetering: wachtrij of herinlezen uit `alerts.json` |
| ~~Management-hosts in één subnet, niet gefilterd door pfSense~~ | S-1, D-1 | ~~Middel~~ → **opgelost** | ufw op wazuh en soar; LAN-regel in pfSense: management naar de labsegmenten alleen SSH en ping (versie 0.5) |
| Audittrail niet extern bewaard | T-3 | Laag | export naar de syslog of naar Wazuh |

Na versie 0.5 is er **geen hoog restrisico** meer, en blijft er één restrisico van niveau **middel** over dat we bewust aanvaarden voor het lab: alerts gaan verloren als de Mini-SOAR wegvalt (D-3). Alle andere bedreigingen zijn met de bestaande maatregelen teruggebracht tot **laag**. De belangrijkste ontwerpkeuze daarbij is dat de Mini-SOAR **nooit zelfstandig** blokkeert, en dat ze **alleen ATTACK-adressen** kan blokkeren. Zelfs een volledig misleide Mini-SOAR kan dus hooguit een voorstel doen voor een host in het aanvalsnetwerk, voor maximaal 15 minuten.
