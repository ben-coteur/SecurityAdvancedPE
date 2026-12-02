# AI-log

Dit logboek beschrijft hoe AI gebruikt werd in het project: wat de AI leverde, wat het team besliste en uitvoerde, en hoe het resultaat gecontroleerd werd.

| | |
|---|---|
| Tool | Claude (Anthropic), Opus 5.5, via claude.ai |
| Periode | 11 november – 2 december 2026 |
| Opgesteld | door Claude, op basis van de chatgeschiedenis. **Het team leest dit na en vult aan waar nodig.** |

## Werkwijze

- De **installatiehandleiding v1.0** (deel 1–10) is vóór het AI-gebruik door het team opgebouwd en getest. De AI kreeg die als vertrekpunt.
- **Ontwerpkeuzes** met gevolgen (CTI-bron, risicomodel, manier van blokkeren, duur, wanneer een voorstel) heeft de AI als keuzevraag voorgelegd. Het **team besliste**.
- **Code en scripts** heeft de AI geschreven en vóór levering getest met unittests, een nagebootste Mini-SOAR, pfSense of AbuseIPDB, en een headless browser.
- **In het lab** voerde het team alles zelf uit en rapporteerde het de uitvoer en schermafbeeldingen. Alleen wat het team in het lab zag, staat in de documentatie als "waargenomen".

## Chronologie

| Datum | Doel | Wat de AI leverde | Wat het team deed of besliste | Controle |
|---|---|---|---|---|
| 11/11 | Plan voor de Mini-SOAR | stappenplan in 5 fases; FastAPI-ontvanger met tokens, validatie, SQLite en deduplicatie; fixtures; 15 unittests; systemd-unit | stappenplan aanvaard | unittests (15 OK); de FastAPI-laag kon niet getest worden omdat FastAPI ontbrak in de AI-omgeving, wat zo gemeld werd |
| 11/11 | AWS-variant | Terraform-project voor het volledige lab | team vroeg om AWS, merkte dat het om AWS Academy Learner Lab ging, en koos daarna toch voor de VMware-VM's | `terraform plan` door het team: fouten door regio- en groottebeperkingen; AI herwerkte; project daarna verlaten |
| 11/11 | Handleiding | deel 11 toegevoegd (v1.1) | – | omgezet naar PDF en de pagina's nagekeken |
| 15/11 | Mini-SOAR bekijken | `install-demo.sh` en het dashboard (HTML/CSS/JS, CSP, geen externe bronnen) | demo-VM op NAT geïnstalleerd; 2 testcases gezien | browsertest met een nagebootste server, XSS-test |
| 22/11 | Lab opnieuw opbouwen | begeleiding van deel 1–9, aangepast aan de nieuwe pfSense Netgate Installer (2.9.2) | volledige opbouw in het lab | controle per deel met de uitvoer van het team |
| 22/11 | Fase 2 | Integrator-script `custom-minisoar`, `ossec.conf`-blok | geïnstalleerd; eindtest: case met herkomst Wazuh, 3 alerts | test tegen een nagebootste ontvanger; labtest door het team |
| 22/11 | Handleiding | v1.2: tweede opbouw, deel 11–12, aandachtspunten | – | omgezet naar PDF en nagekeken |
| 23/11 | Fase 3 | `risk.py`, `cti.py`, `scoring.py`, migratie, dashboarduitbreiding, `update.sh`, 19 extra tests | koos **AbuseIPDB**, **optelsom met uitleg**, **regel 2502 erbij** | 34 tests OK; labtest: scores 38 en 40, zoals voorspeld |
| 23/11 | Fase 4 | `response.py`, `soar-blocklist`, `setup-response.sh`, responsdeel van het dashboard, 21 extra tests | koos **SSH met pfctl** (geen REST-pakket), **15 minuten**, **hoog automatisch / middel op verzoek** | 55 tests OK; browsertest van de klikflow; labtest door het team: blokkering, opheffen en automatisch vervallen |
| 23/11 | Handleiding | v1.3 (deel 13) en v1.4 (deel 14) | – | omgezet naar PDF en nagekeken |
| 02/12 | GitHub | deze documentatie, `appsec-check.sh` | – | – |

## Fouten van de AI en hoe ze opgevangen werden

| Wanneer | Fout | Opgevangen door | Correctie |
|---|---|---|---|
| 11/11 | Deduplicatie vergeleek een late alert alleen met de nieuwste case | eigen controle van de AI vóór levering | zoeken op een tijdvenster rond de case, plus een test |
| 11/11 | Terraform: regio `eu-central-1` en een router met 4 netwerkinterfaces (`t3.xlarge`) zijn niet toegestaan in Learner Lab | foutmelding van `terraform plan` bij het team | regio `us-east-1`, router met 3 interfaces; daarna koos het team voor VMware |
| 11/11 | Voorbeeld-IP `192.168.150.128` werd letterlijk gebruikt | timeout bij het team | uitleg om het eigen IP op te zoeken |
| 15/11 | Dashboard: kolom viel weg bij 1280 px, te brede staven | eigen browsertest | opmaak aangepast en opnieuw getest |
| 22/11 | Lang script via plakken in de terminal raakte beschadigd | uitvoer van het team | kopiëren als bestand met `scp` en installeren met `install` |
| 23/11 | Twee tests verwachtten "hoog" voor 12 pogingen zonder correlatie (in werkelijkheid 58) | falende unittests | tests aangepast aan het realistische scenario met regel 5763; het model zelf was correct |
| 23/11 | `ssh` kon een waarschuwingsregel als IP in de lijst zetten | eigen controle | eigen HOME voor ssh en alleen geldige IP's aanvaarden, plus een test |

## Fouten in het lab die met AI-hulp gevonden werden

| Probleem | Oorzaak | Oplossing |
|---|---|---|
| `https://10.10.40.1` geweigerd | VMware gaf de Windows-adapter van VMnet1 het adres 10.10.40.1 | Windows op 10.10.40.10 (deel 1.2) |
| server had DNS maar geen HTTP/HTTPS | bestemming van de Block-regel stond op Any | bestemming `PRIVATE_NETWORKS` |
| `ssh.service inactive` op attack | socket activation in Ubuntu 24.04 | uitleg; `systemctl enable --now ssh` |
| `wazuh-agent.service` niet gevonden | installatiecommando niet uitgevoerd | opnieuw uitgevoerd |

## Wat het team zelf moet kunnen uitleggen

- waarom elk onderdeel van het risicomodel meetelt ([risicomodel.md](risicomodel.md));
- waarom CTI niet geldt voor privé-adressen ([cti.md](cti.md));
- waarom de SSH-sleutel naar pfSense veilig genoeg is, en waar de grenzen liggen ([response.md](response.md), [appsec.md](appsec.md));
- welke labresultaten zelf waargenomen zijn, en welke alleen via unittests aangetoond ([tests-en-foutafhandeling.md](tests-en-foutafhandeling.md)).
