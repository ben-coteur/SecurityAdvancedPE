# AI-gebruik en AI-log

Dit document beschrijft hoe AI gebruikt werd in het project: welke tools, waarvoor, wat de AI leverde, hoe het team dat controleerde, welke fouten de AI maakte, en wat het team zelf deed en besliste.

| | |
|---|---|
| Opgesteld | door Claude, op basis van de chatgeschiedenis. **Het team leest dit na en vult de gemarkeerde delen aan.** |
| Periode | 11 november – 2 december 2026 |

## 1. Gebruikte AI-tools

| Tool | Gebruikt door | Waarvoor |
|---|---|---|
| Claude (Anthropic), model Opus 5.5, via claude.ai | team | ontwerp, code, scripts, begeleiding in het lab, documentatie |
| tweede AI-sessie (*tool in te vullen door het team*) | team | een onafhankelijke beoordeling van de handleiding v1.4 tegen de beoordelingschecklist (02/12) |
| *aan te vullen door het team: andere tools, bv. voor de presentatie* | | |

## 2. Toepassingen

| Toepassing | Voorbeelden uit dit project |
|---|---|
| **Scripting en code** | de Mini-SOAR (FastAPI), het Integrator-script, `soar-blocklist` op pfSense, de installatiescripts, 55 unittests, `appsec-check.sh` |
| **Debugging** | de LAN-regel met bestemming *Any*, het adresconflict op VMnet1, de inactieve `ssh.service`, de beschadigde heredoc na het plakken |
| **Architectuur en ontwerp** | het stappenplan in vier fases, het risicomodel, de keuze voor SSH met een forced command, het threat model |
| **Documentatie** | de installatiehandleiding v1.1–v1.5, deze GitHub-documentatie, de schema's |
| **Interpretatie van Wazuh-alerts** | welke regels (5760, 2502, 5763, 5710) bij welke poging horen, welke velden bruikbaar zijn (`data.srcip`, niet `rule.firedtimes`) |

## 3. Welke onderdelen door AI ondersteund werden

| Onderdeel | Aandeel van de AI | Aandeel van het team |
|---|---|---|
| Labinfrastructuur, deel 1–10 van de handleiding | geen: vóór het AI-gebruik opgebouwd en getest | volledig |
| Tweede opbouw van het lab (22/11) | stap-voor-stap-begeleiding | alle handelingen in VMware, pfSense en de VM's |
| Code en scripts van de Mini-SOAR | geschreven door de AI | ontwerpkeuzes, installatie en tests in het lab |
| Ontwerpkeuzes (CTI-bron, risicomodel, blokkeermethode, duur) | voorgelegd als keuzevraag met voor- en nadelen | **beslist door het team** |
| Labresultaten | geen: de AI kan het lab niet zien | uitgevoerd, uitvoer en screenshots aangeleverd |
| Documentatie | geschreven door de AI | nagelezen en aangevuld (*na te kijken door het team*) |

## 4. Werkwijze en validatie

- De **installatiehandleiding v1.0** (deel 1–10) is vóór het AI-gebruik door het team opgebouwd en getest. De AI kreeg die als vertrekpunt.
- **Ontwerpkeuzes** met gevolgen (CTI-bron, risicomodel, manier van blokkeren, duur, wanneer een voorstel) heeft de AI als keuzevraag voorgelegd. Het **team besliste**.
- **Code en scripts** heeft de AI geschreven en vóór levering getest met unittests, een nagebootste Mini-SOAR, pfSense of AbuseIPDB, en een headless browser.
- **In het lab** voerde het team alles zelf uit en rapporteerde het de uitvoer en schermafbeeldingen. Alleen wat het team in het lab zag, staat in de documentatie als "waargenomen".
- **Documentatie tegen de code**: beweringen in de documentatie (bv. welke velden het dashboard toont) worden nagekeken in de broncode voordat ze opgeleverd worden.
- **Officiële bronnen en echte uitvoer**: de AbuseIPDB-API (headers, velden) is nagekeken tegen de documentatie van AbuseIPDB. Voor Wazuh golden de echte alerts uit het lab als bron (regels, velden, MITRE-ids), en voor pfSense de schermen die het team zag, omdat de installer veranderd was.

| Validatiemethode | Wat ermee aangetoond werd |
|---|---|
| unittests (63) | logica van validatie, deduplicatie, risicomodel, CTI, respons, pfSense-script |
| `appsec-check.sh` op de draaiende dienst | authenticatie, rollen, inputvalidatie, headers: 21/21 (02/12) |
| labtests L1–L16 en scenario's S1–S7 | de echte keten, met datum en waarneming |
| narekenen | elke risicoscore uit het lab is met de hand nagerekend tegen de formule |

## 5. Chronologie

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
| 02/12 | GitHub | deze documentatie, `appsec-check.sh` | zelf gepusht naar de repository | grep op geheimen vóór elke zip |
| 02/12 | Handleiding v1.5 en demoscript | deel 15 en 16 en de verbeterpunten uit de review in de handleiding; demoscript | na te lezen door het team | omgezet naar PDF en elke pagina nagekeken; Word-validatie geslaagd |
| 02/12 | Persoonlijke accounts en hardening (versie 0.5) | `accounts.py`, vier-ogenprincipe, `manage-accounts.sh`, ufw-script voor wazuh, pfSense-regels, 12 unittests; dashboard getest tegen een nagebootste API voor de drie rollen | accounts aangemaakt, tokens zelf beheerd, pfSense-regels ingesteld en gecorrigeerd, alle stappen uitgevoerd | 32/32 in de AppSec-controle; vier-ogenprincipe via dashboard en API aangetoond |
| 02/12 | HTTPS (versie 0.4) | `setup-https.sh`, NGINX-configuratie, Integrator met vastgepinde lab-CA, 7 unittests, uitbreiding van `appsec-check.sh` | WAN-storing van pfSense opgelost, CA gecontroleerd op vingerafdruk, alle stappen uitgevoerd | 30/30 in de AppSec-controle; de unittests testen de TLS-controle tegen een echte HTTPS-server |
| 02/12 | Labtests en feedback | testinstructies L8–L16, verwerking van de resultaten; threat model, NIST CSF, playbook, onderbouwing van het risicomodel na de review | tests uitgevoerd; liet het project beoordelen door een tweede AI-sessie en koos de prioriteiten | resultaten uit het lab, niet uit de verwachting |

## 6. Fouten van de AI en hoe ze opgevangen werden

Alleen fouten die echt van de AI kwamen. Fouten in het lab die met AI-hulp gevonden werden, staan in de volgende tabel.

| Wanneer | Fout | Opgevangen door | Correctie |
|---|---|---|---|
| 11/11 | Deduplicatie vergeleek een late alert alleen met de nieuwste case | eigen controle van de AI vóór levering | zoeken op een tijdvenster rond de case, plus een test |
| 11/11 | Terraform: regio `eu-central-1` en een router met 4 netwerkinterfaces (`t3.xlarge`) zijn niet toegestaan in Learner Lab | foutmelding van `terraform plan` bij het team | regio `us-east-1`, router met 3 interfaces; daarna koos het team voor VMware |
| 11/11 | Voorbeeld-IP `192.168.150.128` werd letterlijk gebruikt | timeout bij het team | uitleg om het eigen IP op te zoeken |
| 15/11 | Dashboard: kolom viel weg bij 1280 px, te brede staven | eigen browsertest | opmaak aangepast en opnieuw getest |
| 22/11 | Lang script via plakken in de terminal raakte beschadigd | uitvoer van het team | kopiëren als bestand met `scp` en installeren met `install` |
| 23/11 | Twee tests verwachtten "hoog" voor 12 pogingen zonder correlatie (in werkelijkheid 58) | falende unittests | tests aangepast aan het realistische scenario met regel 5763; het model zelf was correct |
| 23/11 | `ssh` kon een waarschuwingsregel als IP in de lijst zetten | eigen controle | eigen HOME voor ssh en alleen geldige IP's aanvaarden, plus een test |
| 02/12 | **Vals GitHub-domein.** In de push-instructies stond de repository onder een domein dat op GitHub leek maar het niet was. De AI nam de URL over zonder het domein te controleren, en stuurde het team zelfs naar die site in de browser. | Git weigerde door een certificaatfout; Chrome markeerde de site als phishing. Het team stopte en meldde het. | De AI erkende de fout, liet het team controleren of er gegevens verstuurd waren (nee) en of Git een omleiding had, en gaf het juiste adres om met de hand te typen. **Les:** domeinen altijd controleren; een certificaatfout nooit omzeilen. |
| 02/12 | **Opnieuw het valse domein**, nu in de GitHub Actions-workflow: de downloadlink voor Gitleaks wees naar hetzelfde valse domein in plaats van naar GitHub. De AI bedoelde het juiste domein, maar het bestand dat ze schreef bevatte het valse. Waar die vervanging gebeurt, kon de AI niet vaststellen. | De job faalde op `curl: (60) certificate has expired`; er werd niets gedownload of uitgevoerd. De AI vond de oorzaak door de bytes van het bestand te controleren. | De URL wordt nu opgebouwd uit `${{ github.server_url }}`, zodat het domein niet meer getypt wordt. **Les:** elke URL in door AI geschreven code en CI-configuratie nakijken vóór een push; certificaatfouten zijn een signaal, geen hindernis. |
| 02/12 | Bij die certificaatfout dacht de AI eerst aan een verkeerde klok of een antivirus, en stelde het een andere TLS-backend voor | de schermafbeelding van Chrome | De certificaatfout was juist de bescherming. De AI raadde ook af om `http.sslVerify` uit te zetten; dat advies was wel juist. |
| 02/12 | De HTTPS-instructies lieten `ca.crt` ophalen uit `/etc/minisoar/tls`, een map die een gewone gebruiker niet mag openen; en op wazuh ontbrak `sudo` bij twee controles | foutmeldingen bij het team (*No such file*, *Permission denied*) | eerst een kopie naar de thuismap; `sudo` toegevoegd; beide in [https.md](https.md) verbeterd. De rechten zelf waren juist. |
| 02/12 | Drie fouten in de instructies voor deel 16: niet duidelijk gemaakt in welke map de zip uitgepakt moest worden (gevolg: een dubbele map in Git); een HTTP-test naar een server zonder webserver; `sudo` vergeten bij `ls` voor de back-up | uitvoer van het team; bij de dubbele map: `git log` toonde de commit, maar het bestand ontbrak | diagnose met `git ls-files` en `Test-Path`; instructies en [accounts-en-hardening.md](accounts-en-hardening.md) verbeterd. **Les:** een groene CI bewijst alleen dat wat getest werd, werkt; niet dat de juiste code getest werd. |
| 02/12 | Testinstructie L8 zocht naar regel 5760, maar de testgebruiker bestond niet, dus Wazuh maakte regel 5710 | lege uitvoer (`Expecting value`) bij het team | zoeken op 5710; het nieuwe scenario S7 toegevoegd |
| 02/12 | Een `cut`-opdracht om de uitvoer in te korten, verminkte de regels (`"origin"":"private"`) | uitvoer van het team | uitgelegd dat het aan de opdracht lag, niet aan de applicatie |
| 02/12 | Concept-tekst in `cti.md` beweerde dat het dashboard land en provider toont | eigen controle tegen de code vóór levering | aangepast: alleen opvraagbaar via de API |

## 7. Fouten in het lab die met AI-hulp gevonden werden

| Probleem | Oorzaak | Oplossing |
|---|---|---|
| `https://10.10.40.1` geweigerd | VMware gaf de Windows-adapter van VMnet1 het adres 10.10.40.1 | Windows op 10.10.40.10 (deel 1.2) |
| server had DNS maar geen HTTP/HTTPS | bestemming van de Block-regel stond op Any | bestemming `PRIVATE_NETWORKS` |
| `ssh.service inactive` op attack | socket activation in Ubuntu 24.04 | uitleg; `systemctl enable --now ssh` |
| `wazuh-agent.service` niet gevonden | installatiecommando niet uitgevoerd | opnieuw uitgevoerd |

## 8. Securityrisico's van AI-gebruik en hoe we ermee omgaan

| Risico | Maatregel |
|---|---|
| Geheimen belanden in een chat | Tokens, wachtwoorden en sleutels werden nooit in de chat geplakt. Scripts lezen ze op de VM zelf uit (`sudo sed …` in een variabele) of vragen ze onzichtbaar (`read -rs`). Screenshots werden gemaakt zonder tokens. |
| Geheimen belanden in GitHub | `.gitignore` voor `*.env`, `*.db`, sleutels en `ossec.conf`; voorbeeldconfiguratie zonder geheimen; grep op tokenpatronen vóór elke oplevering; Gitleaks over de volledige historiek bij elke push. |
| Onveilige code van de AI | inputvalidatie, geparametriseerde SQL, geen shell-uitbreiding in het pfSense-script, AppSec-controle op de draaiende dienst; Bandit en pip-audit bij elke push. |
| Verkeerde of verzonnen informatie | niets als "waargenomen" zonder uitvoer van het lab; beweringen nagekeken tegen de code en officiële documentatie; zie de fouten in §6, waaronder het valse domein. |
| Blind uitvoeren van opdrachten | het team voert elke opdracht zelf uit en ziet de uitvoer; opdrachten die iets wijzigen, worden vooraf uitgelegd. De AI had geen toegang tot het lab of tot de repository. |

## 9. Eigen bijdrage van het team

*In te vullen door het team: wie deed wat, welke beslissingen namen jullie zelf, wat hebben jullie zelf uitgezocht of aangepast?* Voorbeelden uit de chat die jullie kunnen uitwerken:

- de volledige eerste opbouw van het lab (deel 1–10) vóór het AI-gebruik;
- de keuze om terug te gaan van AWS naar VMware;
- de ontwerpkeuzes in fase 3 en 4: AbuseIPDB, een optelsom met uitleg, regel 2502, SSH met pfctl, 15 minuten, hoog automatisch en middel op verzoek;
- het herkennen van de phishingsite en het stoppen vóór er iets ingevuld werd;
- alle labtests en de interpretatie van wat er in het dashboard en in pfSense te zien was;
- het laten beoordelen van het project en het kiezen van de prioriteiten daarna.

## 10. Beperkingen: waarom AI-output niet blind vertrouwd wordt

- De AI ziet het lab niet. Wat ze over het lab zegt, is een verwachting tot het team de uitvoer toont. Twee keer bleek die verwachting fout (regel 5710 in plaats van 5760; 58 in plaats van "hoog" bij 12 pogingen zonder correlatie).
- De AI kan informatie overnemen zonder ze te controleren, zoals het valse domein. Een AI die overtuigend klinkt, is daarom geen bewijs.
- Kennis van de AI kan verouderd zijn: de pfSense-installer was veranderd ten opzichte van wat de AI verwachtte; het team volgde de schermen die het echt zag.
- Het team moet zelf kunnen uitleggen:
  - waarom elk onderdeel van het risicomodel meetelt ([risicomodel.md](risicomodel.md));
  - waarom CTI niet geldt voor privé-adressen ([cti.md](cti.md));
  - waarom de SSH-sleutel naar pfSense veilig genoeg is, en waar de grenzen liggen ([response.md](response.md), [threat-model.md](threat-model.md));
  - welke labresultaten zelf waargenomen zijn, en welke alleen via unittests aangetoond ([TESTING.md](../TESTING.md)).
