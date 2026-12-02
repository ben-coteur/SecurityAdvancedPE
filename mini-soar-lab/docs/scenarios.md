# Scenario's: van aanval tot respons

Elk scenario volgt dezelfde keten: **aanval → Wazuh-detectie → alertdata → CTI-verrijking → risicoscore → respons**. Bij elk scenario staat de status:

- **Lab**: uitgevoerd in het lab, met datum en waarneming.
- **Unittest**: alleen automatisch getest, met een naam uit [tests-en-foutafhandeling.md](tests-en-foutafhandeling.md).
- **Open**: nog uit te voeren.

## Overzicht

| # | Scenario | Verwacht risico | Respons | Status |
|---|---|---|---|---|
| S1 | 3 foutieve SSH-wachtwoorden voor een gewone gebruiker | middel (38 en 40) | voorstel alleen door de analist, daarna goedkeuring | **Lab** 23/11/2026 |
| S2 | Brute force op root (≥ 10 pogingen) | hoog (68) | automatisch voorstel, daarna goedkeuring | Unittest; Lab **open** |
| S3 | False positive: beheerder typt een fout wachtwoord op wazuh | laag (18) | geen; management-adres is nooit blokkeerbaar | **Lab** (detectie) 23/11/2026; weigering via unittest |
| S4 | Dubbele alert (zelfde alert-id opnieuw verstuurd) | – | geen nieuwe case, HTTP 200 *duplicate* | Unittest; Lab **open** |
| S5 | Aanval vanaf een publiek IP | afhankelijk van de CTI | zoals S1/S2, maar buiten ATTACK nooit blokkeerbaar | CTI-koppeling **Lab** 23/11/2026; volledige keten alleen via unittest |
| S6 | Testfixture via het Wazuh-token | – | geweigerd (HTTP 422) | Unittest en `appsec-check.sh`; lab 02/12/2026 |

---

## S1: Drie foutieve wachtwoorden (gewone gebruiker)

| Stap | Inhoud |
|---|---|
| Aanval | Vanaf attack: `ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password timo@10.10.30.10`, drie keer een fout wachtwoord. pfSense laat TCP 22 van 10.10.20.50 naar 10.10.30.10 toe en logt dat. |
| Detectie | sshd logt `Failed password for timo from 10.10.20.50 port … ssh2` in journald. De agent stuurt de regel door. De manager maakt 3× regel **5760** (niveau 5, groepen `syslog, sshd, authentication_failed`) en 1× regel **2502** (niveau 10). |
| Alertdata | `agent.name=ubuntu-server`, `agent.ip=10.10.30.10`, `data.srcip=10.10.20.50`, `data.dstuser=timo`, `location=journald`, `rule.mitre.id=[T1110.001, T1021.004]` (bij 5760) |
| Doorsturen | blok 1 (sshd ≥ 5) stuurt 3× 5760 door, blok 2 stuurt 2502 door; alle vier met HTTP 201 |
| CTI | niet van toepassing: privé-adres, 0 punten |
| Risicoscore | case 5760 stijgt per alert: 18 → 23 → 28 (laag). Toen 2502 binnenkwam, werd het **38 (middel)**, door de correlatie. De 2502-case kreeg **40 (middel)**. |
| Respons | Geen automatisch voorstel, want het risico is niet hoog. De analist kiest *Blokkering van 10.10.20.50 voorstellen*, klikt *Goedkeuren* en dan *Bevestig*. |
| Resultaat | Vanaf attack: `ping` naar server 100% packet loss, `nc -vz 10.10.30.10 22` time-out. Na *Nu opheffen* werkte alles meteen weer. Een tweede blokkering verviel na 15 minuten vanzelf (*Verlopen*). |

## S2: Brute force op root

| Stap | Inhoud |
|---|---|
| Aanval | Vanaf attack vier keer `ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password root@10.10.30.10`, telkens drie foutieve wachtwoorden (12 pogingen). |
| Detectie (verwacht) | 12× regel 5760 met `dstuser=root`. Bij 8 mislukkingen binnen korte tijd maakt Wazuh ook regel **5763** (brute force, niveau 10). |
| CTI | niet van toepassing: privé-adres |
| Risicoscore (verwacht) | 13 (ernst) + 30 (volume) + 10 (root) + 5 (asset) + 10 (correlatie met 5763) = **68 hoog** |
| Respons (verwacht) | **Automatisch voorstel** *door systeem*; goedkeuring blijft nodig. |
| Status | Unittests `test_brute_force_on_root_is_high` en `test_high_risk_gets_auto_proposal`; in het lab **nog uit te voeren**. Noteer daarbij of 5763 echt verschijnt en welke MITRE-ids Wazuh toekent. |

## S3: False positive door een beheerder

| Stap | Inhoud |
|---|---|
| Aanleiding | Een beheerder typt een fout wachtwoord bij `ssh timo@10.10.40.20` vanaf de Windows-host. |
| Detectie | Wazuh bewaakt ook zichzelf: regel 5760 met `agent.name=wazuh` en `data.srcip=10.10.40.10`. Op 23/11/2026 waargenomen als case #3. |
| Risicoscore | 13 + 0 + 0 + 5 + 0 + 0 = **18 laag** (waargenomen) |
| Respons | Geen voorstel. Ook een handmatig voorstel is onmogelijk: het risico is laag, en 10.10.40.0/24 is een **beschermd** netwerk. |
| Waarom dit belangrijk is | De beheerder kan zichzelf nooit buitensluiten, ook niet bij herhaalde typfouten met een hoog risico als gevolg. |
| Status | Detectie en score in het lab; de weigering via de unittest `test_management_ip_never_blockable` |

## S4: Dubbele alert

| Stap | Inhoud |
|---|---|
| Aanleiding | Dezelfde alert komt twee keer binnen, bv. door een nieuwe poging van de Integrator of een handmatige test. |
| Verwerking | De sleutel `(origin, manager, alert-id)` bestaat al: HTTP 200, `"result":"duplicate"`. Er komt geen nieuwe rij bij, het volume stijgt niet, en er volgt geen nieuwe score of nieuw voorstel. |
| Labtest | Op wazuh hetzelfde alertbestand twee keer doorsturen met `sudo -u wazuh /var/ossec/integrations/custom-minisoar <bestand> "$WTOKEN" http://10.10.40.30:8000/api/v1/alerts`. De tweede regel in `integrations.log` moet `HTTP 200 … "result":"duplicate"` tonen. |
| Status | Unittest `test_exact_duplicate`; in het lab **open** |

## S5: Aanval vanaf een publiek IP

| Stap | Inhoud |
|---|---|
| In het lab | Kan niet zonder het lab aan internet bloot te stellen; dat doen we bewust niet. |
| CTI | AbuseIPDB-score × 0,2 telt mee (maximaal 20 punten) |
| Respons | Een publiek IP ligt buiten ATTACK en is dus **nooit blokkeerbaar** in deze opstelling. Dat is een bewuste keuze, geen beperking van de code. |
| Status | CTI-koppeling in het lab via `GET /api/v1/cti/118.25.6.39` (23/11/2026). Keten met CTI-punten: unittest `test_public_ip_case_gets_cti_points`. |

## S6: Testfixture via het Wazuh-token

| Stap | Inhoud |
|---|---|
| Aanleiding | Iemand stuurt een testbestand in alsof het een echte Wazuh-alert is. |
| Verwerking | De marker `"minisoar_fixture": true` in combinatie met het Wazuh-token geeft HTTP 422. Niets wordt opgeslagen. |
| Status | In het lab aangetoond op 02/12/2026 met `deploy/appsec-check.sh` (controle *Testfixture met Wazuh-token geweigerd*: 422, zie [appsec.md](appsec.md#resultaat-in-het-lab)) |
