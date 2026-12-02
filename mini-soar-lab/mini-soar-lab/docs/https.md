# HTTPS voor de Mini-SOAR (deel 15)

Tot versie 0.3 gingen de tokens en de goedkeuringen onversleuteld over HTTP naar poort 8000. Dat was het enige **hoge** restrisico in het [threat model](threat-model.md#6-samenvatting-van-de-restrisicos) (I-1, T-1, S-1). Vanaf versie 0.4 staat NGINX met TLS voor de Mini-SOAR, en is Uvicorn alleen nog lokaal bereikbaar.

**Status:** in het lab uitgevoerd op 02/12/2026. Alerts komen via HTTPS binnen (L17), poort 8000 is dicht (L18), en de AppSec-controle geeft 30/30 (L19).

## Ontwerp

```mermaid
flowchart LR
    win["Windows 10.10.40.10<br/>browser vertrouwt de lab-CA"]
    integ["wazuh 10.10.40.20<br/>Integrator vertrouwt ALLEEN de lab-CA"]
    subgraph SOAR["soar 10.10.40.30"]
        nginx["NGINX :443<br/>TLS 1.2/1.3, HSTS,<br/>rate limiting, max. 64 KiB"]
        uv["Uvicorn 127.0.0.1:8000<br/>Mini-SOAR"]
    end
    win -- "HTTPS 443<br/>admin-token" --> nginx
    integ -- "HTTPS 443<br/>Wazuh-token" --> nginx
    nginx -- "HTTP, alleen lokaal" --> uv
```

| Keuze | Waarom |
|---|---|
| **NGINX als reverse proxy**, niet TLS in Uvicorn zelf | NGINX doet ook de rate limiting en de maximale body-grootte, vóór de applicatie; de dienst zelf hoeft geen sleutel te kunnen lezen. |
| **Eigen lab-CA** in plaats van een self-signed servercertificaat | Clients vertrouwen één CA en controleren daarmee het servercertificaat, inclusief het IP-adres. Een nieuw certificaat (`--renew`) vraagt geen nieuwe import. |
| **Name constraints op de CA**: alleen `10.10.40.0/24` en `soar` | Een eigen root-CA in Windows is een risico: wie de CA-sleutel heeft, kan elk certificaat vervalsen. Met name constraints is een certificaat van deze CA voor elk ander adres of domein ongeldig. Getest in `test_name_constraints_block_foreign_address`. |
| **De Integrator vertrouwt alleen de lab-CA** (`/var/ossec/etc/minisoar-ca.pem`) | Ook een certificaat van een publieke CA voor 10.10.40.30 zou geweigerd worden. Bij een TLS-fout wordt **niets** verstuurd en er is geen terugval naar HTTP. |
| **Twee fasen** (`setup-https.sh`, daarna `--finish`) | Poort 8000 gaat pas dicht als er aantoonbaar een alert van Wazuh via HTTPS binnenkwam. Zo valt de keten nooit stil. |
| **ECDSA P-256**, servercertificaat 397 dagen, CA 825 dagen | Gangbare, door alle clients ondersteunde keuzes; 397 dagen is de maximale geldigheid die browsers aanvaarden. |
| **`/docs` en `/openapi.json` uit** (`MINISOAR_API_DOCS=1` zet ze terug aan) | Ze toonden de API-structuur zonder token (I-5). |

### Rate limiting

| Pad | Limiet per bron-IP | Waarom zo |
|---|---|---|
| `/api/v1/alerts` | 30 per seconde, burst 60 | In S2 kwamen er 16 alerts in 47 s binnen, met hooguit 2 per seconde. De limiet laat een veel grotere aanval door, maar stopt een overspoeling van de API. |
| de rest (dashboard, API) | 20 per seconde, burst 40 | Het dashboard doet enkele verzoeken per verversing. |

Boven de limiet geeft NGINX **HTTP 429**. De verzoeken bereiken de applicatie dan niet.

## Stappen in het lab

Nodig: pfSense, wazuh en soar; voor de test-alert ook attack en server. Vervang `ben` en `timo` door jullie gebruikersnamen op soar en wazuh.

### 1. Nieuwe versie naar soar en bijwerken
In PowerShell, in je clone van de repository:
```powershell
cd mini-soar-lab
scp -r minisoar ben@10.10.40.30:~/minisoar-v04
```
Op **soar**:
```bash
sudo bash ~/minisoar-v04/deploy/update.sh
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8000/docs
```
Verwacht: `404`, want `/docs` staat nu uit. Wazuh werkt gewoon verder via poort 8000.

### 2. Fase A op soar: CA, certificaat en NGINX
```bash
sudo bash ~/minisoar-v04/deploy/setup-https.sh
```
Het script toont onderaan twee **vingerafdrukken** van de lab-CA. Laat dat venster open; je hebt ze nodig in stap 3 en 4.

### 3. Windows: de lab-CA vertrouwen
Eerst op **soar** een kopie van het CA-certificaat in je thuismap zetten. `/etc/minisoar` is niet leesbaar voor gewone gebruikers, en dat is bewust: daar staat ook `minisoar.env`. Het CA-certificaat zelf is niet geheim.
```bash
sudo install -m 644 -o "$USER" -g "$USER" /etc/minisoar/tls/ca.crt ~/minisoar-lab-ca.crt
```
Dan in PowerShell (geen beheerder nodig: de CA komt alleen in **jouw** gebruikersprofiel):
```powershell
scp ben@10.10.40.30:minisoar-lab-ca.crt $HOME\Downloads\minisoar-lab-ca.crt
certutil -user -addstore Root $HOME\Downloads\minisoar-lab-ca.crt
```
Windows toont een beveiligingswaarschuwing met een **vingerafdruk (sha1)**. Vergelijk die met de SHA-1 uit stap 2. Alleen als ze gelijk zijn: **Ja**.

Sluit alle vensters van Edge of Chrome en open `https://10.10.40.30`. Er hoort een slotje te staan, zonder waarschuwing. Vul het admin-token opnieuw in: het nieuwe adres heeft een eigen sessie. Firefox gebruikt een eigen lijst van CA's; gebruik Edge of Chrome.

### 4. wazuh: CA, nieuwe Integrator en `hook_url`
In PowerShell:
```powershell
scp $HOME\Downloads\minisoar-lab-ca.crt timo@10.10.40.20:/tmp/
scp minisoar\integrations\custom-minisoar timo@10.10.40.20:/tmp/
```
Op **wazuh**:
```bash
sudo install -o root -g wazuh -m 640 /tmp/minisoar-lab-ca.crt /var/ossec/etc/minisoar-ca.pem
sudo openssl x509 -in /var/ossec/etc/minisoar-ca.pem -noout -fingerprint -sha256
sudo install -o root -g wazuh -m 750 /tmp/custom-minisoar /var/ossec/integrations/custom-minisoar
rm /tmp/minisoar-lab-ca.crt /tmp/custom-minisoar
```
De SHA-256 moet gelijk zijn aan die uit stap 2. Pas daarna `ossec.conf` aan, met eerst een back-up:
```bash
sudo cp -p /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.voor-https
sudo sed -i 's#<hook_url>http://10.10.40.30:8000/api/v1/alerts</hook_url>#<hook_url>https://10.10.40.30/api/v1/alerts</hook_url>#' /var/ossec/etc/ossec.conf
sudo grep -c '<hook_url>https://10.10.40.30/api/v1/alerts</hook_url>' /var/ossec/etc/ossec.conf
sudo systemctl restart wazuh-manager
```
De `grep` moet **2** geven: beide integratieblokken zijn aangepast.

### 5. Test-alert via HTTPS
Op **attack**: één fout wachtwoord, daarna Ctrl+C:
```bash
ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password test@10.10.30.10
```
Na ongeveer 10 seconden op **wazuh**:
```bash
sudo tail -n 2 /var/ossec/logs/integrations.log
```
en op **soar**:
```bash
sudo tail -n 3 /var/log/nginx/access.log
```
Verwacht: `HTTP 201` in `integrations.log`, en in `access.log` een regel `10.10.40.20 … "POST /api/v1/alerts HTTP/1.1" 201`. De alert kwam dus via NGINX en HTTPS binnen.

Zie je in `integrations.log` **`TLS-fout, niets verstuurd`**, kijk dan eerst stap 4 na (vingerafdruk, bestandsnaam `minisoar-ca.pem`).

### 6. Fase B op soar: poort 8000 dicht
```bash
sudo bash ~/minisoar-v04/deploy/setup-https.sh --finish
```
Het script weigert als er nog geen alert van wazuh via HTTPS binnenkwam. Daarna luistert Uvicorn alleen nog op 127.0.0.1, en zijn de ufw-regels voor 8000 verwijderd.

### 7. Controle
```bash
sudo bash ~/minisoar-v04/deploy/appsec-check.sh
```
Verwacht: **30 geslaagd, 0 mislukt**. Nieuw zijn de controles op `/docs`, `/openapi.json`, het certificaat met en zonder de lab-CA, HSTS, de body-limiet in NGINX, de gesloten poort 8000 en de rate limiting.

## Problemen bij de uitvoering op 02/12/2026

| Probleem | Oorzaak | Oplossing |
|---|---|---|
| `Temporary failure resolving` bij het installeren van NGINX | De WAN-poort van pfSense had geen DHCP-adres meer (*DHCP down* bij **Status → Interfaces**), waarschijnlijk na de pauze van pfSense in L16. soar bereikte pfSense wel, maar pfSense het internet niet. | **Renew** op WAN in **Status → Interfaces**. Het script stopte zonder iets te wijzigen en kon gewoon opnieuw. |
| `scp …/etc/minisoar/tls/ca.crt: No such file or directory` | `/etc/minisoar` is niet leesbaar voor gewone gebruikers (daar staat ook `minisoar.env`); `scp` meldt dat als *No such file*. | Eerst met `sudo install` een kopie naar de thuismap (stap 3). |
| `openssl` en `grep` op wazuh: *Permission denied* | `/var/ossec` is alleen leesbaar voor root en de groep wazuh. | De controles met `sudo` uitvoeren (stap 4). |

## Terugdraaien

| Waar | Hoe |
|---|---|
| wazuh | `sudo cp -p /var/ossec/etc/ossec.conf.voor-https /var/ossec/etc/ossec.conf` en `sudo systemctl restart wazuh-manager` |
| soar, na `--finish` | `sudo sed -i '/^MINISOAR_BIND=/d' /etc/minisoar/minisoar.env`, `sudo systemctl restart minisoar` en de ufw-regels voor 8000 opnieuw toevoegen |
| Windows | `certmgr.msc` → *Vertrouwde basiscertificeringsinstanties* → *Mini-SOAR lab CA* verwijderen |

## Wat er overblijft

| Beperking | Toelichting |
|---|---|
| De CA-sleutel staat op soar zelf (`/root/minisoar-ca`, alleen root) | Wie root wordt op soar, kan certificaten uitgeven. Door de name constraints alleen voor het lab-netwerk. In een echte omgeving staat de CA offline. |
| Geen client-certificaten (mTLS) | De clients worden geauthenticeerd met hun token, niet met een certificaat. Het token gaat nu wel versleuteld over het netwerk. |
| Het verkeer van NGINX naar Uvicorn is HTTP | Alleen over de loopback-interface van soar, niet over het netwerk. |
| Het certificaat verloopt na 397 dagen | `sudo bash deploy/setup-https.sh --renew`; de CA blijft dezelfde, dus geen nieuwe import nodig. |
