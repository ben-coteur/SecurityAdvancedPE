# Installatiehandleiding Mini SOAR lab

> Markdown-versie, automatisch omgezet uit [Installatiehandleiding_Mini_SOAR_lab_v1.4.docx](Installatiehandleiding_Mini_SOAR_lab_v1.4.docx). Het Word-bestand is de bronversie.

pfSense en Ubuntu met Wazuh monitoring

Versie 1.4 • 23 november 2026 • Ben Coteur en projectpartner

Deze handleiding beschrijft hoe de vandaag opgebouwde VMware-labomgeving opnieuw geïnstalleerd en gecontroleerd kan worden. De omgeving bevat vijf VM’s: pfSense, Ubuntu attack, Ubuntu server, Wazuh en soar (Mini-SOAR). De stappen lopen tot een SSH-detectie die als case in de Mini-SOAR verschijnt.

## Wat is al aangetoond

De twee Ubuntu-endpoints communiceren via pfSense. SSH vanaf de Windows-host werkt en vaste IP-adressen zijn met Netplan ingesteld. De Wazuh-agent ubuntu-server is Active. Drie mislukte SSH-aanmeldingen leverden alerts op met regel 5760, niveau 5 en bron-IP 10.10.20.50.

Op 22 en 23 november 2026 is het lab opnieuw opgebouwd (pfSense 2.9.2, gebruiker timo i.p.v. ben) en zijn deel 11 tot 14 getest: van alert en risicoscore tot een goedgekeurde, tijdelijke blokkering op pfSense.

## Afbakening

Blokkeren gebeurt alleen voor adressen uit ATTACK en altijd pas na menselijke goedkeuring. De aanvalsmachine draait Ubuntu Server, niet Kali.

## Leesvolgorde

| **Deel** | **Inhoud**                                 |
|----------|--------------------------------------------|
| 1        | VMware en adresseringsplan                 |
| 2        | pfSense installeren en configureren        |
| 3        | Firewallregels en internettoegang          |
| 4        | Ubuntu attack en Ubuntu server installeren |
| 5        | Vaste IP-adressen en SSH                   |
| 6        | Wazuh VM voorbereiden                      |
| 7        | Wazuh centraal installeren                 |
| 8        | Wazuh agent installeren                    |
| 9        | Eerste SSH detectie valideren              |
| 10       | Problemen oplossen en afsluiten            |
| 11       | Mini-SOAR ontvanger en dashboard           |
| 12       | Wazuh-alerts naar de Mini-SOAR (fase 2)    |
| 13       | Risicoscore en CTI (fase 3)                |
| 14       | Goedgekeurde blokkering (fase 4)           |

Hardwarewaarden voor attack, server en pfSense zijn voorgestelde labwaarden; ze zijn niet als werkelijk toegewezen resources bevestigd. Wazuh is voorbereid met ongeveer 8 GB RAM en een virtuele schijf van 60 GB.

# 1 VMware en adresseringsplan

## 1 Maak de virtuele netwerken

Open VMware Virtual Network Editor als administrator. Stel VMnet1 in als Host-only met subnet 10.10.40.0/24. Vink de aansluiting van de hostadapter aan en schakel VMware DHCP voor VMnet1 uit. Laat het bestaande NAT-netwerk voor internet intact.

Maak via de netwerkadapterinstellingen van een VM twee LAN Segments aan: ATTACK en SERVERS. Gebruik exact dezelfde segmentnamen bij de endpoint-VM en de bijbehorende pfSense-adapter. LAN Segments werken op dezelfde fysieke VMware-host; verdelen over twee laptops vereist een apart ontworpen netwerk of tunnel.

| **VM**         | **Netwerk** | **IPv4 en gateway**            |
|----------------|-------------|--------------------------------|
| pfSense WAN    | VMware NAT  | DHCP, adres kan veranderen     |
| pfSense LAN    | VMnet1      | 10.10.40.1/24                  |
| pfSense OPT1   | ATTACK      | 10.10.20.1/24                  |
| pfSense OPT2   | SERVERS     | 10.10.30.1/24                  |
| attack         | ATTACK      | 10.10.20.50/24 • GW 10.10.20.1 |
| server         | SERVERS     | 10.10.30.10/24 • GW 10.10.30.1 |
| wazuh          | VMnet1      | 10.10.40.20/24 • GW 10.10.40.1 |
| Windows VMnet1 | VMnet1      | 10.10.40.10/24 • geen gateway  |

## 2 Stel de Windows hostadapter in

Open Win+R → ncpa.cpl. Open de eigenschappen van VMware Network Adapter VMnet1 → IPv4. Stel 10.10.40.10 in met masker 255.255.255.0. Laat gateway en DNS leeg. Wijzig de wifi- of ethernetadapter niet.

## 3 Voorzie resources

| **VM**  | **Voorgestelde CPU** | **RAM** | **Schijf** |
|---------|----------------------|---------|------------|
| pfSense | 2 vCPU               | 2 GB    | 20 GB      |
| attack  | 1–2 vCPU             | 1–2 GB  | 20 GB      |
| server  | 1–2 vCPU             | 1–2 GB  | 20 GB      |
| wazuh   | 4 vCPU               | 8 GB    | 60 GB      |

Op een laptop met 16 GB RAM draaien niet alle VM’s comfortabel tegelijk. Sluit attack en server af tijdens de Wazuh-installatie en start alleen de VM’s die nodig zijn. Geef CPU’s bij voorkeur op als één processor met het gewenste aantal cores.

# 2 pfSense installeren

## 1 Maak de firewall VM

Maak een nieuwe VM met het passende FreeBSD 64-bit gastprofiel en voeg vier netwerkadapters toe. Gebruik NAT voor WAN, VMnet1 voor management en de twee LAN Segments voor ATTACK en SERVERS. Vink Connected en Connect at power on aan. Noteer bij Advanced het MAC-adres per adapter.

## 2 Installeer op de virtuele schijf

Koppel de pfSense-installatiemedia en start de VM. Doorloop de installer, kies Install en gebruik een begeleide schijfindeling op de uitsluitend voor deze VM bedoelde virtuele schijf. Bij een ZFS-keuze volstaat een enkele schijf zonder redundantie voor dit lab. Bevestig het wissen van alleen die virtuele schijf. Herstart en ontkoppel de installatie-ISO.

De gebruikte labinstallatie toont pfSense CE 2.6.0. Die oude versie is hier als waargenomen versie vastgelegd, niet als aanbeveling voor een nieuwe installatie. Gebruik bij een nieuwe opbouw een ondersteunde officiële release; installerschermen kunnen verschillen.

Tweede opbouw met de Netgate Installer. Download de gratis installer via shop.netgate.com, kies AMD64 ISO IPMI/Virtual Machines en pak het .iso.gz-bestand uit tot een .iso. De installer is online en heeft internet via WAN nodig. Laat LAN in de installer leeg; LAN, OPT1 en OPT2 volgen in 2.3 en 2.4.

| **Scherm**                    | **Keuze**                                                         |
|-------------------------------|-------------------------------------------------------------------|
| License • Welcome             | Accept • Install                                                  |
| Select WAN Interface          | Interface met het MAC-adres van de NAT-adapter, DHCP (Client)     |
| Select LAN Interface          | None                                                              |
| Confirm Network Configuration | Continue                                                          |
| Melding over pfSense Plus     | Install CE                                                        |
| Bestandssysteem en schijf     | ZFS, GPT, stripe op de enige virtuele schijf; bevestig het wissen |
| Version • Einde               | Current Stable Version • Reboot en ontkoppel de ISO               |

Waargenomen: pfSense 2.9.2-RELEASE met WAN op em0 via DHCP.

## 3 Wijs interfaces toe met consoleoptie 1

Kies 1 — Assign Interfaces. Antwoord n op de VLAN-vraag. Wijs WAN, LAN, OPT1 en OPT2 toe op basis van de MAC-adressen; bevestig daarna met y. In de huidige VM is de toewijzing als volgt. Andere VM’s kunnen andere namen of MAC-adressen hebben.

| **Rol** | **Huidige interface** | **Aansluiting**   |
|---------|-----------------------|-------------------|
| WAN     | em0                   | NAT               |
| LAN     | em3                   | VMnet1 management |
| OPT1    | em1                   | ATTACK            |
| OPT2    | em2                   | SERVERS           |

Bij de tweede opbouw was de toewijzing WAN em0, LAN em1, OPT1 em2 en OPT2 em3. Ongebruikte interfaces tonen down zolang ze niet toegewezen zijn; dat is normaal.

## 4 Stel interne IP adressen in met consoleoptie 2

Selecteer achtereenvolgens LAN, OPT1 en OPT2 en stel de adressen uit deel 1 in. Gebruik prefix 24, geen upstream gateway en geen IPv6. Schakel DHCP voor de interne netwerken uit. Behoud HTTPS voor de webinterface. WAN blijft op DHCP.

## 5 Doorloop de webwizard

Open vanaf Windows https://10.10.40.1. Bij de standaardinstallatie is de login admin / pfsense; wijzig het wachtwoord tijdens de wizard. Gebruik hostnaam pfsense-lab, domein lab.home.arpa, tijdzone Europe/Brussels en bijvoorbeeld DNS 1.1.1.1 en 9.9.9.9. Behoud WAN DHCP en LAN 10.10.40.1/24.

Schakel op WAN Block RFC1918 Private Networks uit omdat VMware NAT een privéadres uitdeelt. Behoud Block bogon networks. Schakel OPT1 en OPT2 in, hernoem ze ATTACK en SERVERS en controleer dat hun upstream gateway op None staat. Save en Apply Changes.

# 3 Firewallregels op pfSense

Regels op interfacetabs verwerken inkomend verkeer van boven naar beneden. Een vroege blokkering naar private netwerken mag de specifieke toegang naar Wazuh niet overschrijven. Source port blijft bij alle regels op Any. Alle onderstaande adressen zijn IPv4.

## 1 Maak de benodigde aliases

Maak bij Firewall → Aliases een Network-alias PRIVATE_NETWORKS met 10.0.0.0/8, 172.16.0.0/12 en 192.168.0.0/16. Maak een Host-alias SOAR_BLOCKLIST. Als een lege lijst niet geaccepteerd wordt, gebruik dan een duidelijk gedocumenteerd ongebruikt placeholderadres, bijvoorbeeld 192.0.2.1; zet het attack-IP niet vooraf in de lijst.

## 2 Regels op ATTACK in deze volgorde

| **Actie**   | **Bron**       | **Bestemming** | **Protocol en poort** |
|-------------|----------------|----------------|-----------------------|
| Block + log | SOAR_BLOCKLIST | SERVERS net    | Any                   |
| Pass        | 10.10.20.50    | 10.10.30.10    | ICMP Echo request     |
| Pass + log  | 10.10.20.50    | 10.10.30.10    | TCP 22                |

De SOAR-blokkeerregel hoort op ATTACK, niet op LAN. Zonder een IP uit de aanval in de alias blijven de twee Pass-regels bruikbaar. Het opheffen van bestaande states en automatische synchronisatie zijn pas onderdeel van de latere SOAR-response.

## 3 Regels op SERVERS in deze volgorde

| **Actie** | **Bron**    | **Bestemming**   | **Protocol en poort** |
|-----------|-------------|------------------|-----------------------|
| Pass      | 10.10.30.10 | 10.10.40.20      | TCP 1515 registratie  |
| Pass      | 10.10.30.10 | 10.10.40.20      | TCP 1514 agentverkeer |
| Pass      | 10.10.30.10 | 10.10.30.1       | TCP/UDP 53 DNS        |
| Block     | 10.10.30.10 | PRIVATE_NETWORKS | Any                   |
| Pass      | 10.10.30.10 | Any              | TCP 443 HTTPS         |
| Pass      | 10.10.30.10 | Any              | TCP 80 HTTP           |

Controleer na Save dat de Block-regel als bestemming PRIVATE_NETWORKS toont en niet \*. Bij de tweede opbouw stond die bestemming per vergissing op Any: DNS werkte nog, maar alle HTTP- en HTTPS-verkeer van server werd geblokkeerd en de teller van de Block-regel liep op.

ATTACK address in de DNS-regel van 3.4 is een keuze in de bestemmingslijst; het staat voor 10.10.20.1.

## 4 Management en naamomzetting

Behoud voor deze basis de anti-lockoutregel en de standaard LAN IPv4-toestemmingsregel. Beperk management later gericht. Er zijn geen inkomende WAN-regels of portforwards nodig. Laat Firewall → NAT → Outbound op Automatic staan en controleer dat de interne subnetten via WAN worden vertaald.

Controleer onder Services → DNS Resolver dat management en SERVERS worden beluisterd en dat de subnetten toegang hebben. Voor DNS op attack voeg je apart TCP/UDP 53 van 10.10.20.50 naar ATTACK address 10.10.20.1 toe. Internet op attack is optioneel; gebruik voor pakketinstallaties zo nodig dezelfde private-netwerkblokkering en HTTP/HTTPS-uitzonderingen als op SERVERS, na de specifieke labregels.

Klik na wijzigingen op Save en Apply Changes. Test poorten met nc; ping naar pfSense zelf is niet toegestaan door alleen de regel attack → server.

# 4 Ubuntu attack en server installeren

## 1 Maak twee afzonderlijke VM’s

Gebruik voor beide VM’s Ubuntu Server 24.04 LTS amd64 en het Ubuntu 64-bit gastprofiel in VMware. Geef elke VM één netwerkadapter. Koppel attack aan LAN Segment ATTACK en server aan LAN Segment SERVERS. Gebruik de voorgestelde resources uit deel 1.

## 2 Doorloop de Ubuntu installer op elke VM

Kies taal en toetsenbord, Ubuntu Server zonder desktop, geen proxy en de standaard Ubuntu-mirror. Gebruik de volledige virtuele schijf van de betreffende VM. Maak gebruiker ben met een eigen wachtwoord. Kies hostnaam attack op de aanvalsmachine en server op het testendpoint. Vink Install OpenSSH server aan en sla optionele featured snaps over.

Bij Edit IPv4 → Manual gebruik je de gegevens hieronder. Het veld Subnet vraagt het netwerk met prefix; het veld Address vraagt alleen het hostadres. Geen DHCP-server is actief op de LAN Segments.

| **Instelling** | **attack**    | **server**    |
|----------------|---------------|---------------|
| Subnet         | 10.10.20.0/24 | 10.10.30.0/24 |
| Address        | 10.10.20.50   | 10.10.30.10   |
| Gateway        | 10.10.20.1    | 10.10.30.1    |
| Name servers   | 10.10.20.1    | 10.10.30.1    |
| Search domains | Leeg          | Leeg          |

Als de mirror niet bereikbaar is, rond de beschikbare installatie offline af en regel pakketdownloads later via pfSense. Na installatie: herstart en ontkoppel de ISO. De twee endpoints zijn Ubuntu-machines; Kali is niet vereist voor de uitgevoerde SSH-test.

## 3 Tijdelijke configuratie als het netwerk is overgeslagen

Voer alleen de bijbehorende reeks uit als het adres nog ontbreekt. Controleer eerst de interfacenaam met ip -br addr. In deze VM’s is dat ens33.

Op attack:

``` bash
sudo ip link set ens33 up
sudo ip addr add 10.10.20.50/24 dev ens33
sudo ip route replace default via 10.10.20.1
```

Op server:

``` bash
sudo ip link set ens33 up
sudo ip addr add 10.10.30.10/24 dev ens33
sudo ip route replace default via 10.10.30.1
```

Deze opdrachten overleven geen herstart. Maak de configuratie permanent met de stappen op de volgende pagina. Gebruik niet tegelijk meerdere netwerkbeheerders voor dezelfde interface.

# 5 Netplan en SSH configureren

## 1 Controleer bestaande netwerkbestanden

``` bash
ip -br addr
ls -l /etc/netplan
sudo netplan get
```

Pas een bestaand YAML-bestand voor ens33 aan. Alleen als er nog geen is, maak /etc/netplan/01-lab.yaml. Netplan combineert bestanden: zorg dat geen later bestand dhcp4 weer op true zet. Bewaar een back-up buiten /etc/netplan voordat je bestaande configuratie wijzigt.

## 2 Permanente configuratie

Onderstaande configuratie is voor server. Gebruik op attack 10.10.20.50/24 als adres en 10.10.20.1 voor gateway en DNS. Gebruik spaties, geen tabs.

``` yaml
network:
version: 2
renderer: networkd
ethernets:
ens33:
dhcp4: false
addresses:
- 10.10.30.10/24
routes:
- to: default
via: 10.10.30.1
nameservers:
addresses:
- 10.10.30.1
```

Gebruik de werkelijk aangepaste bestandsnaam in chmod. Voer netplan try bij voorkeur vanuit de VM-console uit; bevestig met Enter als de verbinding werkt.

``` bash
sudo chmod 600 /etc/netplan/01-lab.yaml
sudo netplan try
```

## 3 SSH activeren en Windows routes instellen

Op beide Ubuntu-machines, met werkende DNS en HTTP/HTTPS-toegang als installatie nodig is:

``` bash
sudo apt update
sudo apt install -y openssh-server
sudo systemctl enable --now ssh
```

In Windows PowerShell als administrator, eenmalig:

``` powershell
route -p add 10.10.20.0 mask 255.255.255.0 10.10.40.1
route -p add 10.10.30.0 mask 255.255.255.0 10.10.40.1
```

Bestaat de tijdelijke route al, verwijder alleen die labroute met route delete 10.10.20.0 of route delete 10.10.30.0 en voeg haar opnieuw permanent toe. Verbind daarna vanuit een lokaal PowerShell-tabblad:

``` bash
ssh ben@10.10.20.50
ssh ben@10.10.30.10
```

Controle na herstart: ip -br addr en ip route. Test vanaf attack: ping -c 4 10.10.30.10. Verwacht vier antwoorden als beide machines draaien en de ICMP-regel actief is.

# 6 De Wazuh VM voorbereiden

## 1 Installeer Ubuntu Server

Maak een nieuwe VM wazuh met Ubuntu Server 24.04 LTS amd64, 1 processor met 4 cores, 8192 MB RAM, een dynamisch groeiende schijf van 60 GB en één adapter op VMnet1. Installeer Ubuntu zonder desktop, hostnaam wazuh, gebruiker ben en OpenSSH server. De officiële kleine all-in-one Wazuh-opstelling adviseert 4 vCPU, 8 GiB RAM en 50 GB opslag \[1\].

## 2 Netwerk en SSH

Gebruik bij de installer Manual IPv4: subnet 10.10.40.0/24, adres 10.10.40.20, gateway en DNS 10.10.40.1. Als dit is overgeslagen, gebruik de tijdelijke ip-opdrachten uit deel 4 met deze managementadressen. Activeer SSH en maak vervolgens Netplan permanent zoals in deel 5.

``` bash
ssh ben@10.10.40.20
```

Deze SSH-opdracht voer je op Windows uit. Management zit op hetzelfde subnet; er is geen extra Windows-route of WAN-portforward nodig.

## 3 Controleer DHCP en vrije schijfruimte

``` bash
sudo netplan get
ip -br addr
ip route
free -h
df -h /
lsblk
sudo vgs
sudo lvs
```

Verwacht slechts 10.10.40.20/24 als IPv4-adres op ens33 en default via 10.10.40.1. In dit lab stond een tweede YAML-bestand nog op dhcp4: true; na uitschakelen, netplan try en een herstart verdween het extra DHCP-adres.

De virtuele schijf was 60 GB, maar / gebruikte aanvankelijk circa 29 GB. Alleen als vgs bevestigt dat ubuntu-vg vrije ruimte heeft en het rootvolume ubuntu-lv heet, voeg je die vrije ruimte toe:

``` bash
sudo lvextend -r -l +100%FREE /dev/ubuntu-vg/ubuntu-lv
df -h /
```

Dit gebruikt alle vrije ruimte in deze volumegroep en vergroot ook het bestandssysteem. In dit lab resulteert dat in circa 57–58 GB voor /. Een herstart is normaal niet nodig.

## 4 Controleer DNS en HTTPS

``` bash
getent ahostsv4 packages.wazuh.com
sudo apt update
sudo apt install -y curl ca-certificates
curl -4 -I --connect-timeout 10 https://packages.wazuh.com
```

Naamresolutie alleen bewijst geen internetverbinding. Bij een timeout controleer je LAN-regels, WAN, DNS Resolver en outbound NAT. Houd pfSense actief tijdens de installatie.

# 7 Wazuh centraal installeren

Voer alle opdrachten op wazuh 10.10.40.20 uit. De installatie volgt de officiële 4.14-quickstart die tijdens deze sessie is gecontroleerd \[1\]. De URL selecteert de 4.14-reeks; registreer na installatie de werkelijke pakketversies.

## 1 Download de installatieassistent

``` bash
mkdir -p ~/wazuh-install
cd ~/wazuh-install
curl -fSsO https://packages.wazuh.com/4.14/wazuh-install.sh
```

## 2 Installeer alle centrale componenten

``` bash
sudo bash ./wazuh-install.sh -a
```

De optie -a installeert de manager, indexer en het dashboard samen, inclusief de benodigde forwardingcomponenten. Houd de SSH-sessie open en wacht op Installation finished. Sluit bij beperkte hostresources attack en server tijdelijk netjes af.

## 3 Open het dashboard

Open op Windows https://10.10.40.20. Gebruik admin met het gegenereerde wachtwoord uit de installatie-uitvoer. Controleer dat je de eigen labserver bezoekt voordat je de waarschuwing voor het eigen certificaat accepteert. Bewaar het wachtwoord privé.

Wachtwoord kwijt? Voer vanuit ~/wazuh-install onderstaande opdracht lokaal uit. Het resultaat bevat geheimen: niet in screenshots, chats of GitHub opnemen.

``` bash
sudo tar -O -xf wazuh-install-files.tar \
wazuh-install-files/wazuh-passwords.txt
```

## 4 Controleer diensten en versies

``` bash
sudo systemctl status wazuh-manager wazuh-indexer \
wazuh-dashboard filebeat --no-pager -l
dpkg-query -W wazuh-manager wazuh-indexer wazuh-dashboard filebeat
```

Verwacht active (running) voor de vier diensten. Bewaar de versies in de projectdocumentatie. Vermijd losse upgrades van centrale componenten; Wazuh adviseert na installatie de eigen repository uit te schakelen om onbedoelde upgrades te voorkomen \[1\]:

``` bash
sudo sed -i 's/^deb /#deb /' /etc/apt/sources.list.d/wazuh.list
sudo apt update
```

## 5 Maak een herstelpunt

Bewaar een snapshot van de werkende VM indien beschikbaar. Zet nooit wazuh-install-files.tar, private SSH-sleutels of wachtwoorden in GitHub. De agent wordt op de testserver geïnstalleerd, niet als tweede centrale stack op dezelfde machine.

# 8 Agent installeren op de testserver

## 1 Laat Wazuh het passende commando genereren

Open het agentoverzicht in het dashboard en kies Deploy new agent. Selecteer Linux, DEB amd64, server address 10.10.40.20, agent name ubuntu-server en groep default. Gebruik een agentversie die compatibel is met de geïnstalleerde manager; neem het gegenereerde commando over.

In deze sessie is onderstaand commando voor agent 4.14.10 gebruikt. Gebruik het bij een heropbouw alleen met de passende manager; pin anders de versie uit het dashboard.

``` bash
wget https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.10-1_amd64.deb
sudo WAZUH_MANAGER='10.10.40.20' \
WAZUH_AGENT_NAME='ubuntu-server' \
dpkg -i ./wazuh-agent_4.14.10-1_amd64.deb
```

## 2 Start en controleer de agent op server

``` bash
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-agent
sudo systemctl status wazuh-agent --no-pager
nc -vz -w 5 10.10.40.20 1515
nc -vz -w 5 10.10.40.20 1514
```

De twee nc-tests moeten slagen. Controleer bij een timeout eerst de volgorde van de SERVERS-regels: de twee Pass-regels moeten boven Block PRIVATE_NETWORKS staan. Het bronadres moet 10.10.30.10 zijn, niet 10.10.20.10.

``` bash
sudo grep 'wazuh-agentd' /var/ossec/logs/ossec.log | tail -n 30
```

Na registratie kan Pending kort verschijnen. Wacht op Active en een Connected to the server-melding. Herinstallatie is niet nodig wanneer alleen firewalltoegang ontbrak.

## 3 Controleer op de Wazuh manager bij problemen

``` bash
sudo systemctl status wazuh-manager --no-pager
sudo ss -lntp | grep -E ':(1514|1515)\b'
sudo tail -n 40 /var/ossec/logs/ossec.log
```

De huidige agent verzamelt onder meer journald, bestandsintegriteit, systeeminventaris en configuratiecontroles. Start geen extra automatische Active Response-playbooks; blokkeringen via de Mini-SOAR moeten later expliciet goedgekeurd worden.

# 9 Eerste SSH detectie valideren

## 1 Genereer enkele authenticatiefouten vanaf attack

Controleer dat de blokkeerlijst het attack-IP niet bevat en dat de SSH-regel actief is. Maak vanaf attack verbinding met het eigen testendpoint en voer drie keer bewust een verkeerd wachtwoord in:

``` bash
ssh -o PubkeyAuthentication=no \
-o PreferredAuthentications=password ben@10.10.30.10
```

## 2 Zoek de alerts in Wazuh

Open Threat Hunting → Events, kies Last 15 minutes en gebruik de query hieronder. Controleer eventuele extra filters wanneer resultaten ontbreken.

``` bash
agent.name:"ubuntu-server" AND rule.groups:"sshd"
```

In deze sessie verschenen drie alerts met sshd: authentication failed., regel 5760 en niveau 5. Open een rij en bekijk de JSON-weergave. Het bron-IP moet het echte attack-IP blijven; gebruik geen NAT tussen de interne labnetwerken.

Bij de tweede opbouw verscheen daarnaast regel 2502, syslog: User missed the password more than one time, met niveau 10.

| **Veld in de oorspronkelijke alert** | **Waargenomen waarde**                     |
|--------------------------------------|--------------------------------------------|
| agent.name / agent.ip                | ubuntu-server / 10.10.30.10                |
| data.srcip / data.dstuser            | 10.10.20.50 / ben                          |
| rule.id / rule.level                 | 5760 / 5                                   |
| location                             | journald                                   |
| full_log                             | Failed password for ben from 10.10.20.50 … |
| manager.name                         | wazuh                                      |

## 3 Interpreteer het resultaat correct

Dit bewijst de keten attack → Ubuntu SSH-log → Wazuh-agent → manager → dashboard. Het zijn losse loginfouten, nog geen bewijs van een gecorreleerde brute-forceaanval. rule.firedtimes is geen betrouwbare teller per bron-IP binnen een gekozen tijdvenster.

De regel bevat ATT&CK-labels T1110.001 en T1021.004. Bewaar die als door Wazuh aangeleverde regelmapping. Deze ene mislukte aanmelding bewijst geen succesvolle laterale beweging. Publieke IP-reputatie is niet van toepassing op 10.10.20.50.

## 4 Als de alerts ontbreken

``` bash
sudo journalctl -u ssh --since "5 minutes ago" --no-pager
sudo tail -n 40 /var/ossec/logs/ossec.log
```

Voer deze controles op server uit. Controleer eerst dat de loginfouten lokaal zichtbaar zijn en dat de agent Active is. Controleer daarna tijdvenster en filters in het dashboard. De geëxporteerde dashboard-JSON bevat de alert onder \_source; het oorspronkelijke alerts.json-formaat heeft die wrapper niet.

# 10 Probleemoplossing en overdracht

| **Probleem**                        | **Controle en aanpak**                                                                                                                                        |
|-------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------|
| SSH vanaf Windows faalt             | Controleer VMnet1 10.10.40.10, VMware Connected, Windows-routes en systemctl status ssh op het endpoint.                                                      |
| Twee IPv4 adressen op ens33         | Bekijk sudo netplan get en alle YAML-bestanden. Schakel achtergebleven DHCP uit; pas toe en controleer na herstart.                                           |
| Download blijft hangen              | DNS-resolutie is niet genoeg. Controleer HTTP/HTTPS-regels, private-netwerkblokkering, gateway en outbound NAT.                                               |
| Agent blijft Pending                | Test TCP 1515 en 1514, controleer de agent- en managerlogs en versies. Wacht kort na registratie.                                                             |
| Wazuh dashboard onbereikbaar        | Controleer op Windows Test-NetConnection 10.10.40.20 -Port 443. Controleer via SSH de vier diensten, RAM, schijf en dashboardlog.                             |
| RCU CPU stall op attack             | Controleer of de VM nog reageert en bekijk hostbelasting. De VM herstelde in deze sessie. Bij herhaling onderzoek CPU/timerproblemen; verhoog RAM niet blind. |
| https://10.10.40.1 geweigerd        | VMware geeft de hostadapter van VMnet1 standaard 10.10.40.1. Zet Windows op 10.10.40.10 zoals in deel 1.2 en controleer met ipconfig.                         |
| Server heeft DNS maar geen web      | Controleer dat de Block-regel op SERVERS als bestemming PRIVATE_NETWORKS heeft en niet \*.                                                                    |
| ssh.service inactive                | Normaal op Ubuntu 24.04 door socket activation. Controleer systemctl status ssh.socket; zet zo nodig aan met sudo systemctl enable --now ssh.                 |
| wazuh-agent.service niet gevonden   | Het installatiecommando uit het dashboard is niet uitgevoerd of mislukt. Controleer dpkg -l \| grep wazuh en voer het commando opnieuw uit.                   |
| Lang codeblok beschadigd na plakken | Kopieer scripts als bestand met scp en installeer ze met sudo install. Plak alleen korte opdrachten.                                                          |

## Gerichte logcontrole op Wazuh

``` bash
sudo journalctl -u wazuh-dashboard -n 50 --no-pager
free -h
df -h /
```

Test-NetConnection is een Windows PowerShell-commando. Gebruik op Ubuntu nc voor TCP-tests. Een timeout op ping naar een gateway bewijst geen defect wanneer daar geen ICMP-regel voor bestaat.

## Werk veilig afsluiten en hervatten

Bewaar de pfSense-configuratie via Diagnostics → Backup & Restore en documenteer wijzigingen en de AI-hulp in GitHub. Bewaar alleen geanonimiseerde voorbeeldalerts en geen wachtwoorden. Sluit Ubuntu netjes af met sudo shutdown -h now. Sluit pfSense als laatste af via het menu. Start bij hervatten eerst pfSense, daarna Wazuh en vervolgens de endpoints.

# 11 Mini-SOAR ontvanger en dashboard

Dit deel voegt de vijfde VM soar toe met de Mini-SOAR: een FastAPI-ontvanger met tokenauthenticatie, validatie, SQLite-opslag, deduplicatie en een dashboard. Alles staat in minisoar-fase1.tar.gz: code, dashboard, testfixtures, unittests, het installatiescript deploy/install-demo.sh en het Wazuh-integratiescript integrations/custom-minisoar.

| **Onderdeel** | **Keuze**                                                                                        |
|---------------|--------------------------------------------------------------------------------------------------|
| VM            | soar • Ubuntu Server 24.04 LTS • eerst NAT, daarna VMnet1 met 10.10.40.30/24                     |
| Dienst        | FastAPI met Uvicorn als systemd-dienst minisoar op TCP 8000                                      |
| Opslag        | SQLite in /var/lib/minisoar/minisoar.db                                                          |
| Geheimen      | /etc/minisoar/minisoar.env • eigenaar root, groep minisoar, rechten 640                          |
| Herkomst      | Wazuh-token → wazuh • fixture-token → fixture (label TEST) • admin-token voor dashboard en lezen |
| Deduplicatie  | Zelfde Wazuh alert-id één keer. Zelfde agent, regel en bron-IP binnen 10 minuten: dezelfde case. |

De herkomst volgt uit het gebruikte token, niet uit de inhoud van de alert. Echte alerts en testfixtures komen nooit in dezelfde case. Logregels worden op het dashboard altijd als tekst getoond, nooit als HTML.

## 1 Maak de VM op NAT

Maak een VM soar met Ubuntu Server 24.04 LTS, 1 processor met 2 cores, 2048 MB RAM, 20 GB schijf en één adapter op NAT. Installeer zonder desktop met hostnaam soar, je eigen gebruiker, OpenSSH server en automatische IPv4 (DHCP). Met NAT is de installatie onafhankelijk van pfSense; de VM verhuist in stap 4 naar het lab.

## 2 Installeer met het script

Zoek het adres in de VM met hostname -I. Kopieer het archief vanuit Windows PowerShell en meld je aan:

``` powershell
scp $HOME\Downloads\minisoar-fase1.tar.gz timo@<IP-van-soar>:~/
ssh timo@<IP-van-soar>
```

Op soar:

``` bash
tar -xzf minisoar-fase1.tar.gz
cd minisoar-fase1
sudo bash deploy/install-demo.sh
```

Het script installeert python3-venv, sqlite3, jq en curl, maakt de systeemgebruiker minisoar, installeert FastAPI en Uvicorn in /opt/minisoar/venv, maakt drie tokens, start de dienst minisoar en laadt vier testfixtures. Op het einde toont het de dashboard-URL en het admin-token. Opnieuw uitvoeren is veilig: bestaande tokens en gegevens blijven behouden.

## 3 Bekijk het dashboard

Open http://\<IP-van-soar\>:8000/ en meld je aan met het admin-token. Verwacht twee testcases met label TEST, regel 5760 en bron-IP 10.10.20.50; case 1 bevat drie alerts door de deduplicatie.

| **Adres**                      | **Inhoud**                                                                  | **Token**            |
|--------------------------------|-----------------------------------------------------------------------------|----------------------|
| /                              | Dashboard: kerncijfers, alerts in de tijd, cases met detail, recente alerts | admin (in de pagina) |
| /docs                          | API-documentatie (Swagger)                                                  | –                    |
| POST /api/v1/alerts            | Alert ontvangen                                                             | Wazuh of fixture     |
| GET /api/v1/cases, /cases/{id} | Cases en casedetail                                                         | admin                |
| GET /api/v1/alerts             | Recente alerts                                                              | admin                |

## 4 Verhuis soar naar VMnet1

Schrijf de nieuwe configuratie via SSH, zodat plakken werkt. Pas ze nog niet toe.

``` yaml
sudo cp /etc/netplan/50-cloud-init.yaml ~/50-cloud-init.yaml.bak
sudo tee /etc/netplan/50-cloud-init.yaml > /dev/null <<'EOF'
network:
version: 2
renderer: networkd
ethernets:
ens33:
dhcp4: false
addresses:
- 10.10.40.30/24
routes:
- to: default
via: 10.10.40.1
nameservers:
addresses:
- 10.10.40.1
EOF
sudo chmod 600 /etc/netplan/50-cloud-init.yaml
sudo netplan get
sudo shutdown -h now
```

Zet in VMware de netwerkadapter van soar op Custom: VMnet1 en start de VM. Verwacht in de console 10.10.40.30/24 op ens33 en default via 10.10.40.1. Meld je daarna aan met ssh timo@10.10.40.30.

## 5 Host-firewall op soar

``` bash
sudo ufw allow from 10.10.40.10 to any port 22 proto tcp
sudo ufw allow from 10.10.40.20 to any port 8000 proto tcp
sudo ufw allow from 10.10.40.10 to any port 8000 proto tcp
sudo ufw default deny incoming
sudo ufw enable
sudo ufw status numbered
```

## 6 Verwijder de testgegevens

Gebruik altijd sudo -u minisoar: sqlite3 als root kan bestanden aanmaken waarin de dienst niet meer kan schrijven.

``` bash
sudo -u minisoar sqlite3 /var/lib/minisoar/minisoar.db \
"DELETE FROM alerts WHERE origin='fixture'; DELETE FROM cases WHERE origin='fixture';"
```

## 7 Controleer

| **Vanaf** | **Test**                          | **Verwachting**                        |
|-----------|-----------------------------------|----------------------------------------|
| Windows   | browser: http://10.10.40.30:8000/ | Dashboard, na aanmelden Nog geen cases |
| wazuh     | nc -vz -w 5 10.10.40.30 8000      | succeeded                              |
| server    | nc -vz -w 5 10.10.40.30 8000      | timeout door Block PRIVATE_NETWORKS    |

Het admin-token vind je met sudo grep ADMIN /etc/minisoar/minisoar.env. De negatieve test vanaf server toont dat een endpoint de Mini-SOAR niet kan bereiken.

## 8 Afsluiten en hervatten

Start in deze volgorde: pfSense, wazuh, soar, server en attack. Sluit omgekeerd af met sudo shutdown -h now en pfSense als laatste. Met 16 GB RAM draaien alle vijf VM's tegelijk als attack op 1024 MB staat.

# 12 Wazuh-alerts naar de Mini-SOAR (fase 2)

De Wazuh Integrator roept voor elke alert die door het filter komt het script custom-minisoar aan. Het script stuurt de volledige alert als JSON met het Wazuh-token naar de Mini-SOAR en schrijft het resultaat in /var/ossec/logs/integrations.log. Het gebruikt alleen de Python-standaardbibliotheek en logt het token nooit.

## 1 Haal het Wazuh-token op

Op soar. Kopieer de uitvoer; het is een geheim.

``` bash
sudo sed -n 's/^MINISOAR_WAZUH_TOKEN=//p' /etc/minisoar/minisoar.env
```

## 2 Plaats het script op wazuh

Kopieer het script als bestand vanuit Windows PowerShell. Lange codeblokken plakken kan het bestand beschadigen.

``` powershell
scp $HOME\Downloads\custom-minisoar timo@10.10.40.20:~/
```

Op wazuh:

``` bash
sed -i 's/\r$//' ~/custom-minisoar
sudo install -o root -g wazuh -m 750 ~/custom-minisoar /var/ossec/integrations/custom-minisoar
sudo ls -l /var/ossec/integrations/custom-minisoar
rm ~/custom-minisoar
```

Verwacht -rwxr-x--- root wazuh. De naam moet met custom- beginnen en gelijk zijn aan de naam in ossec.conf.

## 3 Test met een echte alert

Zet het token in een variabele; read -rs toont niets en houdt het buiten de geschiedenis. Verwacht 64 tekens.

``` bash
read -rs WTOKEN
echo ${#WTOKEN}
```

Haal de laatste alert met regel 5760 uit het alertlog en stuur ze als gebruiker wazuh door:

``` bash
sudo python3 - <<'EOF'
import json
last = None
for line in open('/var/ossec/logs/alerts/alerts.json'):
try:
a = json.loads(line)
except ValueError:
continue
if a.get('rule', {}).get('id') == '5760':
last = a
json.dump(last, open('/tmp/minisoar-test.json', 'w'))
print(last['id'], last['timestamp'])
EOF
sudo chmod 644 /tmp/minisoar-test.json
sudo -u wazuh /var/ossec/integrations/custom-minisoar /tmp/minisoar-test.json \
"$WTOKEN" http://10.10.40.30:8000/api/v1/alerts
sudo tail -n 3 /var/ossec/logs/integrations.log
sudo rm /tmp/minisoar-test.json
```

Verwacht HTTP 201 met origin wazuh in het log en een case met herkomst Wazuh op het dashboard.

## 4 Activeer de integratie

``` xml
sudo cp /var/ossec/etc/ossec.conf ~/ossec.conf.bak
sudo tee -a /var/ossec/etc/ossec.conf > /dev/null <<EOF

<ossec_config>
<integration>
<name>custom-minisoar</name>
<hook_url>http://10.10.40.30:8000/api/v1/alerts</hook_url>
<api_key>$WTOKEN</api_key>
<group>sshd</group>
<level>5</level>
<alert_format>json</alert_format>
</integration>
</ossec_config>
EOF
sudo systemctl restart wazuh-manager
sudo /var/ossec/bin/wazuh-control status | grep integratord
sudo grep integratord /var/ossec/logs/ossec.log | tail -n 5
```

Verwacht wazuh-integratord is running en Enabling integration for: 'custom-minisoar'. Alleen alerts uit groep sshd met niveau 5 of hoger gaan naar de Mini-SOAR; geslaagde aanmeldingen met niveau 3 niet. Regel 2502 zit in een andere groep en valt nu buiten het filter.

## 5 Eindtest

Herhaal deel 9 vanaf attack met drie verkeerde wachtwoorden. Controleer daarna op wazuh:

``` bash
sudo tail -n 5 /var/ossec/logs/integrations.log
```

Verwacht drie regels met HTTP 201. Op het dashboard verschijnt één case met herkomst Wazuh, regel 5760, agent ubuntu-server, bron-IP 10.10.20.50 en drie alerts. Dit resultaat is op 22 november 2026 waargenomen; daarmee is de keten attack → server → Wazuh → Mini-SOAR aangetoond.

## 6 Geheimen en herstelpunt

Het Wazuh-token staat nu ook in /var/ossec/etc/ossec.conf, leesbaar voor root en groep wazuh. Zet ossec.conf, minisoar.env en wazuh-install-files.tar nooit in GitHub. Neem daarna een snapshot van alle VM's.

## 7 Problemen oplossen

| **Probleem**                    | **Controle en aanpak**                                                                                                |
|---------------------------------|-----------------------------------------------------------------------------------------------------------------------|
| Geen regels in integrations.log | Controleer wazuh-integratord is running, de naam in ossec.conf, het filter group en level, en herstart wazuh-manager. |
| HTTP 401 in het log             | api_key in ossec.conf is niet gelijk aan MINISOAR_WAZUH_TOKEN op soar.                                                |
| Mini-SOAR niet bereikbaar       | Controleer op soar sudo systemctl status minisoar en dat ufw TCP 8000 van 10.10.40.20 toelaat.                        |
| HTTP 422 in het log             | Het antwoord noemt het afgewezen veld; de dienstlog op soar toont Afgewezen alert.                                    |

# 13 Risicoscore en CTI (fase 3)

Elke case krijgt een risicoscore van 0 tot 100. De score is een optelsom van zes onderdelen, en het dashboard toont per case hoe de score is opgebouwd. Voor publieke bron-IP's vraagt de Mini-SOAR de reputatie op bij AbuseIPDB. Privé-adressen en testfixtures worden nooit naar buiten gestuurd.

| **Onderdeel** | **Max** | **Waarop gebaseerd**                                                            |
|---------------|---------|---------------------------------------------------------------------------------|
| Ernst         | 40      | Hoogste Wazuh-niveau in de case, niveau × 2,5                                   |
| Volume        | 30      | Aantal alerts: 2 → 5, 3 → 10, 5 → 20, 10 of meer → 30                           |
| Doelaccount   | 10      | root, admin of administrator als doelgebruiker                                  |
| Asset         | 10      | Belang van de machine: laag 0, midden 5, hoog 10; ubuntu-server staat op midden |
| Correlatie    | 10      | Andere regel van hetzelfde bron-IP op dezelfde machine binnen 60 minuten        |
| CTI           | 20      | AbuseIPDB-score × 0,2, alleen voor publieke IP-adressen                         |

Het totaal is maximaal 100. Laag is onder 30, middel 30 tot 59 en hoog 60 of meer. Hoog wordt in fase 4 kandidaat voor een tijdelijke blokkering, altijd pas na goedkeuring. De gewichten staan in /etc/minisoar/risk.json; na een wijziging herstart je de dienst, waarna alle open cases opnieuw gescoord worden.

| **Scenario**                                              | **Score** | **Niveau** |
|-----------------------------------------------------------|-----------|------------|
| Drie foute wachtwoorden voor een gewone gebruiker         | 28        | laag       |
| Dezelfde case samen met regel 2502 van hetzelfde bron-IP  | 38        | middel     |
| Regel 2502 zelf, met correlatie                           | 40        | middel     |
| Tien of meer foute wachtwoorden voor root, met correlatie | 68        | hoog       |

## 1 Maak een AbuseIPDB-sleutel

Maak een gratis account op abuseipdb.com en bevestig je e-mailadres. Maak in je account bij API een sleutel aan met Create Key. De sleutel is een geheim: niet in chats, screenshots of GitHub.

## 2 Werk soar bij

Kopieer het nieuwe archief vanuit Windows PowerShell en voer het updatescript uit op soar:

``` powershell
scp $HOME\Downloads\minisoar-fase3.tar.gz timo@10.10.40.30:~/
ssh timo@10.10.40.30
tar -xzf minisoar-fase3.tar.gz
cd minisoar-fase3
sudo bash deploy/update.sh
```

Het script maakt eerst een back-up van de database in /var/lib/minisoar, vervangt de code, zet risk.json klaar en vraagt de AbuseIPDB-sleutel. De invoer is onzichtbaar; alleen Enter slaat CTI over. Tokens en gegevens blijven behouden en de database wordt automatisch bijgewerkt naar schemaversie 2. Verwacht op het einde: Mini-SOAR gestart … CTI=AbuseIPDB.

## 3 Test de AbuseIPDB-koppeling

``` bash
ADM=$(sudo sed -n 's/^MINISOAR_ADMIN_TOKEN=//p' /etc/minisoar/minisoar.env)
curl -s -H "Authorization: Bearer $ADM" \
http://127.0.0.1:8000/api/v1/cti/118.25.6.39 | jq
curl -s -H "Authorization: Bearer $ADM" \
http://127.0.0.1:8000/api/v1/cti/10.10.20.50 | jq
```

Verwacht voor 118.25.6.39, het voorbeeld uit de AbuseIPDB-documentatie, status ok en een abuse_score. Voor 10.10.20.50 verwacht je Niet van toepassing. Waargenomen op 23 november 2026: status ok, abuse_score 0, 2 meldingen, land CN, Tencent Cloud. Een reputatiescore verandert in de tijd. Het lab gebruikt alleen privé-adressen, dus deze test is het bewijs dat de koppeling werkt.

## 4 Stuur ook regel 2502 door

Regel 2502 zit niet in de groep sshd. Hij krijgt daarom een eigen tweede integratieblok, met dezelfde naam en hetzelfde token. Op wazuh:

``` xml
read -rs WTOKEN
echo ${#WTOKEN}
sudo cp /var/ossec/etc/ossec.conf ~/ossec.conf.bak2
sudo tee -a /var/ossec/etc/ossec.conf > /dev/null <<EOF

<ossec_config>
<integration>
<name>custom-minisoar</name>
<hook_url>http://10.10.40.30:8000/api/v1/alerts</hook_url>
<api_key>$WTOKEN</api_key>
<rule_id>2502</rule_id>
<alert_format>json</alert_format>
</integration>
</ossec_config>
EOF
sudo systemctl restart wazuh-manager
sudo grep integratord /var/ossec/logs/ossec.log | tail -n 5
```

Verwacht 64 tekens bij echo en twee keer Enabling integration for: 'custom-minisoar'.

## 5 Eindtest

Herhaal deel 9 vanaf attack met drie verkeerde wachtwoorden en controleer op wazuh:

``` bash
sudo tail -n 6 /var/ossec/logs/integrations.log
```

Waargenomen op 23 november 2026: drie keer rule=5760 en één keer rule=2502, allemaal met HTTP 201. De score van de 5760-case steeg per poging van 18 naar 23 en 28. Toen regel 2502 binnenkwam, werd die case 38 en kreeg de 2502-case 40, beide middel, met bron-IP 10.10.20.50. Bestaande cases kregen bij het opstarten automatisch een score.

Een mislukte SSH-aanmelding op de Wazuh-VM zelf, bijvoorbeeld een typfout vanaf Windows, verschijnt als case met agent wazuh en bron-IP 10.10.40.10. Wazuh bewaakt ook zichzelf; dat is geen fout.

## 6 Problemen oplossen

| **Probleem**                    | **Controle en aanpak**                                                                                                                                            |
|---------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Score blijft leeg               | Herstart minisoar en kijk in de log naar … open cases gescoord. Controleer de JSON-syntax van /etc/minisoar/risk.json.                                            |
| CTI niet geconfigureerd         | MINISOAR_ABUSEIPDB_KEY ontbreekt in minisoar.env. Voer update.sh opnieuw uit en plak de sleutel.                                                                  |
| CTI geeft error of rate_limited | Controleer internet vanaf soar met curl -I https://api.abuseipdb.com en je sleutel. Bij rate_limited is de daglimiet bereikt; de cache bewaart resultaten 24 uur. |
| Geen correlatie met 2502        | Controleer dat beide cases hetzelfde bron-IP en dezelfde agent hebben en binnen 60 minuten vallen.                                                                |

# 14 Goedgekeurde tijdelijke blokkering (fase 4)

Bij een case met hoog risico stelt de Mini-SOAR automatisch een blokkering voor; bij middel maakt de analist zelf een voorstel vanuit het casedetail. Na goedkeuring met een tweede bevestigingsklik zet de Mini-SOAR het bron-IP via SSH en pfctl 15 minuten in de pf-tabel SOAR_BLOCKLIST en breekt het de lopende verbindingen van dat IP af. Na 15 minuten, of bij Nu opheffen, verdwijnt het IP weer. Elke stap komt in de audittrail van de actie.

| **Veiligheidsmaatregel**                                          | **Waar afgedwongen**                   |
|-------------------------------------------------------------------|----------------------------------------|
| Alleen 10.10.20.2 tot 10.10.20.254 (ATTACK, niet pfSense)         | Mini-SOAR én soar-blocklist op pfSense |
| Nooit management, pfSense-interfaces of testfixtures              | Mini-SOAR                              |
| Altijd goedkeuring met dubbele bevestiging                        | Dashboard en API                       |
| Sleutel voert alleen soar-blocklist uit, alleen vanaf 10.10.40.30 | Opties bij de sleutel in pfSense       |
| SSH op pfSense alleen met publieke sleutels                       | pfSense Admin Access                   |
| Per IP hoogstens één open actie; elke stap gelogd                 | SQLite op soar                         |

## 1 Zet SSH aan op pfSense

Ga naar System \> Advanced \> Admin Access. Vink bij Secure Shell Enable Secure Shell aan, zet SSHd Key Only op Public Key Only en klik Save. De standaard LAN-regel laat soar toe op TCP 22.

## 2 Plaats soar-blocklist op pfSense

Open het bestand soar-blocklist op Windows in Kladblok en kopieer de inhoud. Plak die in pfSense via Diagnostics \> Edit File met pad /usr/local/sbin/soar-blocklist en klik Save. Voer daarna in Diagnostics \> Command Prompt uit:

``` bash
sed -i '' 's/\r$//' /usr/local/sbin/soar-blocklist && \
chmod 755 /usr/local/sbin/soar-blocklist && \
SSH_ORIGINAL_COMMAND=list /usr/local/sbin/soar-blocklist
```

Verwacht OK list, eventueel met 192.0.2.1 erboven. Het script aanvaardt alleen add \<ip\>, del \<ip\> en list; al het andere geeft ERROR.

## 3 Werk soar bij

``` powershell
scp $HOME\Downloads\minisoar-fase4.tar.gz timo@10.10.40.30:~/
ssh timo@10.10.40.30
tar -xzf minisoar-fase4.tar.gz && cd minisoar-fase4
sudo bash deploy/update.sh
```

minisoar-fase4.tar.gz bevat ook alles van fase 1 tot 3. De database wordt bijgewerkt naar schemaversie 3 met de tabellen voor acties en audit.

## 4 Koppel de sleutel

``` bash
sudo bash deploy/setup-response.sh
```

Het script maakt een sleutel voor de dienstgebruiker minisoar, haalt de hostsleutel van pfSense op en toont één lange regel die begint met command="/usr/local/sbin/soar-blocklist". Plak die volledige regel in pfSense bij System \> User Manager \> admin \> Authorized SSH Keys, klik Save en druk op soar op Enter. Verwacht drie keer OK: list, andere opdrachten geweigerd en management-adres geweigerd. Mislukt een controle, dan schakelt het script de koppeling zelf weer uit.

De regel bevat alleen de publieke sleutel. De geheime sleutel blijft in /etc/minisoar/pfsense_ed25519 op soar.

## 5 Eindtest

Herhaal deel 9 vanaf attack. Open de nieuwe case met risico middel op het dashboard, kies Blokkering van 10.10.20.50 voorstellen en klik bij Responsacties op Goedkeuren en daarna Bevestig. Test vanaf attack:

``` bash
ping -c 3 10.10.30.10
nc -vz -w 5 10.10.30.10 22
```

Waargenomen op 23 november 2026: tijdens de blokkering 100% packet loss voor ping en een timeout op poort 22. Na Nu opheffen werkte alles meteen weer. Een blokkering die niet werd aangeraakt, kreeg na 15 minuten automatisch de status Verlopen en het verkeer werkte opnieuw. Tijdens een blokkering staat het IP in pfSense bij Diagnostics \> Tables \> SOAR_BLOCKLIST.

## 6 Beperkingen

Het IP staat alleen in de actieve pf-tabel, niet in de pfSense-configuratie. Herlaadt pfSense zijn regels, dan zet de Mini-SOAR het IP binnen 30 seconden terug. soar-blocklist staat buiten de configuratie van pfSense: na een herinstallatie moet stap 2 opnieuw. Alle goedkeuringen gebeuren met hetzelfde admin-token en worden gelogd als analist, zonder onderscheid tussen personen.

## 7 Problemen oplossen

| **Probleem**                                | **Controle en aanpak**                                                                                                         |
|---------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------|
| setup-response: list werkt niet             | Controleer SSH op pfSense, of de volledige regel bij admin is opgeslagen, en voer stap 2 opnieuw uit (rechten en regeleinden). |
| setup-response meldt GEVAAR                 | Verwijder de sleutel meteen bij admin in pfSense. De koppeling is al uitgeschakeld.                                            |
| Goedkeuren geeft niet geconfigureerd        | /etc/minisoar/pfsense_known_hosts ontbreekt; voer setup-response.sh opnieuw uit.                                               |
| Goedkeuren geeft pfSense niet bereikbaar    | Test op soar nc -vz 10.10.40.1 22 en controleer SSH in pfSense.                                                                |
| IP staat in de tabel maar verkeer gaat door | De Block-regel met SOAR_BLOCKLIST moet bovenaan op ATTACK staan (deel 3.2).                                                    |

## Geplande vervolgstap

Fase 1 tot 4 van de Mini-SOAR staan in deel 11 tot 14 en zijn in het lab getest. Mogelijke uitbreidingen: aparte accounts per analist voor goedkeuringen, een melding bij een nieuw voorstel, en soar-blocklist zo plaatsen dat het een herinstallatie van pfSense overleeft. Publieke CTI en testfixtures blijven aantoonbaar gescheiden.

## Bronnen voor installatie en configuratie

\[1\] Wazuh Quickstart: https://documentation.wazuh.com/current/quickstart.html  
\[2\] Wazuh agent enrollment: https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/requirements.html  
\[3\] pfSense console: https://docs.netgate.com/pfsense/en/latest/config/console-menu.html  
\[4\] pfSense regels: https://docs.netgate.com/pfsense/en/latest/firewall/rule-methodology.html  
\[5\] Netplan: https://netplan.readthedocs.io/en/latest/netplan-yaml/  
\[6\] Netgate Installer: https://docs.netgate.com/pfsense/en/latest/install/install-walkthrough.html  
\[7\] Wazuh integration: https://documentation.wazuh.com/4.14/user-manual/reference/ossec-conf/integration.html  
\[8\] AbuseIPDB APIv2: https://docs.abuseipdb.com/
