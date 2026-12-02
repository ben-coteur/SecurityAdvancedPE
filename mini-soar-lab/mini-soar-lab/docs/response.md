# Respons: goedgekeurde, tijdelijke blokkering

De Mini-SOAR blokkeert **nooit zonder menselijke goedkeuring**. Na goedkeuring zet ze het bron-IP 15 minuten in de pf-tabel `SOAR_BLOCKLIST` op pfSense, breekt ze de lopende verbindingen van dat IP af, en haalt ze het IP daarna zelf weer weg.

Code: `minisoar/app/response.py`; op pfSense: `minisoar/deploy/pfsense/soar-blocklist`.

## Levenscyclus van een actie

```mermaid
stateDiagram-v2
    [*] --> voorgesteld: risico hoog (systeem)<br/>of middel/hoog (analist)
    voorgesteld --> geweigerd: Weigeren
    voorgesteld --> bezig: Goedkeuren + Bevestig
    bezig --> actief: pfSense meldt OK
    bezig --> mislukt: pfSense onbereikbaar of weigert
    actief --> verlopen: 15 minuten voorbij
    actief --> opgeheven: Nu opheffen
    geweigerd --> [*]
    mislukt --> [*]
    verlopen --> [*]
    opgeheven --> [*]
```

## Veiligheidsmaatregelen

| Maatregel | Waar afgedwongen |
|---|---|
| Altijd goedkeuring; *Goedkeuren* vraagt een tweede klik (*Bevestig: blokkeer …*) | API en dashboard |
| Alleen IP's in `10.10.20.0/24` (ATTACK), zonder netwerk-, broadcast- en gateway-adres | Mini-SOAR (`is_blockable`) **én** `soar-blocklist` op pfSense (alleen `10.10.20.2`–`.254`) |
| Uitzonderingen, nooit blokkeerbaar: `10.10.40.0/24` (management), `10.10.20.1`, `10.10.30.1` (pfSense) | Mini-SOAR (`protected`) en pfSense-script |
| Alleen echte Wazuh-cases; testfixtures nooit | Mini-SOAR |
| Voorstel automatisch alleen bij *hoog*; handmatig bij *middel* of *hoog*, nooit bij *laag* | Mini-SOAR |
| Per IP hoogstens één open actie | unieke index in SQLite |
| Twee keer goedkeuren gaat niet: alleen een actie met status *voorgesteld* kan naar *bezig* | atomaire `UPDATE … WHERE status='voorgesteld'` |
| Vaste duur (15 min, instelbaar 1–1440 via `MINISOAR_BLOCK_MINUTES`) en automatische opheffing | achtergrondtaak, elke 30 s |
| De SSH-sleutel kan alleen `soar-blocklist` uitvoeren, alleen vanaf 10.10.40.30, zonder pty en zonder forwarding | opties bij de sleutel in pfSense (User Manager) |
| SSH op pfSense alleen met publieke sleutels | pfSense Admin Access |
| De hostsleutel van pfSense wordt gecontroleerd (`StrictHostKeyChecking=yes`) | `SSHBlocker` en `setup-response.sh` |

## Het pfSense-script `soar-blocklist`

Het script draait als *forced command*: de opdracht die soar vraagt, staat alleen in `SSH_ORIGINAL_COMMAND` en wordt streng gecontroleerd.

| Opdracht | Effect |
|---|---|
| `add <ip>` | `pfctl -t SOAR_BLOCKLIST -T add <ip>` en `pfctl -k <ip>` (bestaande states afbreken) |
| `del <ip>` | `pfctl -t SOAR_BLOCKLIST -T delete <ip>` |
| `list` | inhoud van de tabel |
| al het andere | `ERROR …`, exitcode 2, niets uitgevoerd |

Getest met een nagebootste `pfctl` op onder meer `id`, `add 10.10.40.10`, `add 10.10.20.1`, `add 10.10.20.5;id`, `add $(id)`, `add *` en te veel argumenten: alle geweigerd. `setup-response.sh` controleert na de installatie dat `id` en een management-adres geweigerd worden. Anders schakelt het de koppeling meteen weer uit.

## Logging

| Wat | Waar |
|---|---|
| Elke stap van een actie (voorgesteld, goedgekeurd, actief, verlopen, opgeheven, geweigerd, mislukt, hersteld, fout), met tijdstip en detail | tabel `action_events`, zichtbaar per actie onder *Responsacties* |
| Dienstlog (voorstellen, blokkeringen, fouten) | `journalctl -u minisoar` |
| Elke `add`/`del` op pfSense | syslog van pfSense met de tag `soar-blocklist` |
| Geblokkeerde pakketten | firewalllog van pfSense, regel *SOAR blokkade* (logging aan, deel 3.2) |

## Foutafhandeling

| Situatie | Gedrag |
|---|---|
| pfSense onbereikbaar bij goedkeuring | actie → *mislukt* met de foutmelding; daarna kan een nieuw voorstel |
| pfSense herlaadt zijn regels (de pf-tabel is weer leeg) | binnen 30 s voegt de Mini-SOAR het IP opnieuw toe (event *hersteld*) |
| Opheffen bij de vervaltijd mislukt | actie blijft *actief*, nieuwe poging na 30 s (event *fout*) |
| Koppeling niet ingesteld (geen sleutel of known_hosts) | voorstellen kan nog; goedkeuren geeft HTTP 503 |

## Waargenomen in het lab (23/11/2026)

- Na goedkeuring: ping van attack naar server 100% packet loss, en `nc -vz 10.10.30.10 22` een time-out.
- Na *Nu opheffen* werkte het verkeer meteen weer.
- Een blokkering die niet werd aangeraakt, kreeg na 15 minuten de status *Verlopen*, en het verkeer werkte weer.

## Beperkingen

- Het IP staat alleen in de actieve pf-tabel en niet in de pfSense-configuratie. Bij een herstart van pfSense is het weg; de Mini-SOAR zet het terug zolang de actie actief is.
- `soar-blocklist` staat buiten de pfSense-configuratie: na een herinstallatie van pfSense moet het script opnieuw geplaatst worden.
- Alle goedkeuringen gebeuren met hetzelfde admin-token en worden gelogd als "analist", zonder onderscheid tussen personen.
