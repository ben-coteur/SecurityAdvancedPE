# Incident response playbook: verdachte SSH-aanmeldingen

Dit playbook beschrijft wat de analist doet met een case in de Mini-SOAR: wanneer hij een blokkering goedkeurt, wanneer hij weigert, en wanneer hij verder onderzoekt. Het hoort bij de scenario's in [scenarios.md](scenarios.md) en de respons in [response.md](response.md).

## 1. Toepassingsgebied

| | |
|---|---|
| **Triggers** | een case met risico **middel** of **hoog** in de Mini-SOAR; een **automatisch voorstel** (*door systeem*) bij hoog risico |
| **Regels** | 5760 (mislukte aanmelding), 5710 (onbestaande gebruiker), 2502 (meerdere mislukte pogingen), 5763 (brute force) |
| **Rollen** | **analist**: beoordeelt en beslist, met het admin-token in het dashboard. **Beheerder**: pfSense, Wazuh, de VM's; wordt erbij gehaald bij escalatie. |
| **Doel** | een aanval vanaf het ATTACK-netwerk snel en tijdelijk stoppen, zonder legitieme gebruikers of het beheer te treffen |

Richttijden: een **hoog** risico of automatisch voorstel binnen **15 minuten** beoordelen. Een **middel** risico binnen het uur.

## 2. Verloop

```mermaid
flowchart TD
    start(["Case middel of hoog,<br/>of automatisch voorstel"]) --> src{"Bron-IP in<br/>10.10.20.0/24 (ATTACK)?"}
    src -- "nee: management of beschermd" --> fp["Geen blokkering mogelijk.<br/>Nagaan wie het was (stap 3.1)"]
    src -- ja --> log["Ruwe logregels en<br/>risicotabel lezen (stap 3.2)"]
    log --> success{"Geslaagde aanmelding<br/>vanaf dat IP?"}
    success -- ja --> esc["ESCALEREN (stap 5):<br/>mogelijke compromittering"]
    success -- nee --> pattern{"Patroon van een aanval?<br/>herhaling, root, meerdere regels"}
    pattern -- ja --> approve["Goedkeuren + Bevestig"]
    pattern -- nee --> reject["Weigeren, reden noteren"]
    pattern -- "twijfel" --> watch["Niet goedkeuren, case opvolgen;<br/>bij nieuwe alerts opnieuw beoordelen"]
    approve --> verify["Blokkering controleren (stap 4)"]
    verify --> after["Na 15 min vervalt de blokkering.<br/>Opnieuw aanvallen geeft een nieuwe case"]
```

## 3. Beoordelen

### 3.1 Waar komt het verkeer vandaan?

| Bron-IP | Betekenis | Wat te doen |
|---|---|---|
| 10.10.20.2–.254 (ATTACK) | het aanvalsnetwerk | verder met 3.2 |
| 10.10.40.0/24 (management) | een beheerder, of een aanvaller die al op het management-netwerk zit | **geen blokkering mogelijk** (beschermd adres). Vraag na wie er aanmeldde. Is het niemand van het team, dan meteen escaleren. |
| ander privé-IP | komt in dit lab niet voor | escaleren: onverwachte route |
| publiek IP | komt in dit lab niet voor (geen blootstelling aan internet) | CTI bekijken; niet blokkeerbaar in deze opstelling |

### 3.2 Wat zeggen de gegevens?

Kijk in het casedetail naar deze punten, in deze volgorde:

1. **Ruwe logregels** (Alerts in deze case): welke gebruikersnaam, hoeveel pogingen, over hoeveel tijd, en welke poort. Klopt het bron-IP in de tekst met het veld *Bron-IP*?
2. **Doelaccount**: `root` of een ander bevoorrecht account weegt zwaarder. Veel verschillende, onbestaande namen (regel 5710) wijzen op het raden van gebruikersnamen.
3. **Correlatie**: zijn er andere cases van hetzelfde IP (2502, 5763, 5710)? Dan is het geen losse vergissing.
4. **Geslaagde aanmelding**: zoek in het Wazuh-dashboard naar een geslaagde SSH-aanmelding vanaf hetzelfde IP (`rule.groups: authentication_success` en `data.srcip`). Geslaagde aanmeldingen hebben niveau 3 en worden niet naar de Mini-SOAR gestuurd ([wazuh-naar-minisoar.md](wazuh-naar-minisoar.md)). De analist moet dit dus zelf nagaan.
5. **CTI** (alleen bij een publiek IP): hoe hoog is de AbuseIPDB-score, en op hoeveel meldingen steunt ze? Een hoge score is **nooit genoeg** om te blokkeren ([cti.md](cti.md)).

### 3.3 Beslissen

| Beslissing | Wanneer | Voorbeeld |
|---|---|---|
| **Goedkeuren** | Bron in ATTACK, geen geslaagde aanmelding, en minstens één van deze punten: herhaling (5 of meer pogingen), een bevoorrecht doelaccount, of meerdere regels van hetzelfde IP | S2: 11 pogingen op root, met 5763 en 2502 |
| **Weigeren** | Het gedrag is verklaarbaar en legitiem, bv. een geplande test of een bekende gebruiker die zijn wachtwoord vergat. Of de case is te oud en het IP is niet meer actief. Noteer de reden in het verslag van het incident. | een teamlid dat vanaf attack een test voorbereidt |
| **Verder onderzoeken** | twijfel: weinig pogingen, geen bevoorrecht account, geen correlatie. Niet goedkeuren; de case blijft open, en bij nieuwe alerts wordt de score automatisch herberekend. | S7 met 2–3 onbestaande gebruikers |
| **Escaleren** | een geslaagde aanmelding na mislukte pogingen, een aanval vanaf het management-netwerk, of een herhaling direct nadat een blokkering verviel | zie stap 5 |

Het automatische voorstel bij hoog risico is een **voorstel**, geen beslissing. De analist doorloopt dezelfde stappen.

## 4. Na de goedkeuring

1. Controleer in het dashboard dat de actie **Actief** is. Bij **Mislukt**: lees de fout in de audittrail (▶), los de oorzaak op (bv. pfSense onbereikbaar), en stel opnieuw voor.
2. Controleer in pfSense, **Diagnostics → Tables → SOAR_BLOCKLIST**, dat het IP erin staat.
3. Optioneel: vanaf attack `ping 10.10.30.10` (100% packet loss) en `nc -vz 10.10.30.10 22` (time-out).
4. Na 15 minuten vervalt de blokkering vanzelf (*Verlopen*). **Nu opheffen** is er voor een vergissing, of wanneer de oorzaak weggenomen is.
5. Begint dezelfde bron opnieuw, dan ontstaat een nieuwe case met een nieuw voorstel. Gebeurt dat meer dan twee keer, escaleer dan: een permanente blokkering is een beslissing voor de beheerder, buiten de Mini-SOAR.

## 5. Escalatie

| Situatie | Actie (beheerder) |
|---|---|
| **Geslaagde aanmelding** na mislukte pogingen | de server als gecompromitteerd beschouwen: in pfSense het verkeer van en naar SERVERS beperken, sessies op de server bekijken (`who`, `last`, `journalctl -u ssh`), wachtwoorden wijzigen, terug naar een VMware-snapshot indien nodig |
| **Aanval vanaf het management-netwerk** | de host opsporen (10.10.40.x); de tokens vernieuwen (`openssl rand -hex 32` in `minisoar.env` en `ossec.conf`, daarna beide diensten herstarten) |
| **Mini-SOAR of Wazuh werkt niet** | volgens de probleemtabel in de installatiehandleiding; ondertussen in het Wazuh-dashboard zelf opvolgen, want alerts gaan niet verloren in Wazuh |
| **Vermoeden dat een token gelekt is** | alle drie de tokens vernieuwen; de audittrail en `journalctl -u minisoar` nakijken op verzoeken met het oude token |

## 6. Afsluiten en leren

- Noteer per incident: case-nummers, beslissing en reden, tijdstip van de goedkeuring en van de blokkering.
- Kijk na of de score klopte met het oordeel van de analist. Een case die "laag" scoorde maar wel een aanval was, of omgekeerd, is een reden om `risk.json` bij te stellen ([risicomodel.md](risicomodel.md)).

**Beperking:** de Mini-SOAR heeft geen knop om een case af te sluiten of een notitie toe te voegen. De beslissing staat in de audittrail van de actie; de reden van een weigering of een verder onderzoek noteert de analist voorlopig buiten het systeem.
