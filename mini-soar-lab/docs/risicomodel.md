# Risicomodel

Elke case krijgt een risicoscore van 0 tot 100. De score is een **optelsom van zes onderdelen**. Elk onderdeel geeft punten en een korte uitleg, en het dashboard toont die opbouw per case. Er is geen verborgen weging en geen machine learning: iedereen kan de score met de hand narekenen.

Code: `minisoar/app/risk.py`. Gewichten: `/etc/minisoar/risk.json` (standaardwaarden in `minisoar/deploy/risk.json`).

## Onderdelen

| Onderdeel | Max | Veld(en) uit de alerts | Berekening | Waarom dit telt |
|---|---|---|---|---|
| Ernst | 40 | `rule.level` (hoogste in de case) | niveau × 2,5, afgerond | Het Wazuh-niveau is de beoordeling van de regelschrijvers en het sterkste signaal dat we hebben. Daarom het grootste gewicht. |
| Volume | 30 | aantal alerts in de case | 1 → 0, 2 → 5, 3–4 → 10, 5–9 → 20, 10 of meer → 30 | Herhaling onderscheidt een typfout van een aanval. Dit is onze eigen teller per bron-IP, omdat `rule.firedtimes` van Wazuh niet per bron-IP telt. |
| Doelaccount | 10 | `data.dstuser` | 10 als het account `root`, `admin` of `administrator` is | Een aanval op een bevoorrecht account heeft meer impact. |
| Asset | 10 | `agent.name` | belang laag 0, midden 5, hoog 10; `ubuntu-server` staat op midden | Dezelfde aanval weegt zwaarder op een belangrijkere machine. Het belang staat in de configuratie, niet in de code. |
| Correlatie | 10 | andere cases met dezelfde origin, agent en `data.srcip`, binnen 60 minuten | 10 als er minstens één andere regel is | Meerdere detecties van dezelfde bron bevestigen elkaar, bv. 5760 samen met 2502 of 5763. |
| CTI | 20 | `data.srcip` (alleen als het publiek is) | AbuseIPDB-score × 0,2 | Externe reputatie is aanvullend bewijs, geen hoofdbewijs, en geldt niet voor privé-adressen ([cti.md](cti.md)). |

Het totaal wordt afgekapt op 100.

| Niveau | Score | Gevolg |
|---|---|---|
| laag | 0–29 | geen voorstel tot blokkering mogelijk |
| middel | 30–59 | de analist kan zelf een blokkering voorstellen |
| hoog | 60–100 | automatisch voorstel; goedkeuring blijft nodig |

## Waarom de onderdelen samen 120 punten geven en de score op 100 stopt

De reviewer merkte terecht op dat de maxima samen 120 punten geven (40 + 30 + 10 + 10 + 10 + 20), terwijl de score op 100 begrensd wordt. Dat is een bewuste keuze.

1. **Zonder CTI is het maximum precies 100.** De vijf interne onderdelen (ernst, volume, doelaccount, asset en correlatie) geven samen 40 + 30 + 10 + 10 + 10 = 100. De volledige schaal is dus bereikbaar met alleen wat Wazuh zelf ziet, ook in ons lab waar alle aanvallers een privé-adres hebben.
2. **CTI is een toeslag bovenop het interne bewijs, geen deel ervan.** Een publiek IP met een slechte reputatie kan een case hoger duwen, maar CTI is nooit nodig om hoog te scoren. Daardoor betekent een score van 68 hetzelfde voor een privé-IP als voor een publiek IP zonder meldingen.
3. **Het alternatief, alles herschalen naar 100, is slechter.** Als we elk onderdeel met 100/120 zouden vermenigvuldigen, kon een case zonder CTI hooguit 83 halen. De drempels zouden dan afhangen van de vraag of CTI beschikbaar is: een AbuseIPDB-storing zou alle scores verlagen. Met de toeslag verandert een CTI-fout niets aan de interne score (zie de foutafhandeling in [cti.md](cti.md)).
4. **De begrenzing is eenvoudig:** `min(100, som)`. Ze treedt alleen op bij een case die al maximaal intern bewijs heeft en daarbovenop een slechte reputatie. Die case is dan hoe dan ook *hoog*.

## Waarop de drempels gebaseerd zijn

De drempels van 30 en 60 zijn gekozen met twee regels, en daarna getoetst aan de scenario's in het lab.

| Regel | Gevolg |
|---|---|
| **Eén vergissing mag nooit tot een voorstel leiden.** | Eén mislukte aanmelding (niveau 5) op een gewone server geeft 13 + 5 = 18. Zelfs met een fout op root blijft het 28, dus **laag**. |
| **Hoog vraagt minstens twee onafhankelijke signalen.** | Het grootste onderdeel is 40, en ernst plus asset geeft maximaal 50. Geen enkel onderdeel kan een case alleen tot 60 brengen, en CTI (max. 20) ook niet. Hoog vraagt dus altijd een combinatie, bv. herhaling **en** een bevoorrecht account **en** een tweede detectie. |

Toetsing aan wat we in het lab zagen ([scenarios.md](scenarios.md)):

| Scenario | Score | Niveau | Gewenst? |
|---|---|---|---|
| S3: beheerder typt één fout wachtwoord | 18 | laag | ja: geen actie |
| S7: drie pogingen met een onbestaande gebruiker | 28 | laag | ja: verkennend, nog geen aanval |
| S1: drie foutieve wachtwoorden voor een bestaand account, bevestigd door 2502 | 38 en 40 | middel | ja: de analist beoordeelt en kan blokkeren |
| S2: 5763 (brute force) op root, één alert | 50 | middel | ja: sterk signaal, maar nog één bron |
| S2: 2502 met root en correlatie | 60 | hoog | ja: automatisch voorstel |
| S2: 11× 5760 op root met correlatie | 68 | hoog | ja: automatisch voorstel |

De drempels staan in `risk.json` (`thresholds`) en kunnen zonder codewijziging aangepast worden. Ze zijn afgestemd op deze scenario's, niet op echte incidentdata (zie de beperkingen hieronder).

## Velden die bewust niet meetellen

| Veld | Waarom niet |
|---|---|
| `rule.firedtimes` | telt per regel en niet per bron-IP, dus misleidend (vastgesteld in de handleiding, deel 9) |
| `rule.mitre` | beschrijft het type gedrag, niet de ernst; de ernst zit al in `rule.level` ([mitre-attack.md](mitre-attack.md)) |
| `agent.ip`, `location`, `decoder` | zeggen niets over hoe gevaarlijk de aanval is |
| landcode en ISP uit CTI | zouden tot vooringenomen scores per land leiden; alleen de AbuseIPDB-score telt |

## Voorbeelden

De eerste vier zijn in het lab waargenomen op 23/11/2026. Het vijfde is in het lab waargenomen op 02/12/2026 (scenario S2, case #9).

| Scenario | Ernst | Volume | Doel | Asset | Corr. | CTI | Totaal |
|---|---|---|---|---|---|---|---|
| 1 foutief wachtwoord van de beheerder op wazuh | 13 | 0 | 0 | 5 | 0 | 0 | **18 laag** |
| 3 foutieve wachtwoorden (timo), zonder 2502 | 13 | 10 | 0 | 5 | 0 | 0 | **28 laag** |
| dezelfde case nadat 2502 binnenkwam | 13 | 10 | 0 | 5 | 10 | 0 | **38 middel** |
| case met regel 2502 zelf | 25 | 0 | 0 | 5 | 10 | 0 | **40 middel** |
| 11× 5760 op root, met ook 5763 en 2502 van hetzelfde IP | 13 | 30 | 10 | 5 | 10 | 0 | **68 hoog** |

## Wanneer wordt opnieuw gerekend?

- bij elke nieuwe alert in de case;
- bij een nieuwe alert in een gerelateerde case, voor de correlatie;
- na een CTI-antwoord;
- bij het opstarten van de dienst, voor alle open cases. Een aangepaste `risk.json` wordt dus na `systemctl restart minisoar` toegepast.

## Beperkingen

- De gewichten zijn gekozen voor uitlegbaarheid en zijn niet gekalibreerd op echte incidentdata.
- Het model kent alleen de SSH-scenario's uit dit lab. Een nieuw scenario vraagt mogelijk een extra onderdeel of een andere asset-indeling.
- Een aanvaller die traag aanvalt (minder dan één poging per 10 minuten) maakt telkens een nieuwe case met volume 0. De correlatie van 60 minuten vangt dat maar gedeeltelijk op.
