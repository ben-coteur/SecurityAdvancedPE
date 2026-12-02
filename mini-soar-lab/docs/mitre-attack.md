# MITRE ATT&CK-mapping

## Uitgangspunt

De Mini-SOAR voegt **zelf geen MITRE-technieken toe**. Het dashboard toont alleen de technieken die Wazuh meegeeft in de alerts die effectief binnenkwamen (`rule.mitre.id`). Zo blijft de mapping beperkt tot gedetecteerd gedrag. In het verslag maken we daarnaast een onderscheid tussen wat Wazuh toekent en wat in het lab echt gebeurd is.

## Gedetecteerd in het lab

| Wazuh-regel | Techniek volgens Wazuh | Effectief gezien? | Beoordeling |
|---|---|---|---|
| 5760 sshd: authentication failed | **T1110.001** Brute Force: Password Guessing | ja: mislukte aanmeldingen vanaf attack (22/11 en 23/11/2026) | Klopt: de aanval raadt wachtwoorden. Gedetecteerd als **poging**, niet als geslaagde aanval. |
| 5760 sshd: authentication failed | **T1021.004** Remote Services: SSH | gedeeltelijk | Wazuh hangt deze techniek aan regel 5760. In het lab is SSH wel het **kanaal**, maar er is nooit ingelogd, en er is dus geen laterale beweging. We rapporteren dit als "door de regel toegekend, niet geslaagd". |
| 2502 User missed the password more than one time | wat Wazuh in de alert meegeeft | ja (23/11/2026) | Noteer de ids die het dashboard van de Mini-SOAR bij case #5 toont, onder MITRE ATT&CK. Neem alleen die op. |
| 5763 sshd: brute force | wat Wazuh in de alert meegeeft | nog niet in het lab | Pas opnemen na scenario S2 ([scenarios.md](scenarios.md)). |

## Niet opgenomen

| Techniek | Waarom niet |
|---|---|
| T1078 Valid Accounts | Er is in het lab geen geslaagde aanmelding met gestolen gegevens. |
| T1046 Network Service Discovery | Er is geen poortscan uitgevoerd of gedetecteerd. |
| Alles wat de respons "tegenhoudt" | De blokkering is een maatregel, geen gedetecteerd gedrag. |

## Als er later scenario's bijkomen

1. Voer het scenario uit in het lab.
2. Neem alleen de MITRE-ids op die in de echte alerts staan, en vermeld per techniek of ze geslaagd of alleen geprobeerd is.
3. Werk deze tabel en [scenarios.md](scenarios.md) bij, met de datum van de waarneming.
