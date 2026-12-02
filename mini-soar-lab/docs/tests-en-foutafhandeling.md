# Tests, false positives en foutafhandeling

Er zijn drie soorten tests:

1. **Unittests** (55, automatisch) op de logica: validatie, deduplicatie, risicomodel, CTI, respons, pfSense-script.
2. **AppSec-controles** (`deploy/appsec-check.sh`) op de draaiende dienst: authenticatie, autorisatie, inputvalidatie, headers.
3. **Labtests**: de echte keten met de VM's, met datum en waarneming.

## 1. Unittests

Uitvoeren (op soar of lokaal, met Python 3.12 en Pydantic 2):

```bash
cd minisoar
/opt/minisoar/venv/bin/python -m unittest discover -s tests -v
```

Laatste uitvoering bij het opstellen van deze documentatie: **55 tests, OK**.

| Feedbackpunt | Tests |
|---|---|
| Dubbele alerts | `test_exact_duplicate`, `test_same_case_within_window`, `test_new_case_outside_window`, `test_late_alert_finds_older_case`, `test_out_of_order_alert_updates_first_seen` |
| Ongeldige input | `test_bad_alert_id_rejected`, `test_invalid_level_rejected`, `test_missing_rule_rejected`, `test_invalid_srcip_becomes_none`, `test_invalid_origin_blocked_by_db` |
| Ontbrekende CTI-data | `test_private_ip_cti_not_applicable`, `test_fixture_never_uses_cti`, `test_needs_cti_only_wazuh_public` |
| API-fouten (CTI) | `test_rate_limit_and_errors` (429, time-out, geen sleutel), `test_enrich_uses_cache_and_keeps_good_value_on_error`, `test_private_ip_never_sent` |
| Correcte CTI-verwerking | `test_parses_response_and_sends_headers`, `test_public_ip_cti_points`, `test_public_ip_case_gets_cti_points` |
| Risicomodel | `test_lab_scenario_three_failures_is_low`, `test_correlation_with_2502_makes_medium`, `test_brute_force_on_root_is_high`, `test_score_capped_at_100`, `test_config_override`, `test_2502_correlates_both_cases`, `test_correlation_ignores_other_origin_and_ip` |
| Scheiding van testdata | `test_origins_never_mix`, `test_fixture_never_proposed`, `test_fixture_never_uses_cti` |
| False positives en uitzonderingen | `test_management_ip_never_blockable`, `test_is_blockable_rules`, `test_low_risk_manual_refused` |
| Responsflow | `test_high_risk_gets_auto_proposal`, `test_medium_no_auto_but_manual_allowed`, `test_approve_blocks_with_expiry`, `test_double_approve_refused`, `test_reject`, `test_release_early`, `test_one_open_action_per_ip` |
| Foutafhandeling bij de respons | `test_failed_block_marked_and_new_proposal_possible`, `test_expiry_failure_retries_next_tick`, `test_tick_restores_after_table_reload`, `test_disabled_response_refuses_approve`, `test_error_reply_raises` |
| pfSense-script | `test_allowed`, `test_refused` (injectie, management-IP, gateway, broadcast, jokertekens), `test_command_line_is_strict` |
| Migratie van de database | `test_migration_from_v1_database` |

## 2. AppSec-controles op de draaiende dienst

Kopieer het script naar soar en voer het uit vanuit een map waarin ook `fixtures/` staat, bv. de uitgepakte `minisoar-fase4`:

```powershell
scp minisoar\deploy\appsec-check.sh timo@10.10.40.30:~/minisoar-fase4/deploy/
```

```bash
cd ~/minisoar-fase4
sudo bash deploy/appsec-check.sh
```

Het script stuurt alleen verzoeken die geweigerd moeten worden of alleen lezen. Er wordt niets opgeslagen. Het toont per controle PASS of FAIL. Details in [appsec.md](appsec.md).

**Status:** nog uit te voeren in het lab. Zet de uitvoer hieronder, met de datum.

```
(uitvoer van appsec-check.sh)
```

## 3. Labtests

| # | Test | Verwacht | Waargenomen | Datum |
|---|---|---|---|---|
| L1 | 3 foutieve wachtwoorden vanaf attack (S1) | cases 5760 en 2502, middel 38 en 40 | zoals verwacht | 23/11/2026 |
| L2 | Integrator stuurt regel 2502 via het tweede blok | `rule=2502 … HTTP 201` in `integrations.log` | zoals verwacht | 23/11/2026 |
| L3 | AbuseIPDB voor 118.25.6.39 | `status: ok` met score | `ok`, score 0, 2 meldingen | 23/11/2026 |
| L4 | Goedgekeurde blokkering | ping 100% packet loss, poort 22 time-out | zoals verwacht | 23/11/2026 |
| L5 | Nu opheffen | verkeer meteen terug | zoals verwacht | 23/11/2026 |
| L6 | Automatisch vervallen na 15 min | status *Verlopen*, verkeer terug | zoals verwacht | 23/11/2026 |
| L7 | False positive van een beheerder (S3) | case laag, geen voorstel | case #3, laag 18 | 23/11/2026 |
| L8 | Dubbele alert opnieuw doorsturen (S4) | HTTP 200 *duplicate* | 2× HTTP 200 *duplicate*, `alert_row_id` 16 bleef, case 8 bleef op 3 alerts | 02/12/2026 |
| L9 | Brute force op root (S2) | hoog 68, automatisch voorstel | *open* | |
| L10 | Mini-SOAR gestopt tijdens een aanval | `ERROR … niet bereikbaar` in `integrations.log`; geen crash van Wazuh | *open* | |
| L11 | pfSense herladen tijdens een actieve blokkering (Status → Filter Reload) | binnen 30 s event *hersteld*, IP terug in de tabel | *open* | |
| L12 | Fout AbuseIPDB-sleutel | CTI-status `error`, score zonder CTI-punten, geen fout in de keten | *open* | |
| L13 | `appsec-check.sh` | alle controles PASS | 21 geslaagd, 0 mislukt ([uitvoer](appsec.md#resultaat-in-het-lab)) | 02/12/2026 |

### Uitvoering van de open labtests

- **L9:** zie scenario S2.
- **L10:** op soar `sudo systemctl stop minisoar`, daarna één foutief wachtwoord vanaf attack. Controleer op wazuh met `sudo tail -n 3 /var/ossec/logs/integrations.log`. Start daarna weer met `sudo systemctl start minisoar`. **Bekende beperking:** die alert komt niet meer in de Mini-SOAR, want de Integrator houdt geen wachtrij bij. In Wazuh zelf blijft hij bewaard.
- **L11:** keur een blokkering goed en klik in pfSense op *Status → Filter Reload*. Controleer bij *Diagnostics → Tables* en in de audittrail.
- **L12:** zet tijdelijk een foute sleutel. Bewerk `/etc/minisoar/minisoar.env` en voer `sudo systemctl restart minisoar` uit. Daarna geeft `GET /api/v1/cti/118.25.6.39?refresh=true` een `status` die geen `ok` is. Zet daarna de juiste sleutel terug.

## Foutafhandeling: overzicht

| Fout | Gedrag | Aangetoond |
|---|---|---|
| Ontbrekend of fout token | 401, niets opgeslagen | appsec-check (L13) |
| Ongeldige of te grote input | 400/413/415/422, niets opgeslagen | unittests en appsec-check (L13) |
| Dubbele alert | 200 *duplicate*, geen nieuwe data | unittest en lab (L8) |
| Leeg of onleesbaar alertbestand bij de Integrator | `ERROR alertbestand niet leesbaar` in `integrations.log`, niets verstuurd, geen crash | lab 02/12/2026 (bij de voorbereiding van L8) |
| Ongeldig `data.srcip` | alert bewaard, bron-IP leeg, ruwe waarde in de JSON | unittest |
| CTI-sleutel ontbreekt | `not_configured`, 0 punten | unittest |
| CTI-limiet (429) of time-out | `rate_limited`/`error`, eerder geldig resultaat blijft | unittest |
| Mini-SOAR onbereikbaar voor Wazuh | fout in `integrations.log`; alert niet in de Mini-SOAR | *L10 open* |
| pfSense onbereikbaar bij goedkeuring | actie *mislukt*, nieuw voorstel mogelijk | unittest |
| pf-tabel herladen | IP binnen 30 s terug | unittest; *L11 open* |
| Opheffen mislukt | nieuwe poging na 30 s | unittest |
