# Tests, false positives en foutafhandeling

Er zijn drie soorten tests:

1. **Unittests** (75, automatisch) op de logica: validatie, deduplicatie, risicomodel, CTI, respons, pfSense-script.
2. **AppSec-controles** (`deploy/appsec-check.sh`) op de draaiende dienst: authenticatie, autorisatie, inputvalidatie, headers.
3. **Labtests**: de echte keten met de VM's, met datum en waarneming.

## 1. Unittests

Uitvoeren (op soar of lokaal, met Python 3.12 en Pydantic 2):

```bash
cd minisoar
/opt/minisoar/venv/bin/python -m unittest discover -s tests -v
```

Laatste uitvoering bij het opstellen van deze documentatie: **75 tests, OK** (02/12/2026).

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
| Foutafhandeling bij de respons | `test_failed_block_marked_and_new_proposal_possible`, `test_expiry_failure_retries_next_tick`, `test_tick_restores_after_table_reload`, `test_disabled_response_refuses_approve`, `test_error_reply_raises`, `test_ssh_connection_error_is_unreachable` |
| pfSense-script | `test_allowed`, `test_refused` (injectie, management-IP, gateway, broadcast, jokertekens), `test_command_line_is_strict` |
| Migratie van de database | `test_migration_from_v1_database` |
| Persoonlijke accounts en vier-ogenprincipe (deel 16) | `test_token_identifies_person_and_role`, `test_role_permissions`, `test_shared_token_only_local_once_accounts_exist`, `test_invalid_files_refused`, `test_missing_file_means_no_accounts`, `test_analyst_cannot_approve_own_proposal`, `test_other_analyst_approves_and_is_recorded`, `test_admin_override_is_visible_in_audit`, `test_system_proposal_any_analyst`, `test_reject_records_person`, `test_release_records_person`, `test_v3_database_gets_actor_columns` |
| HTTPS en Integrator (deel 15) | `test_lab_ca_accepted`, `test_other_ca_refused`, `test_hostname_mismatch_refused`, `test_name_constraints_block_foreign_address`, `test_other_scheme_refused`, `test_non_object_json_refused`, `test_docs_disabled_by_default` |

## 2. AppSec-controles op de draaiende dienst

Kopieer de map `minisoar` naar soar en voer het script daar uit. Het heeft de map `fixtures/` ernaast nodig:

```powershell
scp -r minisoar <gebruiker>@10.10.40.30:~/minisoar-gh
```

```bash
sudo bash ~/minisoar-gh/deploy/appsec-check.sh
```

Het script stuurt alleen verzoeken die geweigerd moeten worden of alleen lezen. Er wordt niets opgeslagen. Het toont per controle PASS of FAIL. Details in [appsec.md](appsec.md).

**Status:** uitgevoerd op 02/12/2026: **21 geslaagd, 0 mislukt**. De volledige uitvoer staat in [appsec.md](appsec.md#resultaat-in-het-lab).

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
| L9 | Brute force op root (S2) | hoog 68, automatisch voorstel | case 9: 11× 5760, **hoog 68**; ook 5763 (case 11, middel 50) en 2502 (case 10, hoog 60) | 02/12/2026 |
| L10 | Mini-SOAR gestopt tijdens een aanval | `ERROR … niet bereikbaar` in `integrations.log`; geen crash van Wazuh | zoals verwacht (melding van het team); na de herstart werkte de keten meteen weer | 02/12/2026 |
| L11 | pfSense herladen tijdens een actieve blokkering (Status → Filter Reload) | binnen 30 s event *hersteld*, IP terug in de tabel | zoals verwacht: actie #2 (automatisch voorstel uit S2) goedgekeurd, na *Reload Filter* event *hersteld* en IP terug in SOAR_BLOCKLIST, ping geblokkeerd; na *Nu opheffen* verkeer terug | 02/12/2026 |
| L12 | Fout AbuseIPDB-sleutel | CTI-status `error`, score zonder CTI-punten, geen fout in de keten | zoals verwacht (melding van het team); na het terugzetten van de sleutel weer `status ok` | 02/12/2026 |
| L13 | `appsec-check.sh` | alle controles PASS | 21 geslaagd, 0 mislukt ([uitvoer](appsec.md#resultaat-in-het-lab)) | 02/12/2026 |
| L14 | Blokkering voorstellen voor een management-IP (case 2502 vanaf 10.10.40.10) | geweigerd: *beschermd adres* | 3 foutieve wachtwoorden vanaf Windows naar wazuh: case #12 (5760, **middel 38**) en #13 (2502, **middel 40**). *Blokkering voorstellen* bij #13: *Geen voorstel mogelijk: beschermd adres (management of pfSense)* | 02/12/2026 |
| L15 | Mini-SOAR herstarten tijdens een actieve blokkering | actie blijft *Actief*, IP blijft in de tabel, verkeer blijft geblokkeerd | zoals verwacht: na `systemctl restart minisoar` nog *Actief*, IP in SOAR_BLOCKLIST, ping geblokkeerd; daarna opgeheven | 02/12/2026 |
| L16 | pfSense gepauzeerd tijdens een goedkeuring | status *Mislukt* met foutmelding, geen *Actief*, IP niet in de tabel | actie #4: **Mislukt**, `ssh: connect to host 10.10.40.1 port 22: Connection timed out`; na het hervatten stond 10.10.20.50 **niet** in SOAR_BLOCKLIST. De melding begon met *pfSense weigerde de opdracht*, wat misleidend is: aangepast naar *pfSense niet bereikbaar* (zie onder) | 02/12/2026 |
| L17 | Alert via HTTPS na deel 15 ([https.md](https.md), stap 5) | `HTTP 201` in `integrations.log`; `POST /api/v1/alerts … 201` van 10.10.40.20 in de access-log van NGINX | 2× regel 5710 met `HTTP 201` (case #14, laag 23); `setup-https.sh --finish` vond beide in de access-log van NGINX | 02/12/2026 |
| L18 | `setup-https.sh --finish` | poort 8000 van buitenaf dicht, HTTPS werkt | Uvicorn op 127.0.0.1, ufw-regels voor 8000 verwijderd, `http://10.10.40.30:8000` niet meer bereikbaar, HTTPS werkt | 02/12/2026 |
| L19 | `appsec-check.sh` na deel 15 | 30 geslaagd, 0 mislukt | **30 geslaagd, 0 mislukt**; rate limiting: 111 van 150 snelle verzoeken kregen 429 ([uitvoer](appsec.md#resultaat-na-https-versie-04)) | 02/12/2026 |
| L20 | Persoonlijke accounts aanmaken ([accounts-en-hardening.md](accounts-en-hardening.md), stap 2–3) | controle toont naam en rol; dashboard toont *naam · rol*; lezer ziet geen knoppen | accounts timo (admin), ben (analist), docent (lezer) aangemaakt; `list` toont de drie; dashboard: *timo · admin*; versie 0.5 actief | 02/12/2026 |
| L21 | ufw op wazuh (stap 4) | SSH en dashboard vanaf Windows werken; soar → wazuh:22 *timed out*; agent blijft actief | ufw actief met 4 regels; SSH en dashboard vanaf Windows bevestigd; soar → wazuh:22 *timed out*; agent 001 *Active* | 02/12/2026 |
| L22 | Smallere LAN-regel in pfSense (stap 5) | soar → server poort 80: vóór `Connection refused`, na `timed out`; poort 22 blijft open; internet werkt | poort 80 vóór de regels `Connection refused`, erna `timed out`; poort 22 `succeeded`; internet ok | 02/12/2026 |
| L23 | Vier-ogenprincipe (stap 6) | eigen voorstel van ben: 403; goedgekeurd door timo, *Beslist door timo* in het dashboard | actie #7 voor case #15 (middel 48): ben via de API → *Vier-ogenprincipe: …* (403); goedgekeurd door timo (admin); opgeheven door ben; audittrail en `decided_by`/`ended_by` op naam | 02/12/2026 |
| L24 | Lezer probeert een voorstel via de API (stap 7) | 403 | `403` voor docent | 02/12/2026 |
| L25 | `appsec-check.sh` na deel 16 (stap 8) | 32 geslaagd, 0 mislukt | **32 geslaagd, 0 mislukt** | 02/12/2026 |
| L26 | Back-up van de databank controleren (stap 9) | `ok` en de aantallen van vóór de update | back-up van 02/12 16:11: `integrity_check` = ok, 38 alerts, 5 acties | 02/12/2026 |

### Verbetering na L16

In L16 toonde het dashboard *pfSense weigerde de opdracht: ssh: connect to host … Connection timed out*. De status was juist (*Mislukt*), maar de tekst suggereerde dat pfSense de opdracht inhoudelijk geweigerd had. `ssh` geeft bij een verbindingsfout exitcode 255. Die wordt nu gemeld als **pfSense niet bereikbaar: …**; een echte weigering door `soar-blocklist` blijft *pfSense weigerde de opdracht*. Unittest: `test_ssh_connection_error_is_unreachable`. Komt in het lab mee met de volgende `update.sh`.


## Foutafhandeling: overzicht

| Fout | Gedrag | Aangetoond |
|---|---|---|
| Ontbrekend of fout token | 401, niets opgeslagen | appsec-check (L13) |
| Ongeldige of te grote input | 400/413/415/422, niets opgeslagen | unittests en appsec-check (L13) |
| Dubbele alert | 200 *duplicate*, geen nieuwe data | unittest en lab (L8) |
| Leeg of onleesbaar alertbestand bij de Integrator | `ERROR alertbestand niet leesbaar` in `integrations.log`, niets verstuurd, geen crash | lab 02/12/2026 (bij de voorbereiding van L8) |
| Alertbestand met geldige JSON die geen object is (bv. een lijst) | `ERROR alertbestand bevat geen JSON-object`, niets verstuurd | lokaal getest 02/12/2026; voorheen kon het script hier crashen (gevonden bij de code-review voor Bandit) |
| Ongeldig `data.srcip` | alert bewaard, bron-IP leeg, ruwe waarde in de JSON | unittest |
| CTI-sleutel ontbreekt | `not_configured`, 0 punten | unittest |
| CTI-sleutel fout | `error`, 0 punten, keten werkt door | unittest en lab (L12) |
| Herstart van de Mini-SOAR tijdens een blokkering | blokkering blijft actief en wordt verder opgevolgd | lab (L15) |
| CTI-limiet (429) of time-out | `rate_limited`/`error`, eerder geldig resultaat blijft | unittest |
| Mini-SOAR onbereikbaar voor Wazuh | fout in `integrations.log`; alert niet in de Mini-SOAR | lab (L10) |
| pfSense onbereikbaar bij goedkeuring | actie *mislukt*, nieuw voorstel mogelijk | unittest en lab (L16) |
| pf-tabel herladen | IP binnen 30 s terug | unittest en lab (L11) |
| Opheffen mislukt | nieuwe poging na 30 s | unittest |
