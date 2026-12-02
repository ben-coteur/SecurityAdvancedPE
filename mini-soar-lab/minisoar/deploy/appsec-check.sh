#!/bin/bash
# Mini-SOAR: AppSec-controles op de draaiende dienst (authenticatie, autorisatie,
# inputvalidatie, scheiding van testdata en beveiligingsheaders).
# Gebruik op soar:  sudo bash deploy/appsec-check.sh
# Met HTTPS (deel 15) komen er controles op TLS, HSTS, poort 8000 en rate limiting bij;
# met persoonlijke accounts (deel 16) nog twee op het gedeelde admin-token en het Wazuh-token.
# Alle verzoeken worden geweigerd of zijn alleen-lezen: het script slaat niets op.
set -uo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Start dit script met sudo (het leest de tokens uit /etc/minisoar/minisoar.env)."
  exit 1
fi

ENV_FILE=/etc/minisoar/minisoar.env
U="${MINISOAR_URL:-http://127.0.0.1:8000}"
SRC="$(cd "$(dirname "$0")/.." && pwd)"
FIX="$SRC/fixtures/01_ssh_failed_a.json"
BAD="$SRC/fixtures/05_ongeldig_level.json"

tok() { sed -n "s/^$1=//p" "$ENV_FILE"; }
WAZ="$(tok MINISOAR_WAZUH_TOKEN)"
FXT="$(tok MINISOAR_FIXTURE_TOKEN)"
ADM="$(tok MINISOAR_ADMIN_TOKEN)"

PASS=0; FAIL=0
check() {  # omschrijving verwacht gekregen
  if [ "$2" = "$3" ]; then
    printf 'PASS  %-62s %s\n' "$1" "$3"; PASS=$((PASS + 1))
  else
    printf 'FAIL  %-62s verwacht %s, kreeg %s\n' "$1" "$2" "$3"; FAIL=$((FAIL + 1))
  fi
}
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
post() { code -X POST "$U/api/v1/alerts" "$@"; }

echo "== Authenticatie"
check "Alert zonder token"                         401 "$(post -H 'Content-Type: application/json' --data-binary @"$FIX")"
check "Alert met verkeerd token"                   401 "$(post -H "Authorization: Bearer $(printf 'x%.0s' {1..64})" -H 'Content-Type: application/json' --data-binary @"$FIX")"
check "Alert met verkeerd schema (Basic)"          401 "$(post -H "Authorization: Basic $WAZ" -H 'Content-Type: application/json' --data-binary @"$FIX")"
check "Cases zonder token"                         401 "$(code "$U/api/v1/cases")"

echo "== Autorisatie (rol volgt uit het token)"
check "Cases lezen met Wazuh-token"                401 "$(code -H "Authorization: Bearer $WAZ" "$U/api/v1/cases")"
check "Cases lezen met fixture-token"              401 "$(code -H "Authorization: Bearer $FXT" "$U/api/v1/cases")"
check "Actie goedkeuren met Wazuh-token"           401 "$(code -X POST -H "Authorization: Bearer $WAZ" "$U/api/v1/actions/1/approve")"
check "Alert insturen met admin-token"             401 "$(post -H "Authorization: Bearer $ADM" -H 'Content-Type: application/json' --data-binary @"$FIX")"
check "Cases lezen met admin-token"                200 "$(code -H "Authorization: Bearer $ADM" "$U/api/v1/cases?limit=1")"

echo "== Inputvalidatie"
check "Verkeerd Content-Type (text/plain)"         415 "$(post -H "Authorization: Bearer $FXT" -H 'Content-Type: text/plain' --data-binary @"$FIX")"
check "Geen geldige JSON"                          400 "$(post -H "Authorization: Bearer $FXT" -H 'Content-Type: application/json' --data-binary '{niet json')"
check "JSON-lijst in plaats van object"            422 "$(post -H "Authorization: Bearer $FXT" -H 'Content-Type: application/json' --data-binary '[1,2]')"
check "Ongeldig rule.level (99)"                   422 "$(post -H "Authorization: Bearer $FXT" -H 'Content-Type: application/json' --data-binary @"$BAD")"
BIG="$(mktemp)"; head -c 70000 /dev/zero | tr '\0' 'a' > "$BIG"
check "Body groter dan 64 KiB"                     413 "$(post -H "Authorization: Bearer $FXT" -H 'Content-Type: application/json' --data-binary @"$BIG")"
rm -f "$BIG"
INJ="$(mktemp)"; sed 's/"id": "[0-9]*\.[0-9]*"/"id": "1; DROP TABLE alerts"/' "$FIX" > "$INJ"
check "Alert-id met SQL-tekens"                    422 "$(post -H "Authorization: Bearer $FXT" -H 'Content-Type: application/json' --data-binary @"$INJ")"
rm -f "$INJ"
check "Case-id geen getal"                         422 "$(code -H "Authorization: Bearer $ADM" "$U/api/v1/cases/abc")"
check "CTI voor privé-IP wordt niet opgevraagd"    400 "$(code -H "Authorization: Bearer $ADM" "$U/api/v1/cti/10.10.20.50")"

echo "== Scheiding echte alerts en testdata"
check "Testfixture met Wazuh-token geweigerd"      422 "$(post -H "Authorization: Bearer $WAZ" -H 'Content-Type: application/json' --data-binary @"$FIX")"

echo "== Beveiligingsheaders dashboard"
H="$(curl -s -D - -o /dev/null "$U/")"
csp="$(printf '%s' "$H" | grep -ci "^content-security-policy: default-src 'none'")"
check "Content-Security-Policy aanwezig en strikt"  1 "$csp"
check "X-Content-Type-Options: nosniff"             1 "$(printf '%s' "$H" | grep -ci '^x-content-type-options: nosniff')"
check "Dashboard bevat zelf geen gegevens (geen token nodig)" 200 "$(code "$U/")"
check "API-documentatie /docs uitgeschakeld"         404 "$(code "$U/docs")"
check "API-schema /openapi.json uitgeschakeld"       404 "$(code "$U/openapi.json")"

# Alleen als HTTPS via NGINX ingesteld is (deel 15, deploy/setup-https.sh).
SOAR_IP="${MINISOAR_IP:-10.10.40.30}"
CA=/etc/minisoar/tls/ca.crt
HU="https://$SOAR_IP"
if [ -f /etc/nginx/sites-enabled/minisoar ] && [ -f "$CA" ]; then
  echo "== Transport (HTTPS via NGINX)"
  check "HTTPS met de lab-CA: certificaat geldig"      200 "$(code --cacert "$CA" "$HU/health")"
  curl -s -o /dev/null "$HU/health"; rc=$?
  check "HTTPS zonder de lab-CA: geweigerd (curl 60)"  60 "$rc"
  check "HSTS-header aanwezig"                         1 "$(curl -s -D - -o /dev/null --cacert "$CA" "$HU/" | grep -ci '^strict-transport-security:')"
  check "API via HTTPS zonder token"                   401 "$(code --cacert "$CA" "$HU/api/v1/cases")"
  # Versie 0.5: met persoonlijke accounts is het gedeelde admin-token alleen nog noodtoegang op soar zelf.
  if [ -s /etc/minisoar/accounts.json ] && grep -q '"naam"' /etc/minisoar/accounts.json; then
    check "Gedeeld admin-token via het netwerk geweigerd" 401 "$(code --cacert "$CA" -H "Authorization: Bearer $ADM" "$HU/api/v1/cases")"
    check "Wazuh-token geeft geen leesrechten via HTTPS"   401 "$(code --cacert "$CA" -H "Authorization: Bearer $WAZ" "$HU/api/v1/whoami")"
  fi
  check "Body groter dan 64 KiB via NGINX"             413 "$(head -c 70000 /dev/zero | tr '\0' 'a' | code --cacert "$CA" -X POST -H 'Content-Type: application/json' --data-binary @- "$HU/api/v1/alerts")"
  if grep -q '^MINISOAR_BIND=127.0.0.1' "$ENV_FILE"; then
    check "Poort 8000 niet bereikbaar op $SOAR_IP"     000 "$(code --connect-timeout 3 "http://$SOAR_IP:8000/health")"
  else
    echo "INFO  Poort 8000 is nog open: voer 'setup-https.sh --finish' uit zodra Wazuh via HTTPS stuurt"
  fi
  # Als laatste: 150 snelle verzoeken over één verbinding. De limiet geldt per bron-IP,
  # dus dit raakt alleen soar zelf, niet Wazuh of de beheerder.
  args=(); for _ in $(seq 150); do args+=(-o /dev/null "$HU/api/v1/cases"); done
  n429="$(curl -s --cacert "$CA" -w '%{http_code}\n' "${args[@]}" | grep -c '^429$' || true)"
  check "Rate limiting: 150 snelle verzoeken geven 429" 1 "$([ "${n429:-0}" -gt 0 ] && echo 1 || echo 0)"
  echo "      ($n429 van de 150 verzoeken kregen 429)"
fi

echo
echo "Resultaat: $PASS geslaagd, $FAIL mislukt ($(date -Is))"
[ "$FAIL" -eq 0 ]
