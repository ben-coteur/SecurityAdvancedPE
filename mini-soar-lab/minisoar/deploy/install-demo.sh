#!/bin/bash
# Mini-SOAR: snelle nieuwe installatie op één Ubuntu 24.04-VM om te bekijken.
# Gebruik (vanuit de uitgepakte map):  sudo bash deploy/install-demo.sh
# Doet hetzelfde als deel 11 stap 3 t/m 6 en laadt daarna de testfixtures.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Start dit script met sudo: sudo bash deploy/install-demo.sh"
  exit 1
fi

SRC="$(cd "$(dirname "$0")/.." && pwd)"
ENV_FILE=/etc/minisoar/minisoar.env
URL=http://127.0.0.1:8000

echo "== 1/6 Pakketten installeren"
apt-get update -q
DEBIAN_FRONTEND=noninteractive apt-get install -y -q python3-venv sqlite3 jq curl

echo "== 2/6 Gebruiker en code"
id minisoar >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin minisoar
install -d -m 0755 /opt/minisoar
rm -rf /opt/minisoar/app
cp -r "$SRC/app" /opt/minisoar/
chown -R root:root /opt/minisoar/app
chmod -R a+rX,go-w /opt/minisoar/app

echo "== 3/6 Python-omgeving (FastAPI, Uvicorn)"
[ -x /opt/minisoar/venv/bin/python ] || python3 -m venv /opt/minisoar/venv
/opt/minisoar/venv/bin/pip install -q --upgrade pip
/opt/minisoar/venv/bin/pip install -q -r "$SRC/requirements.txt"
/opt/minisoar/venv/bin/pip freeze > /opt/minisoar/requirements.lock

echo "== 4/6 Tokens"
if [ ! -f "$ENV_FILE" ]; then
  install -d -m 0750 -o root -g minisoar /etc/minisoar
  (
    umask 027
    {
      echo "MINISOAR_DB=/var/lib/minisoar/minisoar.db"
      echo "MINISOAR_DEDUP_WINDOW_SECONDS=600"
      echo "MINISOAR_WAZUH_TOKEN=$(openssl rand -hex 32)"
      echo "MINISOAR_FIXTURE_TOKEN=$(openssl rand -hex 32)"
      echo "MINISOAR_ADMIN_TOKEN=$(openssl rand -hex 32)"
    } > "$ENV_FILE"
  )
  chgrp minisoar "$ENV_FILE"
else
  echo "   bestaat al, wordt hergebruikt"
fi

if [ ! -f /etc/minisoar/risk.json ]; then
  install -m 640 -o root -g minisoar "$SRC/deploy/risk.json" /etc/minisoar/risk.json
fi

echo "== 5/6 Dienst starten"
cp "$SRC/deploy/minisoar.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable minisoar >/dev/null 2>&1
systemctl restart minisoar
for i in $(seq 1 30); do
  curl -sf "$URL/health" >/dev/null && break
  sleep 1
done
if ! curl -sf "$URL/health" >/dev/null; then
  echo "De dienst reageert niet. Bekijk: sudo journalctl -u minisoar -n 50 --no-pager"
  exit 1
fi

echo "== 6/6 Testfixtures laden"
FIX=$(sed -n 's/^MINISOAR_FIXTURE_TOKEN=//p' "$ENV_FILE")
ADM=$(sed -n 's/^MINISOAR_ADMIN_TOKEN=//p' "$ENV_FILE")
for f in 01_ssh_failed_a.json 02_ssh_failed_b_zelfde_case.json \
         03_ssh_failed_c_buiten_venster.json 04_dashboard_export_source.json; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$URL/api/v1/alerts" \
    -H "Authorization: Bearer $FIX" -H 'Content-Type: application/json' \
    --data-binary @"$SRC/fixtures/$f")
  echo "   $f -> HTTP $code"
done

echo
echo "Cases in de database:"
curl -s -H "Authorization: Bearer $ADM" "$URL/api/v1/cases" \
  | jq -r '.[] | "   case \(.id): \(.origin), regel \(.rule_id), \(.srcip) (\(.srcip_scope)), \(.alert_count) alert(s), \(.first_seen) - \(.last_seen)"'

IP=$(hostname -I | awk '{print $1}')
echo
echo "============================================================"
echo " Mini-SOAR draait."
echo " Dashboard:  http://$IP:8000/"
echo " HTTPS:      daarna deploy/setup-https.sh (docs/https.md)"
echo " Admin-token om aan te melden (alleen voor deze demo tonen):"
echo "   $ADM"
echo "============================================================"
