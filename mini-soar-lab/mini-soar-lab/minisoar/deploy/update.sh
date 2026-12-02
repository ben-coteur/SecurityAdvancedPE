#!/bin/bash
# Mini-SOAR bijwerken op een bestaande soar-VM (fase 3), zonder testfixtures te laden.
# Gebruik (vanuit de uitgepakte map):  sudo bash deploy/update.sh
# - maakt eerst een back-up van de database
# - vervangt de code, laat tokens en gegevens staan
# - zet /etc/minisoar/risk.json als die nog niet bestaat
# - vraagt eenmalig de AbuseIPDB-sleutel (onzichtbaar, mag leeg blijven)
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Start dit script met sudo: sudo bash deploy/update.sh"
  exit 1
fi

SRC="$(cd "$(dirname "$0")/.." && pwd)"
ENV_FILE=/etc/minisoar/minisoar.env
DB=/var/lib/minisoar/minisoar.db
URL=http://127.0.0.1:8000

if [ ! -f "$ENV_FILE" ]; then
  echo "Geen $ENV_FILE gevonden. Installeer eerst met: sudo bash deploy/install-demo.sh"
  exit 1
fi

echo "== 1/5 Back-up van de database"
if [ -f "$DB" ]; then
  BACKUP="/var/lib/minisoar/minisoar-backup-$(date +%Y%m%d-%H%M%S).db"
  sudo -u minisoar sqlite3 "$DB" ".backup '$BACKUP'"
  echo "   $BACKUP"
else
  echo "   nog geen database"
fi

echo "== 2/5 Code bijwerken"
rm -rf /opt/minisoar/app
cp -r "$SRC/app" /opt/minisoar/
chown -R root:root /opt/minisoar/app
chmod -R a+rX,go-w /opt/minisoar/app
/opt/minisoar/venv/bin/pip install -q -r "$SRC/requirements.txt"
/opt/minisoar/venv/bin/pip freeze > /opt/minisoar/requirements.lock

echo "== 3/5 Risicomodel"
if [ ! -f /etc/minisoar/risk.json ]; then
  install -m 640 -o root -g minisoar "$SRC/deploy/risk.json" /etc/minisoar/risk.json
  echo "   /etc/minisoar/risk.json aangemaakt met de standaardgewichten"
else
  echo "   /etc/minisoar/risk.json bestaat al, blijft ongewijzigd"
fi

echo "== 4/5 AbuseIPDB-sleutel"
if grep -q '^MINISOAR_ABUSEIPDB_KEY=.' "$ENV_FILE"; then
  echo "   al ingesteld"
else
  read -rsp "   Plak je AbuseIPDB API-sleutel en druk Enter (alleen Enter = overslaan): " KEY
  echo
  if [ -n "${KEY:-}" ]; then
    sed -i '/^MINISOAR_ABUSEIPDB_KEY=/d' "$ENV_FILE"
    printf 'MINISOAR_ABUSEIPDB_KEY=%s\n' "$KEY" >> "$ENV_FILE"
    chown root:minisoar "$ENV_FILE"
    chmod 640 "$ENV_FILE"
    echo "   opgeslagen in $ENV_FILE"
  else
    echo "   overgeslagen: CTI blijft 'niet geconfigureerd'"
  fi
  unset KEY
fi

echo "== 5/5 Dienst herstarten"
cp "$SRC/deploy/minisoar.service" /etc/systemd/system/
systemctl daemon-reload
systemctl restart minisoar
for i in $(seq 1 30); do
  curl -sf "$URL/health" >/dev/null && break
  sleep 1
done
if ! curl -sf "$URL/health" >/dev/null; then
  echo "De dienst reageert niet. Bekijk: sudo journalctl -u minisoar -n 50 --no-pager"
  exit 1
fi
journalctl -u minisoar -n 20 --no-pager | grep "Mini-SOAR gestart" | tail -n 1
echo
if [ -f /etc/nginx/sites-enabled/minisoar ]; then
  echo "Klaar. Dashboard: https://$(hostname -I | awk '{print $1}')/"
else
  echo "Klaar. Dashboard: http://$(hostname -I | awk '{print $1}'):8000/  (HTTPS: zie docs/https.md)"
fi
