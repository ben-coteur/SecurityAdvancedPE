#!/bin/bash
# Mini-SOAR fase 4: SSH-koppeling naar pfSense instellen en de beperking testen.
# Gebruik op soar (vanuit de uitgepakte map):  sudo bash deploy/setup-response.sh
# Voorwaarden op pfSense: SSH aan (alleen publieke sleutels) en /usr/local/sbin/soar-blocklist geplaatst.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Start dit script met sudo: sudo bash deploy/setup-response.sh"
  exit 1
fi

PF_HOST="${PF_HOST:-10.10.40.1}"
PF_USER="${PF_USER:-admin}"
SOAR_IP="${SOAR_IP:-10.10.40.30}"
KEY=/etc/minisoar/pfsense_ed25519
KH=/etc/minisoar/pfsense_known_hosts
URL=http://127.0.0.1:8000

run() {
  sudo -u minisoar env HOME=/var/lib/minisoar ssh -F /dev/null -i "$KEY" -o BatchMode=yes -o IdentitiesOnly=yes \
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$KH" -o ConnectTimeout=5 -o LogLevel=ERROR \
    "$PF_USER@$PF_HOST" "$@" 2>&1 || true
}

disable() {
  rm -f "$KH"
  systemctl restart minisoar || true
  echo "De koppeling is uitgeschakeld (known_hosts verwijderd)."
}

echo "== 1/4 Sleutel voor de Mini-SOAR"
if [ ! -f "$KEY" ]; then
  ssh-keygen -q -t ed25519 -N "" -C "minisoar@soar" -f "$KEY"
  echo "   nieuwe sleutel gemaakt"
else
  echo "   bestaande sleutel gebruikt"
fi
chown minisoar:minisoar "$KEY"
chmod 600 "$KEY"
chmod 644 "$KEY.pub"

echo "== 2/4 Hostsleutel van pfSense ophalen"
if ! ssh-keyscan -T 5 -t ed25519 "$PF_HOST" 2>/dev/null > "$KH.new" || [ ! -s "$KH.new" ]; then
  rm -f "$KH.new"
  echo "   pfSense antwoordt niet op SSH ($PF_HOST:22). Zet SSH aan in pfSense en probeer opnieuw."
  exit 1
fi
mv "$KH.new" "$KH"
chown root:minisoar "$KH"
chmod 640 "$KH"
echo "   vingerafdruk: $(ssh-keygen -l -f "$KH" | awk '{print $2}')"

echo "== 3/4 Sleutel in pfSense zetten"
LINE="command=\"/usr/local/sbin/soar-blocklist\",from=\"$SOAR_IP\",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding $(cat "$KEY.pub")"
echo
echo "   Kopieer de VOLLEDIGE regel hieronder (één regel) en plak ze in pfSense bij"
echo "   System > User Manager > admin > Authorized SSH Keys, en klik Save:"
echo
echo "$LINE"
echo
read -rp "   Druk Enter zodra de regel in pfSense is opgeslagen... " _

echo "== 4/4 Testen"
OUT="$(run list)"
if [ "$(printf '%s\n' "$OUT" | tail -n 1)" != "OK list" ]; then
  echo "   FOUT: 'list' werkt niet. Antwoord van pfSense:"
  printf '%s\n' "$OUT" | sed 's/^/     /'
  disable
  exit 1
fi
echo "   list: OK (inhoud SOAR_BLOCKLIST: $(printf '%s\n' "$OUT" | sed '$d' | tr '\n' ' '))"

OUT="$(run id)"
if ! printf '%s\n' "$OUT" | grep -q "ERROR onbekende opdracht"; then
  echo "   GEVAAR: de sleutel kan meer dan soar-blocklist uitvoeren. Antwoord op 'id':"
  printf '%s\n' "$OUT" | sed 's/^/     /'
  echo "   Verwijder de sleutel meteen in pfSense (User Manager > admin)."
  disable
  exit 1
fi
echo "   andere opdrachten geweigerd: OK"

OUT="$(run add 10.10.40.10)"
if ! printf '%s\n' "$OUT" | grep -q "ERROR IP niet toegestaan"; then
  echo "   GEVAAR: een management-adres werd niet geweigerd: $OUT"
  disable
  exit 1
fi
echo "   management-adres geweigerd: OK"

systemctl restart minisoar
for i in $(seq 1 30); do
  curl -sf "$URL/health" >/dev/null && break
  sleep 1
done
journalctl -u minisoar -n 20 --no-pager | grep "Mini-SOAR gestart" | tail -n 1
echo
echo "Klaar. De Mini-SOAR kan nu na goedkeuring blokkeren via SOAR_BLOCKLIST."
