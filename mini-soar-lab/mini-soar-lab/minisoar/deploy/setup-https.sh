#!/bin/bash
# Mini-SOAR: HTTPS via NGINX met een eigen lab-CA (deel 15 van de handleiding).
#
#   sudo bash deploy/setup-https.sh            fase A: CA, certificaat, NGINX op 443.
#                                              Poort 8000 blijft nog open, zodat Wazuh blijft werken.
#   sudo bash deploy/setup-https.sh --finish   fase B: pas NADAT Wazuh via HTTPS stuurt:
#                                              Uvicorn alleen op 127.0.0.1, poort 8000 dicht.
#   sudo bash deploy/setup-https.sh --renew    alleen een nieuw servercertificaat (zelfde CA).
#
# De CA-sleutel blijft op soar in /root/minisoar-ca (alleen root). De CA mag dankzij
# name constraints alleen certificaten uitgeven voor het management-netwerk en 'soar'.
set -euo pipefail

SOAR_IP="${MINISOAR_IP:-10.10.40.30}"
WAZUH_IP="${MINISOAR_WAZUH_IP:-10.10.40.20}"
ADMIN_IP="${MINISOAR_ADMIN_IP:-10.10.40.10}"
CA_DIR="${MINISOAR_CA_DIR:-/root/minisoar-ca}"
TLS_DIR="${MINISOAR_TLS_DIR:-/etc/minisoar/tls}"
ENV_FILE=/etc/minisoar/minisoar.env
SRC="$(cd "$(dirname "$0")/.." && pwd)"
NET="${SOAR_IP%.*}.0"

die() { echo "FOUT: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "start dit script met sudo"

make_ca() {
  if [ -s "$CA_DIR/ca.key" ] && [ -s "$CA_DIR/ca.crt" ]; then
    echo "   lab-CA bestaat al: $CA_DIR/ca.crt"
    return
  fi
  install -d -m 0700 "$CA_DIR"
  ( umask 077
    openssl req -x509 -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 \
      -days 825 -subj "/O=Mini-SOAR lab/CN=Mini-SOAR lab CA" \
      -keyout "$CA_DIR/ca.key" -out "$CA_DIR/ca.crt" \
      -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
      -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -addext "nameConstraints=critical,permitted;IP:$NET/255.255.255.0,permitted;DNS:soar" \
      >/dev/null 2>&1 )
  chmod 600 "$CA_DIR/ca.key"; chmod 644 "$CA_DIR/ca.crt"
  echo "   lab-CA aangemaakt (geldig 825 dagen, alleen voor $NET/24 en 'soar')"
}

make_server_cert() {
  install -d -m 0755 "$TLS_DIR"
  local tmp; tmp="$(mktemp -d)"
  ( umask 077
    openssl req -new -nodes -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 \
      -subj "/O=Mini-SOAR lab/CN=soar" -keyout "$tmp/server.key" -out "$tmp/server.csr" >/dev/null 2>&1
    printf '%s\n' "basicConstraints=critical,CA:FALSE" "keyUsage=critical,digitalSignature" \
      "extendedKeyUsage=serverAuth" "subjectAltName=IP:$SOAR_IP,DNS:soar" > "$tmp/ext.cnf"
    openssl x509 -req -in "$tmp/server.csr" -CA "$CA_DIR/ca.crt" -CAkey "$CA_DIR/ca.key" \
      -set_serial "0x$(openssl rand -hex 16)" -days 397 -sha256 -extfile "$tmp/ext.cnf" \
      -out "$tmp/server.crt" >/dev/null 2>&1 )
  openssl verify -CAfile "$CA_DIR/ca.crt" "$tmp/server.crt" >/dev/null || { rm -rf "$tmp"; die "nieuw certificaat niet geldig"; }
  install -m 600 -o root -g root "$tmp/server.key" "$TLS_DIR/server.key"
  install -m 644 -o root -g root "$tmp/server.crt" "$TLS_DIR/server.crt"
  install -m 644 -o root -g root "$CA_DIR/ca.crt" "$TLS_DIR/ca.crt"
  rm -rf "$tmp"
  echo "   servercertificaat voor IP:$SOAR_IP en DNS:soar (geldig 397 dagen)"
}

show_ca() {
  echo
  echo "Vingerafdrukken van de lab-CA. Vergelijk ze bij het importeren op Windows en op wazuh:"
  echo "   SHA-1   (Windows toont deze): $(openssl x509 -in "$TLS_DIR/ca.crt" -noout -fingerprint -sha1 | cut -d= -f2)"
  echo "   SHA-256: $(openssl x509 -in "$TLS_DIR/ca.crt" -noout -fingerprint -sha256 | cut -d= -f2)"
}

wait_health() {  # url, extra curl-opties
  local url="$1"; shift
  for _ in $(seq 1 20); do
    [ "$(curl -s -o /dev/null -w '%{http_code}' "$@" "$url" || true)" = "200" ] && return 0
    sleep 1
  done
  return 1
}

phase_a() {
  [ -f "$ENV_FILE" ] || die "$ENV_FILE ontbreekt; installeer eerst de Mini-SOAR"
  systemctl is-active --quiet minisoar || die "de dienst minisoar draait niet"

  echo "== 1/5 NGINX installeren"
  if ! command -v nginx >/dev/null; then
    apt-get update -q >/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q nginx >/dev/null
  fi
  nginx -v 2>&1 | sed 's/^/   /'

  echo "== 2/5 Lab-CA en servercertificaat"
  make_ca
  if [ -s "$TLS_DIR/server.crt" ] && openssl x509 -in "$TLS_DIR/server.crt" -noout -checkend $((30*86400)) >/dev/null \
     && openssl x509 -in "$TLS_DIR/server.crt" -noout -ext subjectAltName 2>/dev/null | grep -q "IP Address:$SOAR_IP"; then
    echo "   servercertificaat bestaat al en is nog minstens 30 dagen geldig"
  else
    make_server_cert
  fi

  echo "== 3/5 NGINX configureren"
  sed "s/@SOAR_IP@/$SOAR_IP/g" "$SRC/deploy/nginx/minisoar.conf" > /etc/nginx/sites-available/minisoar
  ln -sf /etc/nginx/sites-available/minisoar /etc/nginx/sites-enabled/minisoar
  rm -f /etc/nginx/sites-enabled/default        # de standaardsite van NGINX (poort 80) niet gebruiken
  nginx -t 2>&1 | sed 's/^/   /'
  systemctl enable nginx >/dev/null 2>&1
  systemctl restart nginx

  echo "== 4/5 Firewall (ufw)"
  if ufw status | grep -q "Status: active"; then
    ufw allow from "$WAZUH_IP" to any port 443 proto tcp comment 'Wazuh -> Mini-SOAR (HTTPS)' >/dev/null
    ufw allow from "$ADMIN_IP" to any port 443 proto tcp comment 'Beheer -> Mini-SOAR (HTTPS)' >/dev/null
    echo "   443 toegelaten vanaf $WAZUH_IP en $ADMIN_IP; 8000 blijft voorlopig open"
  else
    echo "   ufw is niet actief: niets aangepast"
  fi

  echo "== 5/5 Controle"
  wait_health "https://$SOAR_IP/health" --cacert "$TLS_DIR/ca.crt" || die "https://$SOAR_IP/health antwoordt niet met 200"
  echo "   https://$SOAR_IP/health: 200, certificaat geldig voor de lab-CA"
  show_ca
  cat <<EOT

Klaar met fase A. Volgende stappen (handleiding deel 15):
  1. Windows: de lab-CA importeren en https://$SOAR_IP openen.
  2. wazuh: de lab-CA als /var/ossec/etc/minisoar-ca.pem, het nieuwe custom-minisoar,
     en in ossec.conf beide hook_url's naar https://$SOAR_IP/api/v1/alerts.
  3. Een test-alert sturen en controleren dat die via HTTPS binnenkomt.
  4. Dan pas: sudo bash deploy/setup-https.sh --finish
EOT
}

phase_b() {
  [ -f /etc/nginx/sites-enabled/minisoar ] || die "fase A is nog niet uitgevoerd"
  wait_health "https://$SOAR_IP/health" --cacert "$TLS_DIR/ca.crt" || die "HTTPS werkt niet; eerst fase A herstellen"

  echo "== 1/3 Komt Wazuh al via HTTPS binnen?"
  if grep -qE "^${WAZUH_IP//./\\.} .*\"POST /api/v1/alerts[^\"]*\" (200|201) " /var/log/nginx/access.log 2>/dev/null; then
    echo "   ja: $(grep -cE "^${WAZUH_IP//./\\.} .*\"POST /api/v1/alerts" /var/log/nginx/access.log) alert(s) van $WAZUH_IP via HTTPS ontvangen"
  elif [ "${1:-}" = "--force" ]; then
    echo "   nog geen alert van $WAZUH_IP via HTTPS gezien; toch verder (--force)"
  else
    die "nog geen alert van $WAZUH_IP via HTTPS ontvangen. Stel eerst Wazuh in (deel 15) en stuur een test-alert. Wie zeker is: --finish --force"
  fi

  echo "== 2/3 Uvicorn alleen op 127.0.0.1"
  sed -i '/^MINISOAR_BIND=/d' "$ENV_FILE"
  echo "MINISOAR_BIND=127.0.0.1" >> "$ENV_FILE"
  cp "$SRC/deploy/minisoar.service" /etc/systemd/system/
  systemctl daemon-reload
  systemctl restart minisoar
  wait_health "http://127.0.0.1:8000/health" || die "de dienst start niet; zie journalctl -u minisoar"
  wait_health "https://$SOAR_IP/health" --cacert "$TLS_DIR/ca.crt" || die "HTTPS werkt niet meer na de herstart"
  echo "   Uvicorn luistert op 127.0.0.1:8000; https://$SOAR_IP werkt"

  echo "== 3/3 Poort 8000 dicht in ufw"
  if ufw status | grep -q "Status: active"; then
    while n="$(ufw status numbered | sed -n 's/^\[ *\([0-9]*\)\] 8000.*/\1/p' | head -n 1)"; [ -n "$n" ]; do
      ufw --force delete "$n" >/dev/null
    done
    echo "   regels voor 8000 verwijderd"
  fi
  if [ "$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 3 "http://$SOAR_IP:8000/health" || true)" = "000" ]; then
    echo "   http://$SOAR_IP:8000 is niet meer bereikbaar: OK"
  else
    die "http://$SOAR_IP:8000 antwoordt nog"
  fi
  echo
  echo "Klaar. Controleer nu met: sudo bash deploy/appsec-check.sh"
}

case "${1:-}" in
  "")       phase_a ;;
  --finish) phase_b "${2:-}" ;;
  --renew)  make_server_cert; systemctl reload nginx; show_ca ;;
  *)        die "onbekende optie: $1 (geldig: --finish, --finish --force, --renew)" ;;
esac
