#!/bin/bash
# Host-firewall (ufw) op de Wazuh-manager (versie 0.5). Op wazuh, met sudo.
#
# wazuh en soar zitten in hetzelfde subnet; hun onderlinge verkeer gaat niet via pfSense.
# Daarom filtert elke management-host zelf wat er binnenkomt. Uitgaand blijft open
# (o.a. de Integrator naar https://10.10.40.30, updates).
#
# Veiligheid: na het inschakelen wordt ufw na 5 minuten AUTOMATISCH weer uitgezet,
# tenzij je bevestigt dat SSH en het dashboard nog werken. Zo sluit je jezelf nooit buiten.
set -euo pipefail

ADMIN_IP="${MINISOAR_ADMIN_IP:-10.10.40.10}"
SERVERS_NET="${MINISOAR_SERVERS_NET:-10.10.30.0/24}"
ROLLBACK=minisoar-ufw-rollback

die() { echo "FOUT: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "start dit script met sudo"
[ -d /var/ossec ] || die "dit is geen Wazuh-manager (/var/ossec ontbreekt)"

if ! command -v ufw >/dev/null; then
  apt-get update -q >/dev/null
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q ufw >/dev/null
fi

echo "== 1/4 Luisterende poorten nu (ter info)"
ss -tlnH | awk '{print $4}' | sed 's/.*://' | sort -n | uniq | tr '\n' ' ' | sed 's/^/   /'; echo

echo "== 2/4 Regels"
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow from "$ADMIN_IP"   to any port 22   proto tcp comment 'Beheer: SSH'               >/dev/null
ufw allow from "$ADMIN_IP"   to any port 443  proto tcp comment 'Beheer: Wazuh-dashboard'   >/dev/null
ufw allow from "$SERVERS_NET" to any port 1514 proto tcp comment 'Wazuh-agents: events'     >/dev/null
ufw allow from "$SERVERS_NET" to any port 1515 proto tcp comment 'Wazuh-agents: registratie' >/dev/null
echo "   SSH en dashboard (443) alleen vanaf $ADMIN_IP; agents (1514, 1515) alleen vanaf $SERVERS_NET"
echo "   alles op 127.0.0.1 (indexer 9200, API 55000) blijft lokaal en wordt niet geraakt"

echo "== 3/4 Inschakelen, met automatisch terugdraaien na 5 minuten"
systemctl stop "$ROLLBACK.timer" 2>/dev/null || true
systemd-run --quiet --on-active=300 --unit="$ROLLBACK" /usr/sbin/ufw disable
ufw --force enable >/dev/null
ufw status numbered | sed 's/^/   /'

echo "== 4/4 Controle door jou"
cat <<EOT
   Test NU, terwijl dit venster openblijft:
     - een NIEUW PowerShell-venster: ssh $(logname 2>/dev/null || echo gebruiker)@$(hostname -I | awk '{print $1}')
     - de browser: https://$(hostname -I | awk '{print $1}')  (Wazuh-dashboard)
EOT
read -rp "   Werken beide? Typ ja om ufw aan te laten, iets anders om terug te draaien: " answer
if [ "$answer" = "ja" ]; then
  systemctl stop "$ROLLBACK.timer" 2>/dev/null || true
  echo "   ufw blijft aan; het automatisch terugdraaien is geannuleerd."
else
  ufw --force disable >/dev/null
  systemctl stop "$ROLLBACK.timer" 2>/dev/null || true
  echo "   ufw is weer uitgezet. Niets veranderd aan Wazuh zelf."
fi
