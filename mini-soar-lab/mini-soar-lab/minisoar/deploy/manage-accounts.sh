#!/bin/bash
# Mini-SOAR: persoonlijke accounts beheren (versie 0.5). Op soar, met sudo.
#
#   sudo bash deploy/manage-accounts.sh add <naam> <rol>    rol: admin | analist | lezer
#   sudo bash deploy/manage-accounts.sh rotate <naam>        nieuw token, het oude werkt niet meer
#   sudo bash deploy/manage-accounts.sh remove <naam>
#   sudo bash deploy/manage-accounts.sh list
#
# Het token wordt ÉÉN keer getoond en nergens opgeslagen; in /etc/minisoar/accounts.json
# staat alleen de SHA-256 ervan. Geef het token door zonder chat of e-mail (zie docs/accounts.md).
set -euo pipefail

ACCOUNTS="${MINISOAR_ACCOUNTS:-/etc/minisoar/accounts.json}"
APP=/opt/minisoar/app
URL=http://127.0.0.1:8000

die() { echo "FOUT: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || die "start dit script met sudo"
[ -f "$APP/accounts.py" ] || die "$APP/accounts.py ontbreekt: installeer eerst versie 0.5 met update.sh"

# Het JSON-bestand wordt in Python bewerkt en met de code van de Mini-SOAR zelf gecontroleerd,
# zodat een fout bestand de dienst nooit kan laten falen. Het token gaat niet via de opdrachtregel.
edit() {
  python3 -I - "$ACCOUNTS" "$APP" "$@" <<'PY'
import json, os, secrets, shutil, sys, tempfile
path, app, action, *args = sys.argv[1:]
sys.path.insert(0, app)
import accounts

doc = {"accounts": []}
if os.path.isfile(path):
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)
accounts.parse_accounts(doc)
entries = doc["accounts"]
by_name = {e["naam"]: e for e in entries}
token = None

if action == "list":
    if not entries:
        print("   (nog geen persoonlijke accounts)")
    for e in entries:
        print(f"   {e['naam']:<20} {e['rol']}")
    sys.exit(0)
elif action == "add":
    name, role = args
    if name in by_name:
        sys.exit(f"FOUT: account {name} bestaat al (gebruik rotate voor een nieuw token)")
    token = secrets.token_hex(32)
    entries.append({"naam": name, "rol": role, "token_sha256": accounts.token_hash(token)})
elif action == "rotate":
    (name,) = args
    if name not in by_name:
        sys.exit(f"FOUT: account {name} bestaat niet")
    token = secrets.token_hex(32)
    by_name[name]["token_sha256"] = accounts.token_hash(token)
elif action == "remove":
    (name,) = args
    if name not in by_name:
        sys.exit(f"FOUT: account {name} bestaat niet")
    doc["accounts"] = [e for e in entries if e["naam"] != name]
else:
    sys.exit(f"FOUT: onbekende actie {action}")

try:
    accounts.parse_accounts(doc)          # zelfde controle als bij het starten van de dienst
except accounts.AccountError as exc:
    sys.exit(f"FOUT: {exc}")
fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".accounts.")
with os.fdopen(fd, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2, ensure_ascii=False)
    f.write("\n")
os.chmod(tmp, 0o640)
shutil.chown(tmp, "root", "minisoar")
os.replace(tmp, path)
if token:
    print(token)
PY
}

restart_and_check() {
  systemctl restart minisoar
  for _ in $(seq 1 20); do
    curl -sf "$URL/health" >/dev/null && return 0
    sleep 1
  done
  die "de dienst start niet; zie: sudo journalctl -u minisoar -n 30 --no-pager"
}

whoami_with() {  # token via stdin naar curl, niet op de opdrachtregel
  printf 'Authorization: Bearer %s\n' "$1" | curl -s -H @- "$URL/api/v1/whoami"
}

show_token() {
  local name="$1" token="$2" line
  echo
  echo "  +--------------------------------------------------------------------+"
  for line in "Persoonlijk token voor $name:" "" "$token" "" \
              "Wordt NIET opnieuw getoond. Bewaar het in een wachtwoordbeheerder." \
              "Nooit in chat, e-mail, Git of een screenshot. Daarna: clear"; do
    printf '  | %-66s |\n' "$line"
  done
  echo "  +--------------------------------------------------------------------+"
}

action="${1:-}"
case "$action" in
  add)
    [ $# -eq 3 ] || die "gebruik: add <naam> <rol>   (rol: admin | analist | lezer)"
    token="$(edit add "$2" "$3")"
    restart_and_check
    echo "== Account $2 ($3) aangemaakt. Controle met het nieuwe token:"
    echo "   $(whoami_with "$token")"
    show_token "$2" "$token"
    unset token
    ;;
  rotate)
    [ $# -eq 2 ] || die "gebruik: rotate <naam>"
    token="$(edit rotate "$2")"
    restart_and_check
    echo "== Nieuw token voor $2; het oude werkt niet meer. Controle:"
    echo "   $(whoami_with "$token")"
    show_token "$2" "$token"
    unset token
    ;;
  remove)
    [ $# -eq 2 ] || die "gebruik: remove <naam>"
    edit remove "$2"
    restart_and_check
    echo "== Account $2 verwijderd; zijn token werkt niet meer."
    ;;
  list)
    echo "== Persoonlijke accounts in $ACCOUNTS"
    edit list
    ;;
  *)
    die "gebruik: add <naam> <rol> | rotate <naam> | remove <naam> | list"
    ;;
esac
