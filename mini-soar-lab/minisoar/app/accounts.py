"""Persoonlijke accounts voor analisten (versie 0.5).

Elke analist heeft een eigen token. De Mini-SOAR bewaart alleen de SHA-256 van dat token,
in /etc/minisoar/accounts.json (beheerd met deploy/manage-accounts.sh). Zo staat in de
audittrail wie een blokkering voorstelde, goedkeurde, weigerde of ophief.

Rollen:
  lezer    alleen lezen (cases, alerts, acties)
  analist  lezen, CTI opvragen, blokkeringen voorstellen, goedkeuren, weigeren, opheffen;
           een EIGEN handmatig voorstel goedkeuren mag niet (vier-ogenprincipe)
  admin    alles wat een analist mag, en mag het vier-ogenprincipe overschrijven
           (dat staat dan uitdrukkelijk in de audittrail)

Het gedeelde MINISOAR_ADMIN_TOKEN blijft bestaan als noodtoegang ("gedeeld-admin"),
maar zodra er persoonlijke accounts zijn, wordt het alleen nog aanvaard vanaf soar zelf
(127.0.0.1), niet over het netwerk.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass

ROLES: dict[str, frozenset[str]] = {
    "lezer": frozenset({"lezen"}),
    "analist": frozenset({"lezen", "cti", "respons"}),
    "admin": frozenset({"lezen", "cti", "respons", "vier-ogen-overschrijven"}),
}
SHARED_NAME = "gedeeld-admin"
# Namen die al een betekenis hebben in de audittrail.
RESERVED_NAMES = frozenset({"systeem", "analist", SHARED_NAME})
NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
HASH_RE = re.compile(r"^[0-9a-f]{64}$")
LOCAL_HOSTS = frozenset({"127.0.0.1", "::1"})


class AccountError(ValueError):
    pass


@dataclass(frozen=True)
class Account:
    name: str
    role: str

    def can(self, permission: str) -> bool:
        return permission in ROLES.get(self.role, frozenset())


def token_hash(token: str) -> str:
    # Tokens zijn 256 bit willekeurig: een snelle hash volstaat (geen wachtwoorden).
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def parse_accounts(data: object) -> list[tuple[Account, str]]:
    if not isinstance(data, dict) or not isinstance(data.get("accounts"), list):
        raise AccountError('verwacht {"accounts": [...]}')
    out: list[tuple[Account, str]] = []
    names: set[str] = set()
    hashes: set[str] = set()
    for i, entry in enumerate(data["accounts"]):
        if not isinstance(entry, dict):
            raise AccountError(f"account {i}: geen object")
        name, role, digest = entry.get("naam"), entry.get("rol"), entry.get("token_sha256")
        if not isinstance(name, str) or not NAME_RE.match(name) or name in RESERVED_NAMES:
            raise AccountError(f"account {i} ({name!r}): ongeldige of gereserveerde naam "
                               "(kleine letters, cijfers, - of _; niet systeem, analist of gedeeld-admin)")
        if role not in ROLES:
            raise AccountError(f"account {name}: onbekende rol (geldig: {', '.join(ROLES)})")
        if not isinstance(digest, str) or not HASH_RE.match(digest):
            raise AccountError(f"account {name}: token_sha256 moet 64 hex-tekens zijn")
        if name in names or digest in hashes:
            raise AccountError(f"account {name}: naam of token komt twee keer voor")
        names.add(name)
        hashes.add(digest)
        out.append((Account(name, role), digest))
    return out


def load_accounts(path: str) -> list[tuple[Account, str]]:
    """Leest het accountbestand. Bestaat het niet, dan zijn er geen persoonlijke accounts."""
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8") as f:
        return parse_accounts(json.load(f))


def authenticate(token: str, accounts: list[tuple[Account, str]], shared_token: str | None,
                 client_host: str | None) -> Account | None:
    """Zoekt het account bij een token. Alle accounts worden altijd vergeleken (constante tijd)."""
    if not token:
        return None
    digest = token_hash(token)
    found: Account | None = None
    for account, expected in accounts:
        if hmac.compare_digest(digest, expected):
            found = account
    if found:
        return found
    if shared_token and hmac.compare_digest(token.encode(), shared_token.encode()):
        # Noodtoegang: met persoonlijke accounts alleen nog vanaf soar zelf.
        if not accounts or (client_host in LOCAL_HOSTS):
            return Account(SHARED_NAME, "admin")
    return None
