"""CTI-verrijking via AbuseIPDB (fase 3).

Alleen voor publieke IP-adressen en alleen voor echte Wazuh-alerts; privé-
adressen en testfixtures worden nooit naar buiten gestuurd. Antwoorden worden
gecachet, zodat hetzelfde IP niet bij elke alert opnieuw wordt opgevraagd.
De API-sleutel wordt nooit gelogd of opgeslagen in de database.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

log = logging.getLogger("minisoar.cti")

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
TIMEOUT_SECONDS = 8


def is_public(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def abuseipdb_check(ip: str, key: str, max_age_days: int = 90, opener=urllib.request.urlopen) -> dict:
    """Geeft altijd een dict met minstens 'status' terug: ok, not_configured,
    rate_limited of error. Gooit geen uitzonderingen."""
    base = {"ip": ip, "provider": "abuseipdb", "fetched_at": _now_iso()}
    if not key:
        return {**base, "status": "not_configured"}
    if not is_public(ip):
        return {**base, "status": "error", "error": "geen publiek IP-adres"}

    query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": max(1, min(365, int(max_age_days)))})
    # Vaste https-URL van AbuseIPDB; alleen de querystring varieert (urlencode).
    req = urllib.request.Request(f"{ABUSEIPDB_URL}?{query}", method="GET",  # nosec B310
                                 headers={"Key": key, "Accept": "application/json",
                                          "User-Agent": "minisoar/0.3"})
    try:
        with opener(req, timeout=TIMEOUT_SECONDS) as resp:
            payload = json.loads(resp.read(200_000).decode("utf-8"))
    except urllib.error.HTTPError as exc:
        status = "rate_limited" if exc.code == 429 else "error"
        log.warning("AbuseIPDB %s voor %s: HTTP %s", status, ip, exc.code)
        return {**base, "status": status, "error": f"HTTP {exc.code}"}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        log.warning("AbuseIPDB niet bereikbaar voor %s: %s", ip, getattr(exc, "reason", exc))
        return {**base, "status": "error", "error": str(getattr(exc, "reason", exc))[:200]}

    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict) or "abuseConfidenceScore" not in data:
        return {**base, "status": "error", "error": "onverwacht antwoord"}

    def _int(v):
        try:
            return int(v)
        except (TypeError, ValueError):
            return None

    return {
        **base,
        "status": "ok",
        "abuse_score": _int(data.get("abuseConfidenceScore")),
        "total_reports": _int(data.get("totalReports")),
        "country_code": (data.get("countryCode") or None),
        "isp": (data.get("isp") or None),
        "usage_type": (data.get("usageType") or None),
        "last_reported_at": (data.get("lastReportedAt") or None),
        "is_whitelisted": bool(data.get("isWhitelisted")),
    }
