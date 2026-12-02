"""Risicoscore per case (fase 3): een optelsom van 0 tot 100 met uitleg.

Elk onderdeel geeft punten en een korte uitleg, zodat het dashboard kan tonen
waarom een case laag, middel of hoog scoort. Gewichten staan in een
configuratiebestand (/etc/minisoar/risk.json); zonder bestand gelden de
standaardwaarden hieronder.

Onderdeel        max  bron
ernst             40  hoogste Wazuh-niveau in de case (niveau x 2,5)
volume            30  aantal alerts in de case
doelaccount       10  bevoorrecht account zoals root als doelgebruiker
asset             10  belang van de getroffen machine (laag/midden/hoog)
correlatie        10  andere regels van hetzelfde bron-IP op dezelfde machine
cti               20  AbuseIPDB-score, alleen voor publieke IP-adressen
Totaal wordt afgekapt op 100. Laag < 30, middel 30-59, hoog >= 60.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

DEFAULT_CONFIG: dict[str, Any] = {
    "thresholds": {"middel": 30, "hoog": 60},
    "severity": {"max": 40},
    "volume": {"steps": [[10, 30], [5, 20], [3, 10], [2, 5]]},
    "privileged_users": {"points": 10, "users": ["root", "admin", "administrator"]},
    "asset": {"default": "midden", "points": {"laag": 0, "midden": 5, "hoog": 10},
              "agents": {"ubuntu-server": "midden"}},
    "correlation": {"points": 10, "window_minutes": 60},
    "cti": {"max": 20, "max_age_days": 90, "cache_hours": 24},
}


def _merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(path: str | None) -> dict[str, Any]:
    if path and Path(path).is_file():
        return _merge(DEFAULT_CONFIG, json.loads(Path(path).read_text(encoding="utf-8")))
    return copy.deepcopy(DEFAULT_CONFIG)


def level_for(score: int, cfg: dict) -> str:
    t = cfg["thresholds"]
    if score >= t["hoog"]:
        return "hoog"
    if score >= t["middel"]:
        return "middel"
    return "laag"


def _part(key: str, label: str, points: int, maximum: int, detail: str) -> dict:
    return {"key": key, "label": label, "points": int(points), "max": int(maximum), "detail": detail}


def cti_part(case: dict, cti: dict | None, cfg: dict) -> dict:
    maximum = cfg["cti"]["max"]
    if not case.get("srcip"):
        return _part("cti", "CTI", 0, maximum, "geen bron-IP in de alerts")
    scope = case.get("srcip_scope")
    if scope != "public":
        return _part("cti", "CTI", 0, maximum,
                     "niet van toepassing: privé-adres" if scope == "private"
                     else "niet van toepassing: geen publiek adres")
    if case.get("origin") == "fixture":
        return _part("cti", "CTI", 0, maximum, "niet bevraagd: testfixture")
    if not cti:
        return _part("cti", "CTI", 0, maximum, "nog niet opgevraagd")
    status = cti.get("status")
    if status == "ok":
        score = max(0, min(100, int(cti.get("abuse_score") or 0)))
        points = (score * maximum + 50) // 100
        extra = []
        if cti.get("total_reports") is not None:
            extra.append(f"{cti['total_reports']} meldingen")
        if cti.get("country_code"):
            extra.append(str(cti["country_code"]))
        suffix = f" ({', '.join(extra)})" if extra else ""
        return _part("cti", "CTI", points, maximum, f"AbuseIPDB-score {score}/100{suffix}")
    labels = {"not_configured": "niet geconfigureerd: geen AbuseIPDB-sleutel",
              "rate_limited": "AbuseIPDB-limiet bereikt, later opnieuw",
              "error": "AbuseIPDB niet bereikbaar of fout antwoord"}
    return _part("cti", "CTI", 0, maximum, labels.get(status, "nog niet beschikbaar"))


def compute(case: dict, dstusers: list[str], correlated_rules: list[str],
            cti: dict | None, cfg: dict) -> dict:
    """case: dict met max_level, alert_count, agent_name, srcip, srcip_scope, origin."""
    parts = []

    sev_max = cfg["severity"]["max"]
    level = max(0, min(16, int(case.get("max_level") or 0)))
    sev = (level * sev_max * 2 + 16) // 32  # niveau x 2,5 bij max 40, afgerond
    parts.append(_part("ernst", "Ernst", sev, sev_max, f"hoogste Wazuh-niveau {level}"))

    count = int(case.get("alert_count") or 0)
    steps = sorted(cfg["volume"]["steps"], key=lambda s: -s[0])
    vol_max = max(p for _, p in steps) if steps else 0
    vol = next((p for n, p in steps if count >= n), 0)
    parts.append(_part("volume", "Volume", vol, vol_max,
                       f"{count} {'alert' if count == 1 else 'alerts'} in de case"))

    priv_cfg = cfg["privileged_users"]
    privileged = sorted({u for u in dstusers if u and u.lower() in {x.lower() for x in priv_cfg["users"]}})
    users_txt = ", ".join(sorted({u for u in dstusers if u})) or "onbekend"
    parts.append(_part("doelaccount", "Doelaccount", priv_cfg["points"] if privileged else 0, priv_cfg["points"],
                       f"bevoorrecht account: {', '.join(privileged)}" if privileged
                       else f"geen bevoorrecht account ({users_txt})"))

    asset_cfg = cfg["asset"]
    crit = asset_cfg["agents"].get(case.get("agent_name"), asset_cfg["default"])
    asset_points = asset_cfg["points"].get(crit, 0)
    parts.append(_part("asset", "Asset", asset_points, max(asset_cfg["points"].values()),
                       f"{case.get('agent_name')}: belang {crit}"))

    corr_cfg = cfg["correlation"]
    others = sorted(set(correlated_rules))
    parts.append(_part("correlatie", "Correlatie", corr_cfg["points"] if others else 0, corr_cfg["points"],
                       f"ook regel {', '.join(others)} van hetzelfde bron-IP" if others
                       else "geen andere regels van dit bron-IP"))

    parts.append(cti_part(case, cti, cfg))

    total = min(100, sum(p["points"] for p in parts))
    return {"score": total, "level": level_for(total, cfg), "parts": parts}
