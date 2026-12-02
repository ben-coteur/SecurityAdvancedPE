"""Samenbrengen van opslag, CTI en risicomodel (fase 3)."""
from __future__ import annotations

import logging
import sqlite3
from typing import Any, Callable

import cti
import risk
import store

log = logging.getLogger("minisoar.scoring")


def rescore(conn: sqlite3.Connection, case_id: int, cfg: dict) -> list[dict[str, Any]]:
    """Herberekent de score van de case en van gerelateerde cases (zelfde
    origin, agent en bron-IP), want een nieuwe regel verandert hun correlatie."""
    results = []
    for cid in store.related_case_ids(conn, case_id):
        inp = store.risk_inputs(conn, cid, cfg["correlation"]["window_minutes"])
        if inp is None:
            continue
        result = risk.compute(inp["case"], inp["dstusers"], inp["correlated_rules"], inp["cti"], cfg)
        store.save_risk(conn, cid, result)
        results.append({"case_id": cid, "score": result["score"], "level": result["level"]})
    return results


def rescore_all_open(conn: sqlite3.Connection, cfg: dict) -> int:
    n = 0
    for cid in store.open_case_ids(conn):
        inp = store.risk_inputs(conn, cid, cfg["correlation"]["window_minutes"])
        if inp:
            store.save_risk(conn, cid, risk.compute(inp["case"], inp["dstusers"], inp["correlated_rules"],
                                                    inp["cti"], cfg))
            n += 1
    return n


def needs_cti(origin: str, srcip: str | None) -> bool:
    """Alleen echte Wazuh-alerts met een publiek bron-IP gaan naar buiten."""
    return origin == "wazuh" and cti.is_public(srcip)


def enrich_ip(conn: sqlite3.Connection, ip: str, key: str, cfg: dict,
              check: Callable[..., dict] = cti.abuseipdb_check, force: bool = False) -> dict[str, Any]:
    """Geeft het CTI-record voor een publiek IP, uit de cache als die vers is."""
    cached = store.cti_get(conn, ip)
    if not force and store.cti_is_fresh(cached, cfg["cti"]["cache_hours"]):
        return cached
    rec = check(ip, key, cfg["cti"]["max_age_days"])
    # Een fout overschrijft geen eerder geldig resultaat.
    if rec["status"] != "ok" and cached and cached.get("status") == "ok":
        log.info("CTI voor %s mislukt (%s); vorige waarde blijft", ip, rec["status"])
        return cached
    store.cti_put(conn, rec)
    log.info("CTI %s voor %s: score=%s", rec["status"], ip, rec.get("abuse_score"))
    return store.cti_get(conn, ip)
