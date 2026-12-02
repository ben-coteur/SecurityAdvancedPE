"""SQLite-opslag, deduplicatie, CTI-cache en risicoscore (Mini-SOAR fase 1-3).

Twee niveaus van deduplicatie:
1. Exact: dezelfde Wazuh alert-id (per origin en manager) wordt nooit twee
   keer opgeslagen. Een herhaalde levering geeft 'duplicate'.
2. Case: alerts met dezelfde origin + agent + regel + bron-IP binnen het
   dedup-venster komen in dezelfde open case; alert_count telt mee.
   Dat is onze eigen teller per bron-IP, omdat rule.firedtimes daar niet
   betrouwbaar voor is.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

from models import WazuhAlert

SCHEMA_VERSION = 4

SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id               INTEGER PRIMARY KEY,
    origin           TEXT    NOT NULL CHECK (origin IN ('wazuh', 'fixture')),
    dedup_key        TEXT    NOT NULL,
    status           TEXT    NOT NULL DEFAULT 'open',
    rule_id          TEXT    NOT NULL,
    rule_description TEXT    NOT NULL DEFAULT '',
    agent_name       TEXT    NOT NULL,
    srcip            TEXT,
    srcip_scope      TEXT    NOT NULL,
    first_seen       TEXT    NOT NULL,
    last_seen        TEXT    NOT NULL,
    alert_count      INTEGER NOT NULL DEFAULT 1,
    max_level        INTEGER NOT NULL,
    created_at       TEXT    NOT NULL,
    updated_at       TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_cases_key ON cases (dedup_key, status, last_seen);

CREATE TABLE IF NOT EXISTS alerts (
    id               INTEGER PRIMARY KEY,
    origin           TEXT    NOT NULL CHECK (origin IN ('wazuh', 'fixture')),
    wazuh_alert_id   TEXT    NOT NULL,
    manager_name     TEXT    NOT NULL DEFAULT '',
    case_id          INTEGER NOT NULL REFERENCES cases (id),
    alert_ts         TEXT    NOT NULL,
    received_at      TEXT    NOT NULL,
    rule_id          TEXT    NOT NULL,
    rule_level       INTEGER NOT NULL,
    rule_description TEXT    NOT NULL DEFAULT '',
    rule_groups      TEXT    NOT NULL,
    mitre_ids        TEXT    NOT NULL,
    agent_id         TEXT    NOT NULL,
    agent_name       TEXT    NOT NULL,
    agent_ip         TEXT,
    srcip            TEXT,
    srcip_scope      TEXT    NOT NULL,
    dstuser          TEXT,
    location         TEXT    NOT NULL DEFAULT '',
    full_log         TEXT    NOT NULL DEFAULT '',
    was_wrapped      INTEGER NOT NULL DEFAULT 0,
    raw_sha256       TEXT    NOT NULL,
    raw_json         TEXT    NOT NULL,
    UNIQUE (origin, manager_name, wazuh_alert_id)
);
CREATE INDEX IF NOT EXISTS ix_alerts_case ON alerts (case_id);

CREATE TABLE IF NOT EXISTS cti_cache (
    ip               TEXT    PRIMARY KEY,
    provider         TEXT    NOT NULL,
    status           TEXT    NOT NULL,
    abuse_score      INTEGER,
    total_reports    INTEGER,
    country_code     TEXT,
    isp              TEXT,
    usage_type       TEXT,
    last_reported_at TEXT,
    is_whitelisted   INTEGER,
    error            TEXT,
    fetched_at       TEXT    NOT NULL
);

-- fase 4: responsacties met audittrail
CREATE TABLE IF NOT EXISTS actions (
    id               INTEGER PRIMARY KEY,
    case_id          INTEGER NOT NULL REFERENCES cases (id),
    ip               TEXT    NOT NULL,
    kind             TEXT    NOT NULL DEFAULT 'block',
    status           TEXT    NOT NULL CHECK (status IN
                     ('voorgesteld', 'bezig', 'actief', 'verlopen', 'opgeheven', 'geweigerd', 'mislukt')),
    proposed_by      TEXT    NOT NULL,
    reason           TEXT    NOT NULL,
    risk_score       INTEGER,
    duration_minutes INTEGER NOT NULL,
    created_at       TEXT    NOT NULL,
    decided_at       TEXT,
    activated_at     TEXT,
    expires_at       TEXT,
    ended_at         TEXT,
    last_error       TEXT,
    decided_by       TEXT,
    ended_by         TEXT
);
-- Per IP hoogstens één open actie (voorgesteld, bezig of actief).
CREATE UNIQUE INDEX IF NOT EXISTS ux_actions_open_ip ON actions (ip)
    WHERE status IN ('voorgesteld', 'bezig', 'actief');
CREATE INDEX IF NOT EXISTS ix_actions_case ON actions (case_id);

CREATE TABLE IF NOT EXISTS action_events (
    id               INTEGER PRIMARY KEY,
    action_id        INTEGER NOT NULL REFERENCES actions (id),
    ts               TEXT    NOT NULL,
    event            TEXT    NOT NULL,
    detail           TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_action_events_action ON action_events (action_id);
"""

# Kolommen die in schemaversie 2 aan cases zijn toegevoegd (fase 3).
CASE_RISK_COLUMNS = {
    "risk_score": "INTEGER",
    "risk_level": "TEXT",
    "risk_breakdown": "TEXT",
    "risk_updated_at": "TEXT",
}
# Versie 4: wie een actie goedkeurde/weigerde en wie ze ophief (persoonlijke accounts).
ACTION_ACTOR_COLUMNS = {
    "decided_by": "TEXT",
    "ended_by": "TEXT",
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds")


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=5, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 5000")
    return conn


def init_db(path: str) -> None:
    conn = connect(path)
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
        # Migratie: bestaande databases uit fase 1/2 krijgen de risicokolommen.
        existing = {r["name"] for r in conn.execute("PRAGMA table_info(cases)")}
        for col, typ in CASE_RISK_COLUMNS.items():
            if col not in existing:
                # Kolomnaam en type komen uit de vaste lijst CASE_RISK_COLUMNS, nooit uit invoer.
                conn.execute(f"ALTER TABLE cases ADD COLUMN {col} {typ}")  # nosec B608
        existing_actions = {r[1] for r in conn.execute("PRAGMA table_info(actions)")}
        for col, typ in ACTION_ACTOR_COLUMNS.items():
            if col not in existing_actions:
                # Kolomnaam en type komen uit de vaste lijst ACTION_ACTOR_COLUMNS, nooit uit invoer.
                conn.execute(f"ALTER TABLE actions ADD COLUMN {col} {typ}")  # nosec B608
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")  # nosec B608 - vaste integer
    finally:
        conn.close()


def dedup_key(origin: str, alert: WazuhAlert) -> str:
    return "|".join([origin, alert.agent.name, alert.rule.id, alert.data.srcip or "-"])


def ingest(
    conn: sqlite3.Connection,
    origin: str,
    alert: WazuhAlert,
    alert_dict: dict[str, Any],
    was_wrapped: bool,
    window_seconds: int,
) -> dict[str, Any]:
    raw_json = json.dumps(alert_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    raw_sha256 = hashlib.sha256(raw_json.encode()).hexdigest()
    now = _iso(_now())
    ts = alert.timestamp
    key = dedup_key(origin, alert)

    conn.execute("BEGIN IMMEDIATE")
    try:
        dup = conn.execute(
            "SELECT id, case_id FROM alerts WHERE origin=? AND manager_name=? AND wazuh_alert_id=?",
            (origin, alert.manager.name, alert.id),
        ).fetchone()
        if dup:
            conn.execute("ROLLBACK")
            return {"result": "duplicate", "alert_row_id": dup["id"], "case_id": dup["case_id"]}

        # Zoek een open case waarvan [first_seen - venster, last_seen + venster]
        # deze alert bevat. Werkt ook voor alerts die te laat binnenkomen.
        # ISO-strings in UTC met vast formaat zijn lexicografisch vergelijkbaar.
        window = timedelta(seconds=window_seconds)
        case = conn.execute(
            "SELECT id, first_seen, last_seen FROM cases "
            "WHERE dedup_key=? AND status='open' AND first_seen <= ? AND last_seen >= ? "
            "ORDER BY last_seen DESC LIMIT 1",
            (key, _iso(ts + window), _iso(ts - window)),
        ).fetchone()

        if case:
            first = min(datetime.fromisoformat(case["first_seen"]), ts)
            last = max(datetime.fromisoformat(case["last_seen"]), ts)
            conn.execute(
                "UPDATE cases SET first_seen=?, last_seen=?, alert_count=alert_count+1, "
                "max_level=MAX(max_level, ?), updated_at=? WHERE id=?",
                (_iso(first), _iso(last), alert.rule.level, now, case["id"]),
            )
            case_id, case_new = case["id"], False
        else:
            cur = conn.execute(
                "INSERT INTO cases (origin, dedup_key, rule_id, rule_description, agent_name, "
                "srcip, srcip_scope, first_seen, last_seen, max_level, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (origin, key, alert.rule.id, alert.rule.description, alert.agent.name,
                 alert.data.srcip, alert.srcip_scope, _iso(ts), _iso(ts),
                 alert.rule.level, now, now),
            )
            case_id, case_new = cur.lastrowid, True

        cur = conn.execute(
            "INSERT INTO alerts (origin, wazuh_alert_id, manager_name, case_id, alert_ts, "
            "received_at, rule_id, rule_level, rule_description, rule_groups, mitre_ids, "
            "agent_id, agent_name, agent_ip, srcip, srcip_scope, dstuser, location, full_log, "
            "was_wrapped, raw_sha256, raw_json) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (origin, alert.id, alert.manager.name, case_id, _iso(ts), now,
             alert.rule.id, alert.rule.level, alert.rule.description,
             json.dumps(alert.rule.groups), json.dumps(alert.rule.mitre_ids),
             alert.agent.id, alert.agent.name, alert.agent.ip,
             alert.data.srcip, alert.srcip_scope, alert.data.dstuser,
             alert.location, alert.full_log, int(was_wrapped), raw_sha256, raw_json),
        )
        alert_row_id = cur.lastrowid
        count = conn.execute("SELECT alert_count FROM cases WHERE id=?", (case_id,)).fetchone()[0]
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise

    return {
        "result": "created",
        "alert_row_id": alert_row_id,
        "case_id": case_id,
        "case_new": case_new,
        "case_alert_count": count,
        "srcip_scope": alert.srcip_scope,
    }


def _row(r: sqlite3.Row) -> dict[str, Any]:
    d = dict(r)
    for k in ("rule_groups", "mitre_ids", "risk_breakdown"):
        if k in d and d[k] is not None:
            d[k] = json.loads(d[k])
    return d


# --- fase 3: CTI-cache ---------------------------------------------------------
def cti_get(conn: sqlite3.Connection, ip: str) -> dict[str, Any] | None:
    r = conn.execute("SELECT * FROM cti_cache WHERE ip=?", (ip,)).fetchone()
    return dict(r) if r else None


def cti_is_fresh(record: dict[str, Any] | None, cache_hours: int) -> bool:
    if not record or record.get("status") != "ok":
        return False
    fetched = datetime.fromisoformat(record["fetched_at"])
    return _now() - fetched < timedelta(hours=cache_hours)


def cti_put(conn: sqlite3.Connection, rec: dict[str, Any]) -> None:
    conn.execute(
        "INSERT INTO cti_cache (ip, provider, status, abuse_score, total_reports, country_code, isp, "
        "usage_type, last_reported_at, is_whitelisted, error, fetched_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(ip) DO UPDATE SET provider=excluded.provider, status=excluded.status, "
        "abuse_score=excluded.abuse_score, total_reports=excluded.total_reports, "
        "country_code=excluded.country_code, isp=excluded.isp, usage_type=excluded.usage_type, "
        "last_reported_at=excluded.last_reported_at, is_whitelisted=excluded.is_whitelisted, "
        "error=excluded.error, fetched_at=excluded.fetched_at",
        (rec["ip"], rec.get("provider", "abuseipdb"), rec["status"], rec.get("abuse_score"),
         rec.get("total_reports"), rec.get("country_code"), rec.get("isp"), rec.get("usage_type"),
         rec.get("last_reported_at"), None if rec.get("is_whitelisted") is None else int(rec["is_whitelisted"]),
         rec.get("error"), rec["fetched_at"]),
    )


# --- fase 3: invoer en opslag van de risicoscore ---------------------------------
def related_case_ids(conn: sqlite3.Connection, case_id: int) -> list[int]:
    """De case zelf plus open cases met dezelfde origin, agent en bron-IP."""
    c = conn.execute("SELECT origin, agent_name, srcip FROM cases WHERE id=?", (case_id,)).fetchone()
    if not c:
        return []
    if not c["srcip"]:
        return [case_id]
    rows = conn.execute(
        "SELECT id FROM cases WHERE origin=? AND agent_name=? AND srcip=? AND status='open'",
        (c["origin"], c["agent_name"], c["srcip"]),
    ).fetchall()
    ids = {r["id"] for r in rows} | {case_id}
    return sorted(ids)


def risk_inputs(conn: sqlite3.Connection, case_id: int, window_minutes: int) -> dict[str, Any] | None:
    case = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    if not case:
        return None
    case = dict(case)
    users = [r[0] for r in conn.execute(
        "SELECT DISTINCT dstuser FROM alerts WHERE case_id=? AND dstuser IS NOT NULL", (case_id,))]
    correlated: list[str] = []
    if case["srcip"]:
        win = timedelta(minutes=window_minutes)
        lo = _iso(datetime.fromisoformat(case["first_seen"]) - win)
        hi = _iso(datetime.fromisoformat(case["last_seen"]) + win)
        correlated = [r[0] for r in conn.execute(
            "SELECT DISTINCT rule_id FROM cases WHERE origin=? AND agent_name=? AND srcip=? "
            "AND status='open' AND id<>? AND rule_id<>? AND first_seen<=? AND last_seen>=?",
            (case["origin"], case["agent_name"], case["srcip"], case_id, case["rule_id"], hi, lo))]
    cti = cti_get(conn, case["srcip"]) if case["srcip"] else None
    return {"case": case, "dstusers": users, "correlated_rules": correlated, "cti": cti}


def save_risk(conn: sqlite3.Connection, case_id: int, result: dict[str, Any]) -> None:
    conn.execute(
        "UPDATE cases SET risk_score=?, risk_level=?, risk_breakdown=?, risk_updated_at=? WHERE id=?",
        (result["score"], result["level"], json.dumps(result["parts"], ensure_ascii=False),
         _iso(_now()), case_id),
    )


def open_case_ids(conn: sqlite3.Connection) -> list[int]:
    return [r[0] for r in conn.execute("SELECT id FROM cases WHERE status='open'")]


def list_cases(conn: sqlite3.Connection, origin: str | None, limit: int) -> list[dict[str, Any]]:
    sql = "SELECT * FROM cases"
    args: list[Any] = []
    if origin:
        sql += " WHERE origin=?"
        args.append(origin)
    sql += " ORDER BY last_seen DESC LIMIT ?"
    args.append(limit)
    return [_row(r) for r in conn.execute(sql, args)]


ALERT_LIST_COLUMNS = (
    "id, origin, wazuh_alert_id, manager_name, case_id, alert_ts, received_at, rule_id, "
    "rule_level, rule_description, rule_groups, mitre_ids, agent_id, agent_name, agent_ip, "
    "srcip, srcip_scope, dstuser, location, full_log, was_wrapped, raw_sha256"
)


def list_alerts(conn: sqlite3.Connection, origin: str | None, limit: int) -> list[dict[str, Any]]:
    """Recentste alerts eerst, zonder raw_json."""
    sql = f"SELECT {ALERT_LIST_COLUMNS} FROM alerts"  # nosec B608 - vaste kolomlijst; waarden via ?
    args: list[Any] = []
    if origin:
        sql += " WHERE origin=?"
        args.append(origin)
    sql += " ORDER BY alert_ts DESC, id DESC LIMIT ?"
    args.append(limit)
    return [_row(r) for r in conn.execute(sql, args)]


def get_case(conn: sqlite3.Connection, case_id: int) -> dict[str, Any] | None:
    case = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    if not case:
        return None
    alerts = conn.execute(
        f"SELECT {ALERT_LIST_COLUMNS} FROM alerts WHERE case_id=? ORDER BY alert_ts",  # nosec B608 - vaste kolomlijst
        (case_id,),
    ).fetchall()
    result = _row(case)
    result["alerts"] = [_row(a) for a in alerts]
    return result
