"""Fase 4: goedgekeurde, tijdelijke blokkering op pfSense.

Levenscyclus van een actie:
  voorgesteld -> (goedkeuren) -> bezig -> actief -> verlopen | opgeheven
  voorgesteld -> (weigeren)   -> geweigerd
  bezig       -> (fout)       -> mislukt
Elke stap komt in action_events (audittrail). Er wordt nooit iets op pfSense
gezet zonder expliciete goedkeuring.

Veiligheid in de Mini-SOAR zelf (pfSense controleert opnieuw):
- alleen IP's in de blokkeerbare netwerken (standaard ATTACK 10.10.20.0/24);
- nooit beschermde adressen (management, pfSense-interfaces);
- alleen echte Wazuh-cases, nooit testfixtures;
- per IP hoogstens één open actie.
"""
from __future__ import annotations

import ipaddress
import logging
import sqlite3
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

log = logging.getLogger("minisoar.response")

OPEN_STATUSES = ("voorgesteld", "bezig", "actief")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class ResponseConfig:
    enabled: bool = False
    duration_minutes: int = 15
    blockable_networks: tuple[str, ...] = ("10.10.20.0/24",)
    protected: tuple[str, ...] = ("10.10.40.0/24", "10.10.20.1/32", "10.10.30.1/32")
    auto_propose_levels: tuple[str, ...] = ("hoog",)
    manual_propose_levels: tuple[str, ...] = ("middel", "hoog")
    pfsense_host: str = "10.10.40.1"
    pfsense_user: str = "admin"
    key_path: str = "/etc/minisoar/pfsense_ed25519"
    known_hosts_path: str = "/etc/minisoar/pfsense_known_hosts"


class ResponseError(Exception):
    def __init__(self, message: str, status: int = 409):
        super().__init__(message)
        self.status = status


# --- uitvoering op pfSense ------------------------------------------------------
class Blocker(Protocol):
    def add(self, ip: str) -> None: ...
    def delete(self, ip: str) -> None: ...
    def list(self) -> set[str]: ...


@dataclass
class SSHBlocker:
    """Roept het forced-command script soar-blocklist op pfSense aan."""
    host: str
    user: str
    key_path: str
    known_hosts_path: str
    timeout: int = 15
    runner: Any = field(default=subprocess.run, repr=False)

    def _run(self, *args: str) -> str:
        cmd = ["ssh", "-F", "/dev/null", "-i", self.key_path,
               "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
               "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={self.known_hosts_path}",
               "-o", "ConnectTimeout=5", "-o", "LogLevel=ERROR",
               f"{self.user}@{self.host}", " ".join(args)]
        # Eigen HOME: de dienstgebruiker heeft geen thuismap; zo blijft de uitvoer zonder waarschuwingen.
        env = {"PATH": "/usr/bin:/bin", "HOME": "/var/lib/minisoar", "LC_ALL": "C"}
        try:
            res = self.runner(cmd, capture_output=True, text=True, timeout=self.timeout, env=env)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ResponseError(f"pfSense niet bereikbaar: {exc}", 502) from exc
        out = (res.stdout or "").strip()
        lines = out.splitlines()
        if res.returncode == 255:
            # 255 komt van ssh zelf (verbinding, sleutel, hostsleutel), niet van soar-blocklist.
            detail = (res.stderr or "").strip()[:200] or "ssh-verbinding mislukt"
            raise ResponseError(f"pfSense niet bereikbaar: {detail}", 502)
        if res.returncode != 0 or not lines or not lines[-1].startswith("OK"):
            detail = (lines[-1] if lines else "") or (res.stderr or "").strip()[:200]
            raise ResponseError(f"pfSense weigerde de opdracht: {detail or 'exit ' + str(res.returncode)}", 502)
        return out

    def add(self, ip: str) -> None:
        self._run("add", ip)

    def delete(self, ip: str) -> None:
        self._run("del", ip)

    def list(self) -> set[str]:
        out = self._run("list")
        ips = set()
        for ln in out.splitlines()[:-1]:
            try:
                ips.add(str(ipaddress.ip_address(ln.strip())))
            except ValueError:
                continue  # geen IP-adres (bv. een waarschuwing van ssh)
        return ips


# --- regels ----------------------------------------------------------------------
def is_blockable(ip: str | None, cfg: ResponseConfig) -> tuple[bool, str]:
    if not ip:
        return False, "geen bron-IP"
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False, "ongeldig IP-adres"
    if any(addr in ipaddress.ip_network(n) for n in cfg.protected):
        return False, "beschermd adres (management of pfSense)"
    nets = [ipaddress.ip_network(n) for n in cfg.blockable_networks]
    inside = [n for n in nets if addr in n]
    if not inside:
        return False, f"buiten de blokkeerbare netwerken ({', '.join(cfg.blockable_networks)})"
    n = inside[0]
    if addr in (n.network_address, n.broadcast_address):
        return False, "netwerk- of broadcastadres"
    return True, "toegestaan"


def _event(conn: sqlite3.Connection, action_id: int, event: str, detail: str = "") -> None:
    conn.execute("INSERT INTO action_events (action_id, ts, event, detail) VALUES (?,?,?,?)",
                 (action_id, _iso(_now()), event, detail))


def _get(conn: sqlite3.Connection, action_id: int) -> dict[str, Any]:
    r = conn.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone()
    if not r:
        raise ResponseError("Actie niet gevonden", 404)
    return dict(r)


def open_action_for_ip(conn: sqlite3.Connection, ip: str) -> dict[str, Any] | None:
    r = conn.execute(
        # Alleen ?-plaatshouders worden ingevoegd; de waarden gaan als parameters mee.
        f"SELECT * FROM actions WHERE ip=? AND status IN ({','.join('?' * len(OPEN_STATUSES))})",  # nosec B608
        (ip, *OPEN_STATUSES)).fetchone()
    return dict(r) if r else None


def eligibility(case: dict[str, Any], cfg: ResponseConfig, manual: bool) -> tuple[bool, str]:
    if case.get("origin") != "wazuh":
        return False, "testfixtures leiden nooit tot een blokkering"
    if case.get("status") != "open":
        return False, "case is niet open"
    levels = cfg.manual_propose_levels if manual else cfg.auto_propose_levels
    if case.get("risk_level") not in levels:
        return False, f"risiconiveau {case.get('risk_level') or 'onbekend'} is niet {' of '.join(levels)}"
    return is_blockable(case.get("srcip"), cfg)


def propose(conn: sqlite3.Connection, case_id: int, cfg: ResponseConfig, by: str) -> dict[str, Any]:
    case = conn.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    if not case:
        raise ResponseError("Case niet gevonden", 404)
    case = dict(case)
    ok, why = eligibility(case, cfg, manual=(by != "systeem"))
    if not ok:
        raise ResponseError(f"Geen voorstel mogelijk: {why}", 422)
    existing = open_action_for_ip(conn, case["srcip"])
    if existing:
        raise ResponseError(f"Er is al een open actie (#{existing['id']}, {existing['status']}) voor {case['srcip']}")
    reason = (f"Case #{case_id}: regel {case['rule_id']} vanaf {case['srcip']} op {case['agent_name']}, "
              f"risico {case['risk_level']} ({case['risk_score']})")
    try:
        cur = conn.execute(
            "INSERT INTO actions (case_id, ip, status, proposed_by, reason, risk_score, duration_minutes, created_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (case_id, case["srcip"], "voorgesteld", by, reason, case["risk_score"], cfg.duration_minutes,
             _iso(_now())))
    except sqlite3.IntegrityError as exc:
        raise ResponseError(f"Er is al een open actie voor {case['srcip']}") from exc
    _event(conn, cur.lastrowid, "voorgesteld", f"door {by}; {reason}")
    log.info("Blokkering voorgesteld: actie %s, %s (%s)", cur.lastrowid, case["srcip"], by)
    return _get(conn, cur.lastrowid)


def maybe_auto_propose(conn: sqlite3.Connection, case_id: int, cfg: ResponseConfig) -> dict[str, Any] | None:
    """Na het (her)scoren: voorstel bij hoog risico. Fouten zijn hier normaal en stil."""
    try:
        return propose(conn, case_id, cfg, by="systeem")
    except ResponseError:
        return None


def approve(conn: sqlite3.Connection, action_id: int, blocker: Blocker | None, cfg: ResponseConfig,
            by: str = "analist", role: str = "admin") -> dict[str, Any]:
    """Goedkeuren en uitvoeren. Vier-ogenprincipe: wie een blokkering zelf voorstelde, mag ze
    niet zelf goedkeuren, behalve een admin (dan staat dat in de audittrail). Voorstellen
    van het systeem mag elke analist goedkeuren."""
    if not cfg.enabled or blocker is None:
        raise ResponseError("Respons is niet geconfigureerd (geen SSH-sleutel voor pfSense)", 503)
    action = _get(conn, action_id)
    own = action["proposed_by"] == by and by != "systeem"
    if own and role != "admin":
        raise ResponseError("Vier-ogenprincipe: een eigen voorstel moet door een andere analist "
                            "of een admin goedgekeurd worden", 403)
    ok, why = is_blockable(action["ip"], cfg)
    if not ok:
        raise ResponseError(f"IP niet (meer) blokkeerbaar: {why}", 422)
    claimed = conn.execute("UPDATE actions SET status='bezig', decided_at=?, decided_by=? "
                           "WHERE id=? AND status='voorgesteld'",
                           (_iso(_now()), by, action_id)).rowcount
    if not claimed:
        raise ResponseError(f"Actie heeft status {action['status']}, niet voorgesteld")
    _event(conn, action_id, "goedgekeurd",
           f"door {by} ({role})" + ("; vier-ogenprincipe overschreven door admin" if own else ""))
    try:
        blocker.add(action["ip"])
    except ResponseError as exc:
        conn.execute("UPDATE actions SET status='mislukt', last_error=?, ended_at=? WHERE id=?",
                     (str(exc), _iso(_now()), action_id))
        _event(conn, action_id, "mislukt", str(exc))
        log.warning("Blokkering %s mislukt: %s", action["ip"], exc)
        raise
    now = _now()
    expires = now + timedelta(minutes=action["duration_minutes"])
    conn.execute("UPDATE actions SET status='actief', activated_at=?, expires_at=? WHERE id=?",
                 (_iso(now), _iso(expires), action_id))
    _event(conn, action_id, "actief", f"{action['ip']} in SOAR_BLOCKLIST tot {_iso(expires)}; states afgebroken")
    log.info("Blokkering actief: %s tot %s (actie %s)", action["ip"], _iso(expires), action_id)
    return _get(conn, action_id)


def reject(conn: sqlite3.Connection, action_id: int, by: str = "analist") -> dict[str, Any]:
    n = conn.execute("UPDATE actions SET status='geweigerd', decided_at=?, ended_at=?, decided_by=?, ended_by=? "
                     "WHERE id=? AND status='voorgesteld'",
                     (_iso(_now()), _iso(_now()), by, by, action_id)).rowcount
    if not n:
        raise ResponseError(f"Actie heeft status {_get(conn, action_id)['status']}, niet voorgesteld")
    _event(conn, action_id, "geweigerd", f"door {by}")
    return _get(conn, action_id)


def _end(conn: sqlite3.Connection, action: dict[str, Any], blocker: Blocker, status: str, detail: str,
         by: str = "systeem") -> None:
    blocker.delete(action["ip"])
    conn.execute("UPDATE actions SET status=?, ended_at=?, ended_by=? WHERE id=? AND status='actief'",
                 (status, _iso(_now()), by, action["id"]))
    _event(conn, action["id"], status, detail)
    log.info("Blokkering %s: %s (actie %s)", status, action["ip"], action["id"])


def release(conn: sqlite3.Connection, action_id: int, blocker: Blocker | None, cfg: ResponseConfig,
            by: str = "analist") -> dict[str, Any]:
    if not cfg.enabled or blocker is None:
        raise ResponseError("Respons is niet geconfigureerd", 503)
    action = _get(conn, action_id)
    if action["status"] != "actief":
        raise ResponseError(f"Actie heeft status {action['status']}, niet actief")
    _end(conn, action, blocker, "opgeheven", f"vroegtijdig opgeheven door {by}", by=by)
    return _get(conn, action_id)


def tick(conn: sqlite3.Connection, blocker: Blocker | None, cfg: ResponseConfig) -> dict[str, int]:
    """Periodiek: verlopen blokkeringen opheffen en actieve blokkeringen herstellen
    als pfSense zijn tabellen herladen heeft (dan is de pf-tabel weer leeg)."""
    stats = {"verlopen": 0, "hersteld": 0, "fouten": 0}
    if not cfg.enabled or blocker is None:
        return stats
    now = _iso(_now())
    active = [dict(r) for r in conn.execute("SELECT * FROM actions WHERE status='actief'")]
    if not active:
        return stats
    for a in [a for a in active if a["expires_at"] and a["expires_at"] <= now]:
        try:
            _end(conn, a, blocker, "verlopen", "vervaltijd bereikt, automatisch opgeheven")
            stats["verlopen"] += 1
        except ResponseError as exc:
            stats["fouten"] += 1
            _event(conn, a["id"], "fout", f"opheffen mislukt, nieuwe poging volgt: {exc}")
    still = [a for a in active if not (a["expires_at"] and a["expires_at"] <= now)]
    if still:
        try:
            present = blocker.list()
        except ResponseError as exc:
            stats["fouten"] += 1
            log.warning("Controle van SOAR_BLOCKLIST mislukt: %s", exc)
            return stats
        for a in still:
            if a["ip"] not in present:
                try:
                    blocker.add(a["ip"])
                    _event(conn, a["id"], "hersteld", "IP ontbrak in SOAR_BLOCKLIST (tabel herladen) en is opnieuw toegevoegd")
                    stats["hersteld"] += 1
                except ResponseError as exc:
                    stats["fouten"] += 1
                    _event(conn, a["id"], "fout", f"herstellen mislukt: {exc}")
    return stats


def list_actions(conn: sqlite3.Connection, limit: int = 100) -> list[dict[str, Any]]:
    rows = [dict(r) for r in conn.execute("SELECT * FROM actions ORDER BY id DESC LIMIT ?", (limit,))]
    for a in rows:
        a["events"] = [dict(e) for e in conn.execute(
            "SELECT ts, event, detail FROM action_events WHERE action_id=? ORDER BY id", (a["id"],))]
    return rows
