"""Mini-SOAR (fase 1-4): FastAPI + tokens + SQLite + risicoscore + CTI + goedgekeurde respons.

Endpoints
  GET  /                        dashboard (pagina zonder gegevens; data via admin-token)
  GET  /health                  zonder token
  GET  /api/v1/alerts           admin-token
  POST /api/v1/alerts           Wazuh-token of fixture-token
  GET  /api/v1/cases            admin-token
  GET  /api/v1/cases/{case_id}  admin-token
  GET  /api/v1/cti/{ip}         admin-token (AbuseIPDB, alleen publieke IP's)
  GET  /api/v1/response         admin-token (status van de responskoppeling)
  GET  /api/v1/actions          admin-token (responsacties met audittrail)
  POST /api/v1/cases/{id}/propose          admin-token (blokkering voorstellen)
  POST /api/v1/actions/{id}/approve|reject|release  admin-token

De origin ('wazuh' of 'fixture') volgt uit het token dat gebruikt is,
niet uit de inhoud van de alert. Zo blijven echte alerts en testfixtures
aantoonbaar gescheiden.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import ValidationError

import cti
import response
import risk
import scoring
import store
from models import FIXTURE_MARKER, parse_alert

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
log = logging.getLogger("minisoar")


@dataclass(frozen=True)
class Settings:
    db_path: str
    wazuh_token: str
    fixture_token: str
    admin_token: str
    dedup_window_seconds: int
    max_body_bytes: int
    abuseipdb_key: str
    risk_config_path: str
    response: response.ResponseConfig


def _secret(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if len(value) < 32:
        raise RuntimeError(f"{name} ontbreekt of is korter dan 32 tekens")
    return value


def load_response_config() -> response.ResponseConfig:
    key = os.environ.get("MINISOAR_PFSENSE_KEY", "/etc/minisoar/pfsense_ed25519")
    known = os.environ.get("MINISOAR_PFSENSE_KNOWN_HOSTS", "/etc/minisoar/pfsense_known_hosts")
    nets = tuple(n.strip() for n in os.environ.get("MINISOAR_BLOCKABLE_NETWORKS", "10.10.20.0/24").split(",") if n.strip())
    # Respons staat pas aan als sleutel en known_hosts bestaan (deploy/setup-response.sh).
    return response.ResponseConfig(
        enabled=os.path.isfile(key) and os.path.isfile(known),
        duration_minutes=max(1, min(1440, int(os.environ.get("MINISOAR_BLOCK_MINUTES", "15")))),
        blockable_networks=nets,
        pfsense_host=os.environ.get("MINISOAR_PFSENSE_HOST", "10.10.40.1"),
        pfsense_user=os.environ.get("MINISOAR_PFSENSE_USER", "admin"),
        key_path=key,
        known_hosts_path=known,
    )


def load_settings() -> Settings:
    s = Settings(
        db_path=os.environ.get("MINISOAR_DB", "/var/lib/minisoar/minisoar.db"),
        wazuh_token=_secret("MINISOAR_WAZUH_TOKEN"),
        fixture_token=_secret("MINISOAR_FIXTURE_TOKEN"),
        admin_token=_secret("MINISOAR_ADMIN_TOKEN"),
        dedup_window_seconds=int(os.environ.get("MINISOAR_DEDUP_WINDOW_SECONDS", "600")),
        max_body_bytes=int(os.environ.get("MINISOAR_MAX_BODY_BYTES", "65536")),
        abuseipdb_key=os.environ.get("MINISOAR_ABUSEIPDB_KEY", "").strip(),
        risk_config_path=os.environ.get("MINISOAR_RISK_CONFIG", "/etc/minisoar/risk.json"),
        response=load_response_config(),
    )
    if len({s.wazuh_token, s.fixture_token, s.admin_token}) != 3:
        raise RuntimeError("De drie tokens moeten verschillend zijn")
    return s


@asynccontextmanager
async def lifespan(app: FastAPI):
    s = app.state.settings = load_settings()
    store.init_db(s.db_path)
    app.state.risk_cfg = risk.load_config(s.risk_config_path)
    conn = store.connect(s.db_path)
    rc = s.response
    app.state.blocker = (response.SSHBlocker(rc.pfsense_host, rc.pfsense_user, rc.key_path, rc.known_hosts_path)
                         if rc.enabled else None)
    try:
        n = scoring.rescore_all_open(conn, app.state.risk_cfg)
        for cid in store.open_case_ids(conn):
            response.maybe_auto_propose(conn, cid, rc)
    finally:
        conn.close()
    log.info("Mini-SOAR gestart, db=%s, dedup-venster=%ss, CTI=%s, respons=%s, %d open cases gescoord",
             s.db_path, s.dedup_window_seconds,
             "AbuseIPDB" if s.abuseipdb_key else "niet geconfigureerd",
             f"pfSense {rc.pfsense_host}, {rc.duration_minutes} min" if rc.enabled else "niet geconfigureerd", n)
    worker = asyncio.create_task(_response_worker(app))
    yield
    worker.cancel()


async def _response_worker(app: FastAPI) -> None:
    """Elke 30 seconden: verlopen blokkeringen opheffen, verdwenen blokkeringen herstellen."""
    s: Settings = app.state.settings
    while True:
        await asyncio.sleep(30)
        if not s.response.enabled:
            continue

        def _tick():
            conn = store.connect(s.db_path)
            try:
                return response.tick(conn, app.state.blocker, s.response)
            finally:
                conn.close()
        try:
            stats = await run_in_threadpool(_tick)
            if any(stats.values()):
                log.info("Respons-controle: %s", stats)
        except Exception:
            log.exception("Respons-controle mislukt")


# /docs, /redoc en /openapi.json tonen de structuur van de API zonder token.
# Standaard uit; alleen voor ontwikkeling aan te zetten met MINISOAR_API_DOCS=1.
API_DOCS = os.environ.get("MINISOAR_API_DOCS", "").strip() == "1"
app = FastAPI(title="Mini-SOAR", version="0.4.0", lifespan=lifespan,
              docs_url="/docs" if API_DOCS else None, redoc_url=None,
              openapi_url="/openapi.json" if API_DOCS else None)
bearer = HTTPBearer(auto_error=False)


def _match(token: str, expected: str) -> bool:
    return hmac.compare_digest(token.encode(), expected.encode())


def _unauthorized() -> HTTPException:
    return HTTPException(401, "Ongeldig of ontbrekend token",
                         headers={"WWW-Authenticate": "Bearer"})


def ingest_origin(request: Request,
                  cred: HTTPAuthorizationCredentials | None = Depends(bearer)) -> str:
    s: Settings = request.app.state.settings
    if cred and cred.scheme.lower() == "bearer":
        if _match(cred.credentials, s.wazuh_token):
            return "wazuh"
        if _match(cred.credentials, s.fixture_token):
            return "fixture"
    raise _unauthorized()


def require_admin(request: Request,
                  cred: HTTPAuthorizationCredentials | None = Depends(bearer)) -> None:
    s: Settings = request.app.state.settings
    if not (cred and cred.scheme.lower() == "bearer" and _match(cred.credentials, s.admin_token)):
        raise _unauthorized()


async def _read_limited(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise HTTPException(413, f"Body groter dan {limit} bytes")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            raise HTTPException(413, f"Body groter dan {limit} bytes")
    return bytes(body)


# --- Dashboard --------------------------------------------------------------
# De pagina zelf bevat geen gegevens en is daarom zonder token bereikbaar.
# Alle gegevens komen uit de API en vereisen het admin-token.
STATIC_DIR = Path(__file__).resolve().parent / "static"
STATIC_FILES = {
    "dashboard.js": "text/javascript; charset=utf-8",
    "dashboard.css": "text/css; charset=utf-8",
}
DASHBOARD_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse(STATIC_DIR / "dashboard.html", media_type="text/html; charset=utf-8",
                        headers=DASHBOARD_HEADERS)


@app.get("/static/{name}", include_in_schema=False)
def dashboard_static(name: str):
    if name not in STATIC_FILES:
        raise HTTPException(404, "Niet gevonden")
    return FileResponse(STATIC_DIR / name, media_type=STATIC_FILES[name], headers=DASHBOARD_HEADERS)


@app.get("/health")
def health(request: Request) -> dict:
    conn = store.connect(request.app.state.settings.db_path)
    try:
        conn.execute("SELECT 1").fetchone()
    finally:
        conn.close()
    return {"status": "ok"}


@app.post("/api/v1/alerts", status_code=201)
async def receive_alert(request: Request, background: BackgroundTasks,
                        origin: str = Depends(ingest_origin)):
    s: Settings = request.app.state.settings

    ctype = request.headers.get("content-type", "")
    if not ctype.lower().startswith("application/json"):
        raise HTTPException(415, "Content-Type moet application/json zijn")

    body = await _read_limited(request, s.max_body_bytes)
    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(400, "Body is geen geldige JSON")
    if not isinstance(payload, dict):
        raise HTTPException(422, "JSON-object verwacht")

    try:
        alert, alert_dict, wrapped = parse_alert(payload)
    except ValidationError as exc:
        errors = [{"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]}
                  for e in exc.errors(include_url=False)]
        log.warning("Afgewezen alert (origin=%s): %s", origin, errors)
        return JSONResponse(status_code=422, content={"detail": errors})

    if origin == "wazuh" and alert_dict.get(FIXTURE_MARKER):
        log.warning("Fixture met Wazuh-token geweigerd: alert-id=%s", alert.id)
        raise HTTPException(422, "Testfixture mag niet met het Wazuh-token worden ingestuurd")

    cfg = request.app.state.risk_cfg

    def _work():
        conn = store.connect(s.db_path)
        try:
            res = store.ingest(conn, origin, alert, alert_dict, wrapped, s.dedup_window_seconds)
            if res["result"] == "created":
                scores = scoring.rescore(conn, res["case_id"], cfg)
                own = next((x for x in scores if x["case_id"] == res["case_id"]), None)
                if own:
                    res["risk_score"], res["risk_level"] = own["score"], own["level"]
                for sc in scores:
                    proposal = response.maybe_auto_propose(conn, sc["case_id"], s.response)
                    if proposal and sc["case_id"] == res["case_id"]:
                        res["proposed_action"] = proposal["id"]
            return res
        finally:
            conn.close()

    result = await run_in_threadpool(_work)
    # CTI pas na het antwoord ophalen, zodat Wazuh niet hoeft te wachten.
    if result["result"] == "created" and scoring.needs_cti(origin, alert.data.srcip) and s.abuseipdb_key:
        background.add_task(_enrich_and_rescore, s.db_path, s.abuseipdb_key, cfg,
                            alert.data.srcip, result["case_id"], s.response)
    log.info("origin=%s alert=%s rule=%s level=%s srcip=%s scope=%s -> %s case=%s",
             origin, alert.id, alert.rule.id, alert.rule.level, alert.data.srcip,
             alert.srcip_scope, result["result"], result["case_id"])
    status = 201 if result["result"] == "created" else 200
    return JSONResponse(status_code=status, content={"origin": origin, **result})


def _enrich_and_rescore(db_path: str, key: str, cfg: dict, ip: str, case_id: int,
                        rcfg: response.ResponseConfig) -> None:
    conn = store.connect(db_path)
    try:
        scoring.enrich_ip(conn, ip, key, cfg)
        for sc in scoring.rescore(conn, case_id, cfg):
            response.maybe_auto_propose(conn, sc["case_id"], rcfg)
    except Exception:  # achtergrondtaak: nooit de dienst laten vallen
        log.exception("CTI-verrijking mislukt voor case %s", case_id)
    finally:
        conn.close()


@app.get("/api/v1/cti/{ip}", dependencies=[Depends(require_admin)])
def cti_lookup(request: Request, ip: str, refresh: bool = False):
    """Handmatige controle van de AbuseIPDB-koppeling. Privé-adressen worden
    nooit naar buiten gestuurd."""
    s: Settings = request.app.state.settings
    if not cti.is_public(ip):
        raise HTTPException(400, "Niet van toepassing: alleen publieke IP-adressen worden opgevraagd")
    if not s.abuseipdb_key:
        raise HTTPException(503, "AbuseIPDB niet geconfigureerd: MINISOAR_ABUSEIPDB_KEY ontbreekt")
    conn = store.connect(s.db_path)
    try:
        return scoring.enrich_ip(conn, ip, s.abuseipdb_key, request.app.state.risk_cfg, force=refresh)
    finally:
        conn.close()


@app.get("/api/v1/cases", dependencies=[Depends(require_admin)])
def cases(request: Request,
          origin: str | None = Query(default=None, pattern="^(wazuh|fixture)$"),
          limit: int = Query(default=50, ge=1, le=500)):
    conn = store.connect(request.app.state.settings.db_path)
    try:
        return store.list_cases(conn, origin, limit)
    finally:
        conn.close()


@app.get("/api/v1/alerts", dependencies=[Depends(require_admin)])
def alerts(request: Request,
           origin: str | None = Query(default=None, pattern="^(wazuh|fixture)$"),
           limit: int = Query(default=200, ge=1, le=1000)):
    conn = store.connect(request.app.state.settings.db_path)
    try:
        return store.list_alerts(conn, origin, limit)
    finally:
        conn.close()


@app.get("/api/v1/cases/{case_id}", dependencies=[Depends(require_admin)])
def case_detail(request: Request, case_id: int):
    conn = store.connect(request.app.state.settings.db_path)
    try:
        case = store.get_case(conn, case_id)
    finally:
        conn.close()
    if case is None:
        raise HTTPException(404, "Case niet gevonden")
    return case


# --- Fase 4: respons -------------------------------------------------------------
def _response_call(request: Request, fn):
    s: Settings = request.app.state.settings
    conn = store.connect(s.db_path)
    try:
        return fn(conn, s.response, request.app.state.blocker)
    except response.ResponseError as exc:
        raise HTTPException(exc.status, str(exc))
    finally:
        conn.close()


@app.get("/api/v1/response", dependencies=[Depends(require_admin)])
def response_status(request: Request):
    rc: response.ResponseConfig = request.app.state.settings.response
    return {"enabled": rc.enabled, "pfsense_host": rc.pfsense_host, "duration_minutes": rc.duration_minutes,
            "blockable_networks": list(rc.blockable_networks), "auto_propose_levels": list(rc.auto_propose_levels),
            "manual_propose_levels": list(rc.manual_propose_levels)}


@app.get("/api/v1/actions", dependencies=[Depends(require_admin)])
def actions(request: Request, limit: int = Query(default=100, ge=1, le=500)):
    return _response_call(request, lambda conn, rc, b: response.list_actions(conn, limit))


@app.post("/api/v1/cases/{case_id}/propose", dependencies=[Depends(require_admin)])
def propose_block(request: Request, case_id: int):
    return _response_call(request, lambda conn, rc, b: response.propose(conn, case_id, rc, by="analist"))


@app.post("/api/v1/actions/{action_id}/approve", dependencies=[Depends(require_admin)])
def approve_action(request: Request, action_id: int):
    return _response_call(request, lambda conn, rc, b: response.approve(conn, action_id, b, rc))


@app.post("/api/v1/actions/{action_id}/reject", dependencies=[Depends(require_admin)])
def reject_action(request: Request, action_id: int):
    return _response_call(request, lambda conn, rc, b: response.reject(conn, action_id))


@app.post("/api/v1/actions/{action_id}/release", dependencies=[Depends(require_admin)])
def release_action(request: Request, action_id: int):
    return _response_call(request, lambda conn, rc, b: response.release(conn, action_id, b, rc))
