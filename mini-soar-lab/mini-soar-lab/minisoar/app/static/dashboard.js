/* Mini-SOAR dashboard (fase 1-4, persoonlijke accounts sinds versie 0.5).
 * Alle gegevens worden met textContent ingevoegd, nooit als HTML: logregels en
 * gebruikersnamen kunnen door een aanvaller gekozen tekst bevatten. */
"use strict";

const TOKEN_KEY = "minisoar.adminToken";
const REFRESH_MS = 10000;
const SVG_NS = "http://www.w3.org/2000/svg";

const state = { token: null, origin: "", selectedCase: null, timer: null, loading: false,
                actions: [], response: null, confirm: null, me: null };

// Wat het aangemelde account mag (zie app/accounts.py). De API controleert dit opnieuw;
// het dashboard verbergt alleen knoppen die toch geweigerd zouden worden.
const canRespond = () => !!(state.me && state.me.rechten.includes("respons"));
const isAdmin = () => !!(state.me && state.me.rol === "admin");

// ---------- hulpfuncties ----------
const $ = (id) => document.getElementById(id);

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else node.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of [].concat(children)) {
    if (c === null || c === undefined) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

function svg(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
  return node;
}

function storageGet(key) { try { return sessionStorage.getItem(key); } catch { return null; } }
function storageSet(key, v) { try { sessionStorage.setItem(key, v); } catch { /* geen opslag */ } }
function storageDel(key) { try { sessionStorage.removeItem(key); } catch { /* geen opslag */ } }

const fmtDateTime = new Intl.DateTimeFormat("nl-BE", {
  day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
});
const fmtTime = new Intl.DateTimeFormat("nl-BE", { hour: "2-digit", minute: "2-digit" });
const fmtDayTime = new Intl.DateTimeFormat("nl-BE", {
  day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit",
});
const fmtDay = new Intl.DateTimeFormat("nl-BE", { day: "2-digit", month: "2-digit" });
const fmtNum = new Intl.NumberFormat("nl-BE");

function dt(iso) { return iso ? fmtDateTime.format(new Date(iso)) : "–"; }

// Wazuh-niveaus: 0–6 laag, 7–11 middel, 12–16 hoog
function severity(level) {
  if (level >= 12) return { cls: "high", label: "Hoog" };
  if (level >= 7) return { cls: "medium", label: "Middel" };
  return { cls: "low", label: "Laag" };
}
function sevBadge(level) {
  const s = severity(level);
  return el("span", { class: `badge sev ${s.cls}`, title: `Wazuh-niveau ${level}` }, `${s.label} · ${level}`);
}
// Risiconiveau uit fase 3: laag / middel / hoog, altijd met label en score
function riskBadge(score, level) {
  if (score === null || score === undefined) return el("span", { class: "badge scope", text: "nog niet gescoord" });
  const cls = { laag: "low", middel: "medium", hoog: "high" }[level] || "low";
  const label = { laag: "Laag", middel: "Middel", hoog: "Hoog" }[level] || level;
  return el("span", { class: `badge sev ${cls}`, title: `Risicoscore ${score} van 100` }, `${label} · ${score}`);
}
function originBadge(origin) {
  return origin === "fixture"
    ? el("span", { class: "badge fixture", title: "Testfixture, niet uit Wazuh" }, "TEST")
    : el("span", { class: "badge" }, "Wazuh");
}
function scopeBadge(scope) {
  const labels = { private: "privé", public: "publiek", special: "speciaal", none: "geen" };
  return el("span", { class: "badge scope", title: "Publieke CTI alleen voor publiek" }, labels[scope] || scope);
}

// ---------- API ----------
class AuthError extends Error {}

async function api(path) {
  const res = await fetch(path, {
    headers: { Authorization: `Bearer ${state.token}` },
    cache: "no-store",
  });
  if (res.status === 401) throw new AuthError("Token ongeldig");
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

async function apiPost(path) {
  const res = await fetch(path, {
    method: "POST",
    headers: { Authorization: `Bearer ${state.token}` },
    cache: "no-store",
  });
  if (res.status === 401) throw new AuthError("Token ongeldig");
  let body = null;
  try { body = await res.json(); } catch { body = null; }
  if (!res.ok) throw new Error((body && body.detail) || `HTTP ${res.status}`);
  return body;
}

function q(params) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v) p.set(k, v);
  const s = p.toString();
  return s ? `?${s}` : "";
}

// ---------- aanmelden ----------
function showLogin(message = "") {
  stopTimer();
  $("app").hidden = true;
  $("session-controls").hidden = true;
  $("login").hidden = false;
  $("login-error").textContent = message;
  $("token").focus();
}

function showApp() {
  $("login").hidden = true;
  $("app").hidden = false;
  $("session-controls").hidden = false;
}

async function login(token) {
  state.token = token;
  try {
    state.me = await api("/api/v1/whoami");
  } catch (e) {
    state.token = null;
    state.me = null;
    showLogin(e instanceof AuthError ? "Dit token wordt geweigerd. Gebruik je persoonlijke token."
                                     : "De Mini-SOAR is niet bereikbaar.");
    return;
  }
  $("whoami").textContent = `${state.me.naam} · ${state.me.rol}`;
  storageSet(TOKEN_KEY, token);
  showApp();
  await refresh();
  startTimer();
}

function logout() {
  storageDel(TOKEN_KEY);
  state.token = null;
  state.me = null;
  state.selectedCase = null;
  $("token").value = "";
  $("whoami").textContent = "";
  showLogin();
}

// ---------- verversen ----------
function startTimer() {
  stopTimer();
  if ($("autorefresh").checked) state.timer = setInterval(refresh, REFRESH_MS);
}
function stopTimer() { if (state.timer) clearInterval(state.timer); state.timer = null; }

async function refresh() {
  if (state.loading || !state.token) return;
  state.loading = true;
  try {
    const health = fetch("/health", { cache: "no-store" }).then((r) => r.ok).catch(() => false);
    const [cases, alerts, ok, actions, resp] = await Promise.all([
      api(`/api/v1/cases${q({ origin: state.origin, limit: 500 })}`),
      api(`/api/v1/alerts${q({ origin: state.origin, limit: 1000 })}`),
      health,
      api("/api/v1/actions?limit=50").catch(() => []),
      api("/api/v1/response").catch(() => null),
    ]);
    state.actions = actions;
    state.response = resp;
    renderHealth(ok);
    renderTiles(cases);
    renderChart(alerts);
    renderCases(cases);
    renderAlerts(alerts.slice(0, 50), alerts.length);
    renderActions();
    if (state.selectedCase !== null) {
      if (cases.some((c) => c.id === state.selectedCase)) await loadDetail(state.selectedCase);
      else clearDetail();
    }
    $("updated").textContent = `Bijgewerkt om ${fmtDateTime.format(new Date())}` +
      ($("autorefresh").checked ? " • ververst elke 10 seconden" : "");
  } catch (e) {
    if (e instanceof AuthError) { storageDel(TOKEN_KEY); showLogin("Het token is niet meer geldig."); }
    else renderHealth(false);
  } finally {
    state.loading = false;
  }
}

function renderHealth(ok) {
  const h = $("health");
  h.className = `health ${ok ? "ok" : "down"}`;
  h.textContent = ok ? "API bereikbaar" : "API niet bereikbaar";
}

// ---------- kerncijfers ----------
function renderTiles(cases) {
  const open = cases.filter((c) => c.status === "open");
  const alerts = cases.reduce((n, c) => n + c.alert_count, 0);
  const ips = new Set(cases.map((c) => c.srcip).filter(Boolean));
  const publicIps = new Set(cases.filter((c) => c.srcip_scope === "public").map((c) => c.srcip));
  const byOrigin = (o) => cases.filter((c) => c.origin === o).length;
  const high = open.filter((c) => c.risk_level === "hoog");
  const medium = open.filter((c) => c.risk_level === "middel");

  $("kpi-cases").textContent = fmtNum.format(open.length);
  $("kpi-cases-note").textContent = `${byOrigin("wazuh")} Wazuh • ${byOrigin("fixture")} test`;
  $("kpi-alerts").textContent = fmtNum.format(alerts);
  $("kpi-alerts-note").textContent = cases.length ? `gemiddeld ${(alerts / cases.length).toFixed(1)} per case` : "";
  $("kpi-ips").textContent = fmtNum.format(ips.size);
  $("kpi-ips-note").textContent = `${publicIps.size} publiek (komt in aanmerking voor CTI)`;

  $("kpi-risk").textContent = fmtNum.format(high.length);
  const blocked = (state.actions || []).filter((a) => a.status === "actief").length;
  $("kpi-risk-note").textContent = `${medium.length} middel • ${blocked} IP actief geblokkeerd`;
}

// ---------- grafiek: alerts per tijdsvak ----------
const BUCKETS = [
  [60e3, "1 minuut"], [5 * 60e3, "5 minuten"], [15 * 60e3, "15 minuten"], [60 * 60e3, "1 uur"],
  [6 * 3600e3, "6 uur"], [24 * 3600e3, "1 dag"], [7 * 24 * 3600e3, "1 week"],
];

function renderChart(alerts) {
  const box = $("chart");
  box.replaceChildren();
  hideTooltip();
  if (!alerts.length) {
    box.append(el("div", { class: "chart-empty", text: "Nog geen alerts." }));
    $("chart-note").textContent = "";
    return;
  }

  const times = alerts.map((a) => Date.parse(a.alert_ts)).sort((a, b) => a - b);
  const span = Math.max(times[times.length - 1] - times[0], 1);
  let [size, sizeLabel] = BUCKETS[BUCKETS.length - 1];
  for (const [s, l] of BUCKETS) { if (span / s <= 48) { size = s; sizeLabel = l; break; } }

  const start = Math.floor(times[0] / size) * size;
  const n = Math.max(Math.floor((times[times.length - 1] - start) / size) + 1, 12);
  const counts = new Array(n).fill(0);
  for (const t of times) counts[Math.floor((t - start) / size)] += 1;
  $("chart-note").textContent = `${fmtNum.format(alerts.length)} alerts • per ${sizeLabel}`;

  const W = Math.max(box.clientWidth, 320);
  const H = box.clientHeight || 190;
  const m = { top: 10, right: 8, bottom: 24, left: 34 };
  const iw = W - m.left - m.right;
  const ih = H - m.top - m.bottom;
  const max = Math.max(...counts);
  const step = niceStep(max);
  const top = Math.max(step, Math.ceil(max / step) * step);
  const y = (v) => m.top + ih - (v / top) * ih;
  const slot = iw / n;
  const gap = Math.min(2, slot * 0.2);
  const bw = Math.min(Math.max(slot - gap, 1), 28); // dunne staven, gecentreerd in het vak

  const root = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img",
    "aria-label": `Staafdiagram: alerts per ${sizeLabel}, maximum ${max}` });
  const grid = svg("g", { class: "grid" });
  for (let v = 0; v <= top; v += step) {
    if (v > 0) grid.append(svg("line", { x1: m.left, x2: W - m.right, y1: y(v), y2: y(v) }));
    const t = svg("text", { x: m.left - 8, y: y(v) + 4, "text-anchor": "end" });
    t.textContent = String(v);
    root.append(t);
  }
  root.append(grid);

  const multiDay = new Date(start).toDateString() !== new Date(start + n * size).toDateString();
  const labelEvery = Math.ceil(n / Math.max(Math.floor(iw / 70), 1));
  counts.forEach((c, i) => {
    const x = m.left + i * slot + (slot - bw) / 2;
    const from = new Date(start + i * size);
    const to = new Date(start + (i + 1) * size);
    if (i % labelEvery === 0) {
      const t = svg("text", { x: x + bw / 2, y: H - 6, "text-anchor": "middle" });
      t.textContent = size >= 24 * 3600e3 || (multiDay && from.getHours() === 0 && from.getMinutes() === 0)
        ? fmtDay.format(from) : fmtTime.format(from);
      root.append(t);
    }
    if (c > 0) {
      const h = Math.max(y(0) - y(c), 2);
      root.append(svg("path", { class: "bar", d: roundedTop(x, y(0) - h, bw, h, Math.min(4, bw / 2)) }));
    }
    const hit = svg("rect", { class: "hit", x: m.left + i * slot, y: m.top, width: slot, height: ih,
      tabindex: c > 0 ? 0 : -1, "aria-label": `${c} alerts van ${fmtDateTime.format(from)}` });
    const show = (ev) => showTooltip(ev, c, from, to);
    hit.addEventListener("pointermove", show);
    hit.addEventListener("focus", show);
    hit.addEventListener("pointerleave", hideTooltip);
    hit.addEventListener("blur", hideTooltip);
    root.append(hit);
  });
  root.append(svg("line", { class: "baseline", x1: m.left, x2: W - m.right, y1: y(0), y2: y(0) }));
  box.append(root);
}

function niceStep(max) {
  if (max <= 4) return 1;
  const raw = max / 4;
  const p = 10 ** Math.floor(Math.log10(raw));
  for (const f of [1, 2, 5, 10]) if (raw <= f * p) return f * p;
  return 10 * p;
}

function roundedTop(x, y, w, h, r) {
  r = Math.min(r, h);
  return `M${x},${y + h} V${y + r} Q${x},${y} ${x + r},${y} H${x + w - r} Q${x + w},${y} ${x + w},${y + r} V${y + h} Z`;
}

function showTooltip(ev, count, from, to) {
  const tip = $("tooltip");
  tip.replaceChildren(
    el("strong", { text: `${count} ${count === 1 ? "alert" : "alerts"}` }),
    el("span", { text: `${fmtDayTime.format(from)} – ${fmtTime.format(to)}` }),
  );
  tip.hidden = false;
  let px, py;
  if (ev.clientX !== undefined && ev.type === "pointermove") { px = ev.clientX; py = ev.clientY; }
  else { const r = ev.target.getBoundingClientRect(); px = r.left + r.width / 2; py = r.top + r.height / 2; }
  const tw = tip.offsetWidth, th = tip.offsetHeight;
  tip.style.left = `${Math.min(px + 12, window.innerWidth - tw - 8)}px`;
  tip.style.top = `${Math.max(py - th - 12, 8)}px`;
}
function hideTooltip() { $("tooltip").hidden = true; }

// ---------- cases ----------
function renderCases(cases) {
  const body = $("cases-table").querySelector("tbody");
  body.replaceChildren();
  $("cases-empty").hidden = cases.length > 0;
  $("cases-note").textContent = cases.length ? `${cases.length} getoond, nieuwste eerst` : "";
  for (const c of cases) {
    const tr = el("tr", { tabindex: 0, "aria-selected": c.id === state.selectedCase ? "true" : "false" }, [
      el("td", { class: "nowrap" }, [el("strong", { class: "case-id", text: `#${c.id}` }), originBadge(c.origin)]),
      el("td", {}, [el("span", { text: `${c.rule_id} · niveau ${c.max_level}` }),
                    el("span", { class: "rule-desc", text: c.rule_description })]),
      el("td", { class: "nowrap", text: c.agent_name }),
      el("td", { class: "nowrap" }, [el("div", { text: c.srcip || "–" }), scopeBadge(c.srcip_scope)]),
      el("td", { class: "num", text: fmtNum.format(c.alert_count) }),
      el("td", {}, riskBadge(c.risk_score, c.risk_level)),
      el("td", { class: "nowrap", text: c.last_seen ? fmtDayTime.format(new Date(c.last_seen)) : "–",
        title: dt(c.last_seen) }),
    ]);
    const open = () => selectCase(c.id);
    tr.addEventListener("click", open);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
    body.append(tr);
  }
}

async function selectCase(id) {
  state.selectedCase = id;
  for (const tr of $("cases-table").querySelectorAll("tbody tr")) {
    const cid = tr.querySelector(".case-id");
    tr.setAttribute("aria-selected", cid && cid.textContent === `#${id}` ? "true" : "false");
  }
  try {
    await loadDetail(id);
  } catch (e) {
    if (e instanceof AuthError) { storageDel(TOKEN_KEY); showLogin("Het token is niet meer geldig."); }
  }
}

function clearDetail() {
  state.selectedCase = null;
  $("detail-title").textContent = "Casedetail";
  $("detail-empty").hidden = false;
  $("detail-body").hidden = true;
}

async function loadDetail(id) {
  let c;
  try { c = await api(`/api/v1/cases/${encodeURIComponent(id)}`); }
  catch (e) { if (e instanceof AuthError) throw e; return; }

  $("detail-title").textContent = `Case #${c.id}`;
  $("detail-empty").hidden = true;
  const body = $("detail-body");
  body.hidden = false;

  const mitre = [...new Set(c.alerts.flatMap((a) => a.mitre_ids || []))];
  const users = [...new Set(c.alerts.map((a) => a.dstuser).filter(Boolean))];
  const kv = (k, v) => [el("dt", { text: k }), el("dd", {}, v)];

  body.replaceChildren(
    el("dl", {}, [
      ...kv("Status", c.status),
      ...kv("Herkomst", originBadge(c.origin)),
      ...kv("Regel", `${c.rule_id} – ${c.rule_description}`),
      ...kv("Agent", c.agent_name),
      ...kv("Bron-IP", [c.srcip || "–", " ", scopeBadge(c.srcip_scope)]),
      ...kv("Doelgebruiker", users.length ? users.join(", ") : "–"),
      ...kv("Alerts", fmtNum.format(c.alert_count)),
      ...kv("Wazuh-niveau", `${c.max_level} (hoogste in de case)`),
      ...kv("Risico", riskBadge(c.risk_score, c.risk_level)),
      ...kv("Eerst gezien", dt(c.first_seen)),
      ...kv("Laatst gezien", dt(c.last_seen)),
    ]),
    el("h3", { text: "Opbouw van de risicoscore" }),
    riskTable(c.risk_breakdown),
    el("h3", { text: "Respons" }),
    responseBlock(c),
    el("h3", { text: "MITRE ATT&CK" }),
    mitre.length ? el("div", { class: "chips" }, mitre.map((m) => el("span", { class: "chip", text: m })))
                 : el("p", { class: "muted", text: "Geen technieken in de alerts." }),
    el("h3", { text: `Alerts in deze case (${c.alerts.length})` }),
    el("ol", { class: "timeline" }, c.alerts.map((a) => el("li", {}, [
      el("div", { class: "when", text: dt(a.alert_ts) }),
      el("div", { class: "meta", text: `alert ${a.wazuh_alert_id}${a.dstuser ? ` • gebruiker ${a.dstuser}` : ""}${a.was_wrapped ? " • uit dashboard-export" : ""}` }),
      el("div", { class: "log", text: a.full_log || "–" }),
    ]))),
  );
}

function riskTable(parts) {
  if (!Array.isArray(parts) || !parts.length) return el("p", { class: "muted", text: "Nog geen score berekend." });
  return el("table", { class: "risk" }, [
    el("tbody", {}, parts.map((p) => el("tr", {}, [
      el("th", { scope: "row", text: p.label }),
      el("td", {}, [
        el("div", { class: "risk-detail", text: p.detail }),
        el("div", { class: "meter", role: "img", "aria-label": `${p.points} van ${p.max} punten` },
          el("span", { style: null, "data-w": String(p.max ? Math.round((p.points / p.max) * 100) : 0) })),
      ]),
      el("td", { class: "num nowrap", text: `${p.points}/${p.max}` }),
    ]))),
  ]);
}

// ---------- fase 4: respons ----------
const ACTION_LABELS = {
  voorgesteld: ["Voorgesteld", "medium"], bezig: ["Bezig", "medium"], actief: ["Geblokkeerd", "high"],
  verlopen: ["Verlopen", "low"], opgeheven: ["Opgeheven", "low"], geweigerd: ["Geweigerd", "low"],
  mislukt: ["Mislukt", "high"],
};
function actionBadge(status) {
  const [label, cls] = ACTION_LABELS[status] || [status, "low"];
  return el("span", { class: `badge sev ${cls}` }, label);
}
function openActionForIp(ip) {
  return (state.actions || []).find((a) => a.ip === ip && ["voorgesteld", "bezig", "actief"].includes(a.status));
}
function minutesLeft(iso) {
  const ms = Date.parse(iso) - Date.now();
  return ms > 0 ? Math.ceil(ms / 60000) : 0;
}

function responseBlock(c) {
  const box = el("div", { class: "response-box" });
  const resp = state.response;
  const open = c.srcip ? openActionForIp(c.srcip) : null;
  if (open) {
    box.append(el("p", {}, [`Actie #${open.id} voor ${open.ip}: `, actionBadge(open.status),
      open.status === "actief" && open.expires_at ? ` nog ${minutesLeft(open.expires_at)} min` : ""]));
    return box;
  }
  const levels = (resp && resp.manual_propose_levels) || ["middel", "hoog"];
  let reason = null;
  if (c.origin !== "wazuh") reason = "Testfixtures leiden nooit tot een blokkering.";
  else if (!c.srcip) reason = "Geen bron-IP in deze case.";
  else if (!levels.includes(c.risk_level)) reason = `Alleen bij risico ${levels.join(" of ")}.`;
  if (!reason && !canRespond()) reason = `Je rol (${state.me ? state.me.rol : "onbekend"}) mag geen blokkering voorstellen.`;
  if (reason) { box.append(el("p", { class: "muted", text: reason })); return box; }
  const btn = el("button", { type: "button", class: "primary",
    text: `Blokkering van ${c.srcip} voorstellen` });
  btn.addEventListener("click", () => runAction(`/api/v1/cases/${c.id}/propose`, "Voorstel gemaakt."));
  box.append(btn, el("p", { class: "muted small",
    text: `Daarna is nog een goedkeuring nodig, door een andere analist of een admin (vier-ogenprincipe). ` +
          `Duur: ${(resp && resp.duration_minutes) || 15} minuten.` }));
  return box;
}

async function runAction(path, okText) {
  const msg = $("response-error");
  msg.textContent = "";
  state.confirm = null;
  try {
    await apiPost(path);
    msg.className = "ok-msg";
    msg.textContent = okText;
  } catch (e) {
    if (e instanceof AuthError) { storageDel(TOKEN_KEY); showLogin("Het token is niet meer geldig."); return; }
    msg.className = "error";
    msg.textContent = e.message;
  }
  await refresh();
}

function actionButtons(a) {
  const cell = el("div", { class: "btn-row" });
  if (!canRespond() && (a.status === "voorgesteld" || a.status === "actief")) {
    cell.append(el("span", { class: "muted small", text: "alleen lezen" }));
    return cell;
  }
  if (a.status === "voorgesteld") {
    const own = state.me && a.proposed_by === state.me.naam;
    const no = el("button", { type: "button", text: own ? "Intrekken" : "Weigeren" });
    no.addEventListener("click", () => runAction(`/api/v1/actions/${a.id}/reject`,
      own ? "Voorstel ingetrokken." : "Voorstel geweigerd."));
    if (own && !isAdmin()) {
      cell.append(el("span", { class: "muted small", text: "Eigen voorstel: wacht op een andere analist" }), no);
      return cell;
    }
    const confirming = state.confirm === a.id;
    const ok = el("button", { type: "button", class: confirming ? "danger" : "primary",
      text: confirming ? (own ? `Bevestig (vier-ogen overschrijven): blokkeer ${a.ip}` : `Bevestig: blokkeer ${a.ip}`)
                       : "Goedkeuren" });
    ok.addEventListener("click", () => {
      if (state.confirm === a.id) {
        runAction(`/api/v1/actions/${a.id}/approve`, `${a.ip} staat nu in SOAR_BLOCKLIST.`);
      } else {
        state.confirm = a.id;
        renderActions();
        setTimeout(() => { if (state.confirm === a.id) { state.confirm = null; renderActions(); } }, 6000);
      }
    });
    cell.append(ok, no);
  } else if (a.status === "actief") {
    const rel = el("button", { type: "button", text: "Nu opheffen" });
    rel.addEventListener("click", () => runAction(`/api/v1/actions/${a.id}/release`, `${a.ip} is opgeheven.`));
    cell.append(rel);
  } else {
    cell.append(el("span", { class: "muted", text: "–" }));
  }
  return cell;
}

function renderActions() {
  const resp = state.response;
  $("response-status").textContent = !resp ? "" : resp.enabled
    ? `via pfSense ${resp.pfsense_host} • ${resp.duration_minutes} min • alleen ${resp.blockable_networks.join(", ")}`
    : "pfSense-koppeling niet geconfigureerd: voorstellen kan, goedkeuren nog niet";
  const body = $("actions-table").querySelector("tbody");
  body.replaceChildren();
  const list = state.actions || [];
  $("actions-empty").hidden = list.length > 0;
  for (const a of list) {
    let when = dt(a.created_at);
    if (a.status === "actief" && a.expires_at) when = `tot ${fmtDayTime.format(new Date(a.expires_at))} (nog ${minutesLeft(a.expires_at)} min)`;
    else if (a.ended_at) when = `beëindigd ${fmtDayTime.format(new Date(a.ended_at))}`;
    const caseBtn = el("button", { type: "button", class: "link", text: `#${a.case_id}` });
    caseBtn.addEventListener("click", () => selectCase(a.case_id));
    const audit = el("details", { class: "audit" }, [
      el("summary", { text: `#${a.id}` }),
      el("ol", {}, (a.events || []).map((e) => el("li", {}, [
        el("span", { class: "when", text: fmtDayTime.format(new Date(e.ts)) }), ` ${e.event}`,
        e.detail ? el("span", { class: "muted", text: ` – ${e.detail}` }) : null,
      ]))),
    ]);
    body.append(el("tr", {}, [
      el("td", {}, audit),
      el("td", { class: "nowrap", text: a.ip }),
      el("td", {}, caseBtn),
      el("td", {}, [actionBadge(a.status), a.last_error ? el("div", { class: "small error-text", text: a.last_error }) : null]),
      el("td", { text: a.proposed_by }),
      el("td", { text: a.decided_by || (a.ended_by && a.ended_by !== "systeem" ? a.ended_by : "–") }),
      el("td", { class: "nowrap", text: when }),
      el("td", {}, actionButtons(a)),
    ]));
  }
}

// ---------- recente alerts ----------
function renderAlerts(alerts, total) {
  const body = $("alerts-table").querySelector("tbody");
  body.replaceChildren();
  $("alerts-note").textContent = total ? `laatste ${alerts.length} van ${fmtNum.format(total)}` : "";
  for (const a of alerts) {
    const caseLink = el("button", { type: "button", class: "link", text: `#${a.case_id}`,
      "aria-label": `Open case ${a.case_id}` });
    caseLink.addEventListener("click", () => selectCase(a.case_id));
    body.append(el("tr", {}, [
      el("td", { class: "nowrap", text: dt(a.alert_ts) }),
      el("td", {}, originBadge(a.origin)),
      el("td", {}, caseLink),
      el("td", { text: a.rule_id, title: a.rule_description }),
      el("td", { class: "num", text: String(a.rule_level) }),
      el("td", { class: "nowrap", text: a.agent_name }),
      el("td", { class: "nowrap", text: a.srcip || "–" }),
      el("td", { text: a.dstuser || "–" }),
      el("td", { class: "log", text: a.full_log || "–" }),
    ]));
  }
}

// ---------- start ----------
document.addEventListener("DOMContentLoaded", () => {
  $("login-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const t = $("token").value.trim();
    if (t) login(t);
  });
  $("logout").addEventListener("click", logout);
  $("refresh").addEventListener("click", refresh);
  $("autorefresh").addEventListener("change", () => { startTimer(); refresh(); });
  for (const b of document.querySelectorAll(".segmented button")) {
    b.addEventListener("click", () => {
      state.origin = b.dataset.origin;
      for (const o of document.querySelectorAll(".segmented button")) {
        o.setAttribute("aria-pressed", o === b ? "true" : "false");
      }
      clearDetail();
      refresh();
    });
  }
  let resizeTimer;
  window.addEventListener("resize", () => { clearTimeout(resizeTimer); resizeTimer = setTimeout(refresh, 250); });

  const saved = storageGet(TOKEN_KEY);
  if (saved) login(saved); else showLogin();
});

// Breedte van de meters zetten via CSSOM (CSP laat geen inline style-attributen toe).
new MutationObserver(() => {
  for (const s of document.querySelectorAll(".meter > span[data-w]")) {
    s.style.width = `${s.dataset.w}%`;
    s.removeAttribute("data-w");
  }
}).observe(document.documentElement, { childList: true, subtree: true });
