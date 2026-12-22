"""ChargeFuzz live dashboard: stdlib-only, localhost-only, fully offline.

One self-contained page (inline CSS/JS/SVG, no external URLs, fonts or
CDN) served by ``http.server.ThreadingHTTPServer``, plus a small JSON API
over the existing attack / campaign / benchmark / scorecard engines:

    GET  /                dashboard HTML
    GET  /api/health      {"ok": true, "version": ...}
    GET  /api/strategies  ["random", "mutation", "auth-binding", "bandit"]
    POST /api/attacks     {"secure": bool}
    POST /api/campaign    {"strategy": str, "secure": bool,
                           "seed": int, "budget": 1..2000}
    POST /api/benchmark   {"budget": int}   (capped)
    GET  /api/scorecard   SS 722 controls from budget-100 campaigns

Lab only: ``make_server`` refuses any non-loopback host. Errors are JSON
``{"error": ...}`` with a status code; tracebacks are never leaked.
"""

from __future__ import annotations

import ipaddress
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .attacks import run_attacks
from .benchmark import run_benchmark
from .campaign import STRATEGIES, run_campaign
from .scorecard import build_scorecard

# Shared design system: chargefuzz/design.py (paper/ink/orange instrument).

try:
    from importlib.metadata import version as _pkg_version

    VERSION = "1.2.0"  # source tree is ahead of any installed wheel
except Exception:  # not installed (running from a source tree)
    VERSION = "1.2.0"

_LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1"}
_MAX_BODY = 64 * 1024
_BENCHMARK_BUDGET_CAP = 500
_FINDINGS_CAP = 50


def _assert_loopback(host: str) -> None:
    if host in _LOOPBACK_NAMES:
        return
    try:
        if ipaddress.ip_address(host).is_loopback:
            return
    except ValueError:
        pass
    raise ValueError(
        f"refusing non-loopback host {host!r}: the ChargeFuzz dashboard "
        "is lab-only and binds to localhost"
    )



_PAGE_CSS = """
/* dashboard-only controls, same paper/ink/orange system */
.controls{display:flex;gap:28px;flex-wrap:wrap;align-items:flex-end;margin:18px 0}
.verdict .btn{background:var(--paper);color:var(--ink);border-color:var(--paper)}
.verdict .btn:hover{background:var(--ink);color:var(--paper)}
.verdict .seg{border-color:var(--paper)}
.verdict .seg button{background:var(--ink);color:var(--paper)}
.verdict .seg button[aria-checked="true"]{background:var(--paper);color:var(--ink)}
.btn{font:700 13px var(--sans);letter-spacing:.06em;text-transform:uppercase;
padding:12px 22px;background:var(--ink);color:var(--paper);
border:1px solid var(--ink);cursor:pointer;border-radius:0}
.btn:hover{background:var(--paper);color:var(--ink)}
.btn:active{background:var(--orange);border-color:var(--orange);color:var(--paper)}
.btn[disabled]{opacity:.4;cursor:wait}
.btn.ghost{background:var(--paper);color:var(--ink)}
.btn.ghost:hover{background:var(--ink);color:var(--paper)}
.seg{display:inline-flex;border:1px solid var(--ink)}
.seg button{font:700 11px var(--mono);letter-spacing:.14em;text-transform:uppercase;
padding:11px 18px;background:var(--paper);color:var(--ink);border:0;cursor:pointer}
.seg button[aria-checked="true"]{background:var(--ink);color:var(--paper)}
.seg button:hover{background:var(--ink);color:var(--paper)}
.chips{display:flex;gap:0;flex-wrap:wrap;border:1px solid var(--ink);width:max-content}
.chip{font:400 12.5px var(--mono);padding:9px 14px;background:var(--paper);
color:var(--ink);border:0;border-right:1px solid var(--hair);cursor:pointer}
.chip:last-child{border-right:0}
.chip:hover{background:var(--ink);color:var(--paper)}
.chip[aria-pressed="true"]{background:var(--ink);color:var(--paper);font-weight:700}
.field label{display:block;margin-bottom:8px}
.field input[type=number]{width:92px;padding:9px 10px;background:var(--paper);
border:1px solid var(--ink);color:var(--ink);font:400 14px var(--mono);border-radius:0}
input[type=range]{-webkit-appearance:none;appearance:none;width:220px;height:2px;
background:var(--ink);cursor:pointer}
input[type=range]::-webkit-slider-thumb{-webkit-appearance:none;width:14px;height:22px;
background:var(--paper);border:2px solid var(--ink);border-radius:0}
input[type=range]::-moz-range-thumb{width:10px;height:18px;background:var(--paper);
border:2px solid var(--ink);border-radius:0}
.summary{font-family:var(--mono);font-size:12px;letter-spacing:.06em;
text-transform:uppercase;margin:16px 0 4px;min-height:1.5em}
.summary b{color:var(--orange)}
.summary .ok{color:var(--ink)}
.err{border:1px solid var(--orange);color:var(--orange);padding:14px 16px;
font-family:var(--mono);font-size:13px;margin:12px 0}
.loading{font-family:var(--mono);font-size:12px;letter-spacing:.14em;
text-transform:uppercase;color:var(--mut);padding:18px 0}
.feed{max-height:380px;overflow:auto}
.status-line{display:flex;gap:10px;align-items:baseline}
.status-line .sq{width:9px;height:9px;background:var(--ink);display:inline-block}
.status-line .sq.down{background:var(--orange)}
.hero-q{font-family:Georgia,"Times New Roman",serif;font-size:clamp(38px,4.9vw,62px);line-height:1.0;letter-spacing:-.015em;
font-weight:400;text-transform:uppercase;margin:16px 0 20px;max-width:none}
.hero-q .fail{color:var(--orange)}

"""

_PAGE_JS = """
"use strict";
const $=id=>document.getElementById(id);
const short=s=>String(s==null?"":s).replace(/[0-9a-f]{16,}/g,m=>m.slice(0,8)+"…");
const esc=s=>String(s==null?"":s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmt=(n,d)=>n==null?"—":Number(n).toFixed(d==null?1:d);
let secure=true,strategy="auth-binding";
async function api(path,opts){
  const r=await fetch(path,Object.assign({headers:{"Content-Type":"application/json"}},opts||{}));
  let data=null;try{data=await r.json()}catch(e){}
  if(!r.ok)throw new Error((data&&data.error)||("Request failed ("+r.status+")"));
  return data;
}
const post=(path,body)=>api(path,{method:"POST",body:JSON.stringify(body||{})});
function showErr(el,err){el.innerHTML='<div class="err" role="alert">ERROR — '+esc(err.message||err)+"</div>"}
function setBusy(btn,busy,label){
  if(busy){btn.dataset.label=btn.textContent;btn.textContent=label;btn.disabled=true}
  else{btn.textContent=btn.dataset.label||btn.textContent;btn.disabled=false}
}
const mark=(ok,okT,failT)=>ok
  ?'<span class="mark">✓ '+esc(okT)+"</span>"
  :'<span class="mark mark-fail">✕ '+esc(failT)+"</span>";
/* target mode: two-state segmented switch */
const segSecure=$("cf-mode-secure"),segVuln=$("cf-mode-vuln");
function setMode(s){
  secure=s;
  segSecure.setAttribute("aria-checked",String(s));
  segVuln.setAttribute("aria-checked",String(!s));
  $("cf-mode-note").textContent=s
    ?"Hardened mock CSMS. Every attack should be blocked."
    :"Vulnerable mock CSMS. Authorization binding is off.";
}
segSecure.addEventListener("click",()=>setMode(true));
segVuln.addEventListener("click",()=>setMode(false));
document.querySelectorAll(".chip").forEach(chip=>{
  chip.addEventListener("click",()=>{
    strategy=chip.dataset.strategy;
    document.querySelectorAll(".chip").forEach(c=>
      c.setAttribute("aria-pressed",String(c===chip)));
  });
});
const budget=$("cf-budget"),budgetOut=$("cf-budget-out");
budget.addEventListener("input",()=>{budgetOut.textContent=budget.value});
/* attacks: ruled matrix table */
$("cf-run-attacks").addEventListener("click",async ev=>{
  const btn=ev.currentTarget,out=$("cf-attacks"),sum=$("cf-attacks-summary");
  setBusy(btn,true,"Running…");sum.textContent="";
  out.innerHTML='<p class="loading">Firing 9 named attacks…</p>';
  try{
    const d=await post("/api/attacks",{secure:secure});
    out.innerHTML="<table><caption class='micro'>Table 1 — Attack matrix, "+
      (d.secure?"hardened":"vulnerable")+" target</caption><thead><tr>"+
      '<th class="num">№</th><th>Attack</th><th>Detail</th><th>Result</th></tr></thead><tbody>'+
      d.results.map((r,i)=>"<tr>"+
        '<td class="num">'+String(i+1).padStart(2,"0")+"</td>"+
        '<td class="mono">'+esc(r.attack)+"</td>"+
        '<td class="detail">'+esc(short(r.detail))+"</td>"+
        "<td>"+mark(!r.succeeded,"BLOCKED","SUCCEEDED")+"</td></tr>").join("")+
      "</tbody></table>";
    sum.innerHTML=(d.secure?"Hardened":"Vulnerable")+" target — "+
      (d.findings===0
        ?'<span class="ok">0 / '+d.results.length+" succeeded. Binding held.</span>"
        :"<b>"+d.findings+" / "+d.results.length+" succeeded.</b>");
  }catch(err){showErr(out,err);sum.textContent=""}
  setBusy(btn,false);
});
/* campaign: findings as ruled rows */
$("cf-run-campaign").addEventListener("click",async ev=>{
  const btn=ev.currentTarget,out=$("cf-findings"),sum=$("cf-campaign-summary");
  setBusy(btn,true,"Fuzzing…");sum.textContent="";
  out.innerHTML='<p class="loading">Campaign running…</p>';
  try{
    const d=await post("/api/campaign",{strategy:strategy,secure:secure,
      seed:Number($("cf-seed").value||0),budget:Number(budget.value)});
    const total=d.findings_total==null?d.findings.length:d.findings_total;
    sum.innerHTML=esc(d.strategy)+" · "+(d.secure?"hardened":"vulnerable")+
      " · seed "+esc(d.seed)+" · "+
      (total===0?'<span class="ok">0 findings</span>':"<b>"+total+" findings</b>")+
      " in "+esc(d.steps)+" steps"+
      (d.first_bug_step!=null?" · first at step "+esc(d.first_bug_step):"")+
      (d.findings_truncated?" · first "+d.findings.length+" shown":"");
    out.innerHTML=d.findings.length
      ?'<div class="feed"><table><thead><tr><th class="num">Step</th><th>Kind</th><th>Detail</th></tr></thead><tbody>'+
        d.findings.map(f=>"<tr>"+
          '<td class="num">'+esc(f.step)+"</td>"+
          '<td class="mono">'+esc(f.kind)+"</td>"+
          '<td class="detail">'+esc(short(f.detail))+"</td></tr>").join("")+
        "</tbody></table></div>"
      :'<div class="empty"><b>No findings</b>The target held for the whole budget.</div>';
  }catch(err){showErr(out,err);sum.textContent=""}
  setBusy(btn,false);
});
/* benchmark: ruled bar table, ink bars, orange = fastest */
$("cf-run-benchmark").addEventListener("click",async ev=>{
  const btn=ev.currentTarget,out=$("cf-benchmark"),sum=$("cf-benchmark-summary");
  setBusy(btn,true,"Benchmarking…");sum.textContent="";
  out.innerHTML='<p class="loading">Equal budget, three seeds…</p>';
  try{
    const d=await post("/api/benchmark",{budget:100});
    const rows=d.rows||d;
    const vuln=rows.filter(r=>!r.secure);
    const vals=vuln.map(r=>r.mean_first_bug_step==null?0:r.mean_first_bug_step);
    const max=Math.max(1,...vals);
    const fastest=Math.min(...vals.filter(v=>v>0));
    out.innerHTML='<p class=micro style="margin:14px 0 4px">Fig. 1 — Mean steps to first bug, vulnerable target. Orange is fastest.</p>'+
      '<div class="bars">'+vuln.map(r=>{
        const v=r.mean_first_bug_step;
        const pct=v==null?0:Math.max(1.5,100*v/max);
        return '<div class="bar-row"><span class="name">'+esc(r.strategy)+"</span>"+
          '<span class="bar-track"><span class="bar-fill'+(v===fastest?" fast":"")+
          '" style="display:block;width:'+pct+'%"></span></span>'+
          '<span class="bar-val">'+fmt(v)+"</span></div>";
      }).join("")+"</div>"+
      "<table><caption class='micro'>Table 2 — Full benchmark</caption><thead><tr>"+
      "<th>Strategy</th><th>Target</th>"+'<th class="num">Findings/run</th>'+
      '<th class="num">1st bug</th></tr></thead><tbody>'+
      rows.map(r=>"<tr>"+
        '<td class="mono">'+esc(r.strategy)+"</td>"+
        "<td>"+(r.secure?"secure":"vulnerable")+"</td>"+
        '<td class="num">'+fmt(r.mean_findings)+" ± "+fmt(r.sd_findings)+"</td>"+
        '<td class="num">'+fmt(r.mean_first_bug_step)+"</td></tr>").join("")+
      "</tbody></table>";
    sum.innerHTML="3 seeds · budget "+esc(d.budget||100)+
      ' · <span class="ok">secure target must read 0</span>';
  }catch(err){showErr(out,err);sum.textContent=""}
  setBusy(btn,false);
});
/* scorecard: compliance checklist table */
async function loadScorecard(){
  const out=$("cf-scorecard"),sum=$("cf-scorecard-summary");
  out.innerHTML='<p class="loading">Building scorecard from live campaigns…</p>';
  try{
    const d=await api("/api/scorecard");
    const controls=d.controls||d;
    out.innerHTML="<table><caption class='micro'>Table 3 — SS 722 controls, lab self-assessment</caption>"+
      "<thead><tr><th>ID</th><th>Control</th><th>Evidence</th><th>Status</th></tr></thead><tbody>"+
      controls.map(c=>"<tr>"+
        '<td class="mono">'+esc(c.id)+"</td>"+
        "<td><b>"+esc(c.title)+'</b><div class="detail">'+esc(c.plain)+"</div></td>"+
        '<td class="detail">'+esc(c.evidence)+"</td>"+
        "<td>"+mark(c.status==="PASS","PASS",c.status)+"</td></tr>").join("")+
      "</tbody></table>";
    const pass=controls.filter(c=>c.status==="PASS").length;
    sum.innerHTML=(pass===controls.length
      ?'<span class="ok">'+pass+" / "+controls.length+" controls passing</span>"
      :"<b>"+pass+" / "+controls.length+" controls passing</b>")+
      " · budget-"+esc(d.budget||100)+" campaigns";
  }catch(err){showErr(out,err);sum.textContent=""}
}
$("cf-run-scorecard").addEventListener("click",loadScorecard);
(async()=>{
  try{
    const h=await api("/api/health");
    $("cf-status-text").textContent="Live · v"+h.version+" · localhost lab";
  }catch(e){
    $("cf-dot").classList.add("down");
    $("cf-status-text").textContent="API unreachable";
  }
  loadScorecard();
})();

"""

_PAGE_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ChargeFuzz — OCPP authorization-binding test instrument</title>
<style>__CSS__</style>
</head>
<body>
<div class="wrap">
  <header class="mast">
    <div class="wordmark">ChargeFuzz<sup>OCPP 1.6J / 2.0.1</sup></div>
    <div class="mast-meta">
      <span class="status-line"><span class="sq" id="cf-dot" aria-hidden="true"></span>
      <b id="cf-status-text">Connecting…</b></span><br>
      Authorization-binding test instrument · v__VERSION__
    </div>
  </header>

  <div class="verdict">
    <div>
      <p class="micro"><b>The question</b> — one charger, another charger's session</p>
      <h1 class="hero-q">Can charger B stop charger A&rsquo;s session<span class="fail">?</span></h1>
      <p class="lede">Schema validation passes. Authorization binding is where
      charging servers break. Fire the named attacks, run a campaign, read
      the matrix. Every result below is live from the local lab target.</p>
      <div class="controls">
        <div class="field"><label class="micro" id="cf-mode-label">Target</label>
          <div class="seg" role="group" aria-labelledby="cf-mode-label">
            <button type="button" id="cf-mode-secure" role="switch" aria-checked="true">Secure</button>
            <button type="button" id="cf-mode-vuln" role="switch" aria-checked="false">Vulnerable</button>
          </div></div>
        <button type="button" class="btn" id="cf-run-attacks">Run attacks</button>
      </div>
      <p class="micro" id="cf-mode-note">Hardened mock CSMS. Every attack should be blocked.</p>
    </div>
    <aside class="readout" aria-label="Instrument readout">
      <p class="micro" style="margin:0 0 10px">Instrument</p>
      <figure class="connector" style="margin:0;padding:0">__CONNECTOR__
        <figcaption><b>Fig. 0</b> — Type 2 inlet<br>PE · N · L1 L2 L3 · PP · CP</figcaption>
      </figure>
      <dl>
        <div class="row"><dt>Named attacks</dt><dd>9</dd></div>
        <div class="row"><dt>Strategies</dt><dd>4 + Q-learning</dd></div>
        <div class="row"><dt>Scorecard</dt><dd>SS 722</dd></div>
        <div class="row"><dt>Scope</dt><dd>localhost only</dd></div>
      </dl>
    </aside>
  </div>

  <section aria-labelledby="cf-attacks-h">
    <div class="sec-head"><span class="sec-no">01</span><h2 id="cf-attacks-h">Attack matrix</h2>
    <p class="sub">Cross-station stop, impersonation, displacement, replay,
    idTag enumeration, billing manipulation. Replayable, named, counted.</p></div>
    <p class="summary" id="cf-attacks-summary" aria-live="polite"></p>
    <div id="cf-attacks"><div class="empty"><b>Not run yet</b>
      Choose a target above and run the attacks.</div></div>
  </section>

  <section aria-labelledby="cf-campaign-h">
    <div class="sec-head"><span class="sec-no">02</span><h2 id="cf-campaign-h">Campaign</h2>
    <p class="sub">Random, mutation, targeted auth-binding and a UCB bandit
    under one budget. Findings are invariant violations, not crashes.</p></div>
    <div class="controls">
      <div class="field"><label class="micro" id="cf-strategy-label">Strategy</label>
        <div class="chips" role="group" aria-labelledby="cf-strategy-label">
          <button type="button" class="chip" data-strategy="random" aria-pressed="false">random</button>
          <button type="button" class="chip" data-strategy="mutation" aria-pressed="false">mutation</button>
          <button type="button" class="chip" data-strategy="auth-binding" aria-pressed="true">auth-binding</button>
          <button type="button" class="chip" data-strategy="bandit" aria-pressed="false">bandit</button>
        </div></div>
      <div class="field"><label class="micro" for="cf-budget">Budget · <output id="cf-budget-out" for="cf-budget">200</output> steps</label>
        <input type="range" id="cf-budget" min="10" max="1000" step="10" value="200"></div>
      <div class="field"><label class="micro" for="cf-seed">Seed</label>
        <input type="number" id="cf-seed" value="0" step="1"></div>
      <button type="button" class="btn" id="cf-run-campaign">Run campaign</button>
    </div>
    <p class="summary" id="cf-campaign-summary" aria-live="polite"></p>
    <div id="cf-findings"><div class="empty"><b>Not run yet</b>
      Findings will be listed here by step.</div></div>
  </section>

  <section aria-labelledby="cf-benchmark-h">
    <div class="sec-head"><span class="sec-no">03</span><h2 id="cf-benchmark-h">Benchmark</h2>
    <p class="sub">Equal budget, three seeds, both targets. Learned search
    does not always beat the targeted test; the table says so either way.</p></div>
    <div class="controls">
      <button type="button" class="btn ghost" id="cf-run-benchmark">Run benchmark</button>
      <span class="micro">Budget 100 · seeds 0–2</span>
    </div>
    <p class="summary" id="cf-benchmark-summary" aria-live="polite"></p>
    <div id="cf-benchmark"><div class="empty"><b>Not run yet</b>
      Run the benchmark to compare strategies.</div></div>
  </section>

  <section aria-labelledby="cf-scorecard-h">
    <div class="sec-head"><span class="sec-no">04</span><h2 id="cf-scorecard-h">SS 722 controls</h2>
    <p class="sub">Singapore CSMS cybersecurity controls, built live from
    campaigns against both targets. Lab self-assessment, not certification.</p></div>
    <div class="controls">
      <button type="button" class="btn ghost" id="cf-run-scorecard">Rebuild scorecard</button>
    </div>
    <p class="summary" id="cf-scorecard-summary" aria-live="polite"></p>
    <div id="cf-scorecard"><p class="loading">Building scorecard…</p></div>
  </section>

  <footer>
    <div><b>Lab only.</b> This instrument binds to localhost and refuses
    other targets. Never point it at live chargers or networks you do not
    own or hold written permission for.</div>
    <div class="fn">CHARGEFUZZ v__VERSION__<br>OFFLINE · NO FONTS · NO CDN<br>SELF-CONTAINED PAGE</div>
  </footer>
</div>
<script>__JS__</script>
</body>
</html>

"""


def dashboard_html() -> str:
    """The full self-contained dashboard page (no external references)."""
    from .design import DESIGN_CSS, connector_svg
    return (_PAGE_HTML.replace("__CSS__", DESIGN_CSS + _PAGE_CSS)
            .replace("__JS__", _PAGE_JS)
            .replace("__CONNECTOR__", connector_svg("#f4f1ea"))
            .replace("__VERSION__", VERSION))


# --------------------------------------------------------------------------
# API handlers (pure functions: payload dict -> (status, JSON-able object))
# --------------------------------------------------------------------------

class _BadRequest(ValueError):
    pass


def _require_bool(payload: dict, key: str, default: bool) -> bool:
    value = payload.get(key, default)
    if not isinstance(value, bool):
        raise _BadRequest(f"{key} must be a boolean")
    return value


def _require_int(payload: dict, key: str, default: int) -> int:
    value = payload.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int):
        raise _BadRequest(f"{key} must be an integer")
    return value


def _api_attacks(payload: dict):
    secure = _require_bool(payload, "secure", True)
    results = [
        {"attack": r["attack"], "succeeded": bool(r["succeeded"]),
         "detail": str(r["detail"])}
        for r in run_attacks(secure=secure)
    ]
    findings = sum(1 for r in results if r["succeeded"])
    return 200, {"secure": secure, "findings": findings, "results": results}


def _api_campaign(payload: dict):
    strategy = payload.get("strategy", "auth-binding")
    if strategy not in STRATEGIES:
        raise _BadRequest(
            f"unknown strategy {strategy!r}; expected one of {list(STRATEGIES)}")
    secure = _require_bool(payload, "secure", True)
    seed = _require_int(payload, "seed", 0)
    budget = _require_int(payload, "budget", 200)
    if not 1 <= budget <= 2000:
        raise _BadRequest("budget must be between 1 and 2000")
    result = dict(run_campaign(strategy=strategy, secure=secure,
                               seed=seed, budget=budget))
    findings = result.get("findings", [])
    result["findings_total"] = len(findings)
    result["findings_truncated"] = len(findings) > _FINDINGS_CAP
    result["findings"] = findings[:_FINDINGS_CAP]
    return 200, result


def _api_benchmark(payload: dict):
    budget = _require_int(payload, "budget", 100)
    if budget < 1:
        raise _BadRequest("budget must be at least 1")
    budget = min(budget, _BENCHMARK_BUDGET_CAP)
    rows = run_benchmark(seeds=(0, 1, 2), budget=budget)
    return 200, {"budget": budget, "seeds": [0, 1, 2], "rows": rows}


def _api_scorecard():
    budget = 100
    campaigns = [run_campaign(strategy, secure=secure, seed=0, budget=budget)
                 for strategy in STRATEGIES for secure in (True, False)]
    return 200, {"budget": budget, "controls": build_scorecard(campaigns)}


# --------------------------------------------------------------------------
# HTTP server
# --------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    server_version = "ChargeFuzz"
    protocol_version = "HTTP/1.1"

    # -- plumbing ------------------------------------------------------
    def log_message(self, *args):  # keep the lab console clean
        pass

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; "
            "script-src 'unsafe-inline'; connect-src 'self'; "
            "img-src data:; base-uri 'none'; form-action 'none'")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, obj) -> None:
        self._send(status, json.dumps(obj).encode("utf-8"),
                   "application/json; charset=utf-8")

    def _send_error_json(self, status: int, message: str) -> None:
        self._send_json(status, {"error": message})

    def _read_payload(self) -> dict:
        length = self.headers.get("Content-Length")
        if length is None:
            return {}
        try:
            size = int(length)
        except ValueError:
            raise _BadRequest("invalid Content-Length")
        if size < 0 or size > _MAX_BODY:
            raise _BadRequest("request body too large")
        raw = self.rfile.read(size) if size else b""
        if not raw.strip():
            return {}
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise _BadRequest("request body must be valid JSON")
        if not isinstance(payload, dict):
            raise _BadRequest("request body must be a JSON object")
        return payload

    # -- routing -------------------------------------------------------
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        try:
            if path == "/":
                self._send(200, dashboard_html().encode("utf-8"),
                           "text/html; charset=utf-8")
            elif path == "/api/health":
                self._send_json(200, {"ok": True, "version": VERSION})
            elif path == "/api/strategies":
                self._send_json(200, list(STRATEGIES))
            elif path == "/api/scorecard":
                status, obj = _api_scorecard()
                self._send_json(status, obj)
            elif path.startswith("/api/"):
                self._send_error_json(404, f"unknown endpoint: {path}")
            else:
                self._send_error_json(404, f"not found: {path}")
        except Exception:
            self._send_error_json(500, "internal error")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        routes = {"/api/attacks": _api_attacks,
                  "/api/campaign": _api_campaign,
                  "/api/benchmark": _api_benchmark}
        handler = routes.get(path)
        if handler is None:
            self._send_error_json(404, f"unknown endpoint: {path}")
            return
        try:
            status, obj = handler(self._read_payload())
            self._send_json(status, obj)
        except _BadRequest as exc:
            self._send_error_json(400, str(exc))
        except Exception:
            self._send_error_json(500, "internal error")

    def _method_not_allowed(self):
        self._send_error_json(405, f"method not allowed: {self.command}")

    do_PUT = do_DELETE = do_PATCH = _method_not_allowed


def make_server(host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    """Create (but do not start) the dashboard server. Localhost only."""
    _assert_loopback(host)
    server = ThreadingHTTPServer((host, port), _Handler)
    server.daemon_threads = True
    return server


def serve_ui(host: str = "127.0.0.1", port: int = 0) -> None:
    """Serve the dashboard (blocking). Prints the URL; Ctrl-C to stop."""
    server = make_server(host=host, port=port)
    bound_host, bound_port = server.server_address[:2]
    print(f"ChargeFuzz dashboard: http://{bound_host}:{bound_port}/ "
          "(lab only, Ctrl-C to stop)", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":  # pragma: no cover
    serve_ui(port=8766)
