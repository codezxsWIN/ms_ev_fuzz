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

# NOTE: design.py's DESIGN_CSS is the report design system; its cf-*
# class names collide with this page's, so the dashboard carries its own
# CSS built on the same tokens (aurora violet->cyan, glass, mono labels).

try:
    from importlib.metadata import version as _pkg_version

    VERSION = _pkg_version("chargefuzz")
except Exception:  # not installed (running from a source tree)
    VERSION = "1.1.0"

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


# --------------------------------------------------------------------------
# Page CSS below is
# self-sufficient and cf- prefixed so it never collides with the design
# system or depends on it. Palette: near-black indigo, violet -> cyan
# aurora, glass cards, mono micro-labels. No external anything.
# --------------------------------------------------------------------------

_PAGE_CSS = """
:root{
--cf-bg:#07070d;--cf-bg2:#0b0b16;--cf-ink:#e8eaf6;--cf-mut:#9aa0bd;--cf-dim:#62677f;
--cf-line:rgba(255,255,255,.09);--cf-glass:rgba(255,255,255,.035);
--cf-vio:#8b5cf6;--cf-cy:#22d3ee;--cf-red:#fb4d63;--cf-grn:#34d399;--cf-amb:#fbbf24;
--cf-grad:linear-gradient(115deg,#a78bfa,#8b5cf6 38%,#22d3ee);
--cf-sans:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Helvetica,Arial,sans-serif;
--cf-mono:ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--cf-bg);color:var(--cf-ink);min-height:100vh;overflow-x:hidden;
font:400 15px/1.55 var(--cf-sans);letter-spacing:.1px}
.cf-bg{position:fixed;inset:0;z-index:-2;overflow:hidden;background:
radial-gradient(1200px 700px at 78% -12%,rgba(139,92,246,.20),transparent 60%),
radial-gradient(900px 620px at 6% 16%,rgba(34,211,238,.15),transparent 55%),var(--cf-bg)}
.cf-bg::before{content:"";position:absolute;inset:0;
background-image:linear-gradient(rgba(255,255,255,.035) 1px,transparent 1px),
linear-gradient(90deg,rgba(255,255,255,.035) 1px,transparent 1px);background-size:46px 46px;
-webkit-mask:radial-gradient(circle at 50% 22%,#000 0,transparent 78%);
mask:radial-gradient(circle at 50% 22%,#000 0,transparent 78%)}
.cf-bg::after{content:"";position:absolute;inset:0;
background:radial-gradient(ellipse at 50% 40%,transparent 50%,rgba(4,4,10,.92))}
.cf-orb{position:absolute;border-radius:50%;filter:blur(90px);opacity:.5}
.cf-o1{width:520px;height:520px;top:-140px;left:-90px;background:#7c3aed;animation:cf-drift 26s ease-in-out infinite}
.cf-o2{width:460px;height:460px;top:-70px;right:-120px;background:#0e7490;animation:cf-drift 32s ease-in-out infinite reverse}
.cf-o3{width:520px;height:520px;bottom:-260px;left:44%;background:#6d28d9;opacity:.38;animation:cf-drift 38s ease-in-out infinite}
@keyframes cf-drift{50%{transform:translate(70px,52px) scale(1.12)}}
.cf-wrap{max-width:1180px;margin:0 auto;padding:26px 22px 40px}
.cf-mono{font-family:var(--cf-mono);font-size:10.5px;letter-spacing:.17em;
text-transform:uppercase;color:var(--cf-dim)}
.cf-glass{position:relative;background:linear-gradient(180deg,var(--cf-glass),rgba(255,255,255,.012));
border:1px solid var(--cf-line);border-radius:18px;
box-shadow:0 24px 55px -24px rgba(0,0,0,.75),inset 0 1px 0 rgba(255,255,255,.055);
backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px)}
/* masthead / hero */
.cf-mast{display:flex;align-items:center;justify-content:space-between;gap:16px;
padding:16px 20px;margin-bottom:18px;flex-wrap:wrap}
.cf-brand{display:flex;align-items:center;gap:13px}
.cf-mark{width:34px;height:34px;border-radius:10px;background:var(--cf-grad);
display:grid;place-items:center;box-shadow:0 0 26px rgba(139,92,246,.55);flex:0 0 auto}
.cf-word{font:800 21px/1 var(--cf-sans);letter-spacing:.14em;
background:var(--cf-grad);-webkit-background-clip:text;background-clip:text;color:transparent}
.cf-status{display:flex;align-items:center;gap:9px}
.cf-dot{width:8px;height:8px;border-radius:50%;background:var(--cf-grn);
animation:cf-ping 2s ease-out infinite}
.cf-dot.cf-down{background:var(--cf-red);animation:none}
@keyframes cf-ping{0%{box-shadow:0 0 0 0 rgba(52,211,153,.55)}70%,100%{box-shadow:0 0 0 9px rgba(52,211,153,0)}}
.cf-hero{padding:38px 34px 30px;margin-bottom:18px;overflow:hidden}
.cf-hero::before{content:"";position:absolute;inset:0 0 auto 0;height:1px;background:var(--cf-grad);opacity:.8}
.cf-hero h1{margin:10px 0 12px;font-size:clamp(30px,4.6vw,50px);line-height:1.06;
letter-spacing:-.02em;font-weight:800;max-width:15em}
.cf-hero h1 .cf-grad-text{background:var(--cf-grad);-webkit-background-clip:text;
background-clip:text;color:transparent}
.cf-hero p{margin:0;color:var(--cf-mut);max-width:44em;font-size:16px}
.cf-hero-row{display:flex;align-items:center;gap:18px;flex-wrap:wrap;margin-top:26px}
.cf-stats{display:flex;gap:26px;flex-wrap:wrap;margin-top:28px;padding-top:20px;
border-top:1px solid var(--cf-line)}
.cf-stat b{display:block;font-size:22px;font-weight:750;letter-spacing:-.01em}
.cf-stat span{font-family:var(--cf-mono);font-size:10px;letter-spacing:.16em;
text-transform:uppercase;color:var(--cf-dim)}
/* controls */
.cf-btn{display:inline-flex;align-items:center;gap:9px;padding:12px 20px;border-radius:12px;
font:650 14px var(--cf-sans);cursor:pointer;border:1px solid transparent;color:var(--cf-ink);
background:rgba(255,255,255,.04);transition:transform .16s,box-shadow .2s,background .2s,opacity .2s}
.cf-btn:hover{transform:translateY(-1px)}
.cf-btn:active{transform:translateY(1px)}
.cf-btn[disabled]{opacity:.45;cursor:wait;transform:none}
.cf-btn.cf-primary{background:var(--cf-grad);color:#05060d;
box-shadow:0 12px 28px -10px rgba(139,92,246,.65)}
.cf-btn.cf-primary:hover{box-shadow:0 18px 38px -10px rgba(34,211,238,.55)}
.cf-btn.cf-ghost{border-color:var(--cf-line)}
.cf-btn.cf-ghost:hover{background:rgba(255,255,255,.08)}
.cf-btn:focus-visible,.cf-chip:focus-visible,.cf-tgl:focus-visible,
input:focus-visible{outline:2px solid var(--cf-cy);outline-offset:2px}
.cf-tgl{position:relative;width:212px;height:40px;border-radius:999px;flex:0 0 auto;
background:rgba(255,255,255,.05);border:1px solid var(--cf-line);cursor:pointer;padding:0;
font-family:var(--cf-sans)}
.cf-tgl .cf-th{position:absolute;top:3px;bottom:3px;left:3px;width:calc(50% - 3px);
border-radius:999px;background:linear-gradient(115deg,#22d3ee,#34d399);
transition:transform .34s cubic-bezier(.5,1.4,.5,1),background .3s;
box-shadow:0 6px 18px -4px rgba(34,211,238,.55)}
.cf-tgl[aria-checked="false"] .cf-th{transform:translateX(100%);
background:linear-gradient(115deg,#8b5cf6,#fb4d63);
box-shadow:0 6px 18px -4px rgba(251,77,99,.5)}
.cf-tgl .cf-lb{position:absolute;top:50%;transform:translateY(-50%);width:50%;text-align:center;
font:700 10.5px var(--cf-sans);letter-spacing:.15em;text-transform:uppercase;
color:var(--cf-mut);pointer-events:none;transition:color .2s}
.cf-tgl .cf-l1{left:0}.cf-tgl .cf-l2{right:0}
.cf-tgl[aria-checked="true"] .cf-l1{color:#04121a}
.cf-tgl[aria-checked="false"] .cf-l2{color:#fff}
.cf-chips{display:flex;flex-wrap:wrap;gap:9px}
.cf-chip{padding:8px 15px;border-radius:999px;border:1px solid var(--cf-line);
background:rgba(255,255,255,.03);color:var(--cf-mut);font:600 13px var(--cf-sans);
cursor:pointer;transition:all .18s}
.cf-chip:hover{color:var(--cf-ink);border-color:rgba(255,255,255,.24)}
.cf-chip[aria-pressed="true"]{background:var(--cf-grad);color:#05060d;border-color:transparent;
box-shadow:0 8px 20px -8px rgba(139,92,246,.7)}
.cf-field label{display:block;margin-bottom:8px}
.cf-field input[type=number]{width:96px;padding:9px 12px;border-radius:10px;
background:rgba(255,255,255,.04);border:1px solid var(--cf-line);color:var(--cf-ink);
font:600 14px var(--cf-mono)}
input[type=range]{-webkit-appearance:none;appearance:none;width:210px;height:6px;border-radius:99px;
background:linear-gradient(90deg,var(--cf-vio),var(--cf-cy));cursor:pointer}
input[type=range]::-webkit-slider-thumb{-webkit-appearance:none;width:18px;height:18px;border-radius:50%;
background:#fff;border:3px solid var(--cf-vio);box-shadow:0 0 14px rgba(139,92,246,.7)}
input[type=range]::-moz-range-thumb{width:14px;height:14px;border-radius:50%;
background:#fff;border:3px solid var(--cf-vio);box-shadow:0 0 14px rgba(139,92,246,.7)}
/* panels */
.cf-grid{display:grid;grid-template-columns:1fr 1fr;gap:18px;margin-bottom:18px}
@media(max-width:880px){.cf-grid{grid-template-columns:1fr}.cf-hero{padding:28px 22px}}
.cf-panel{padding:24px}
.cf-panel h2{margin:6px 0 8px;font-size:19px;letter-spacing:-.01em}
.cf-panel .cf-sub{margin:0 0 18px;color:var(--cf-mut);font-size:13.5px}
.cf-controls{display:flex;align-items:flex-end;gap:20px;flex-wrap:wrap;margin-bottom:18px}
.cf-empty{border:1px dashed rgba(255,255,255,.14);border-radius:14px;padding:26px 20px;
text-align:center;color:var(--cf-dim);font-size:13.5px}
.cf-summary{font-family:var(--cf-mono);font-size:11px;letter-spacing:.12em;
text-transform:uppercase;color:var(--cf-mut);margin:0 0 14px;min-height:1.4em}
.cf-summary b{color:var(--cf-ink)}
/* attack cards */
.cf-cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px}
.cf-card{border:1px solid var(--cf-line);border-radius:14px;padding:15px 16px;
background:rgba(255,255,255,.025);opacity:0;transform:translateY(14px) scale(.985);
transition:opacity .5s ease,transform .5s cubic-bezier(.2,.9,.3,1.2)}
.cf-card.cf-in{opacity:1;transform:none}
.cf-card.cf-blocked{border-color:rgba(34,211,238,.35);
box-shadow:0 0 24px -8px rgba(34,211,238,.45),inset 0 0 18px -12px rgba(34,211,238,.6)}
.cf-card.cf-succeeded{border-color:rgba(251,77,99,.45);
box-shadow:0 0 26px -8px rgba(251,77,99,.55),inset 0 0 18px -12px rgba(139,92,246,.8)}
.cf-card .cf-name{font:700 13.5px var(--cf-mono);letter-spacing:.02em;word-break:break-word}
.cf-card .cf-detail{margin-top:8px;color:var(--cf-mut);font-size:12px;
font-family:var(--cf-mono);word-break:break-word;max-height:5.2em;overflow:hidden}
.cf-pill{display:inline-block;padding:3px 10px;border-radius:999px;margin-bottom:9px;
font:700 10px var(--cf-mono);letter-spacing:.14em;text-transform:uppercase}
.cf-pill.cf-ok{background:rgba(34,211,238,.13);color:#67e8f9;border:1px solid rgba(34,211,238,.4)}
.cf-pill.cf-bad{background:rgba(251,77,99,.13);color:#fda4af;border:1px solid rgba(251,77,99,.45)}
.cf-pill.cf-pass{background:rgba(52,211,153,.12);color:#6ee7b7;border:1px solid rgba(52,211,153,.4)}
.cf-pill.cf-fail{background:rgba(251,77,99,.13);color:#fda4af;border:1px solid rgba(251,77,99,.45)}
.cf-pill.cf-na{background:rgba(251,191,36,.1);color:#fcd34d;border:1px solid rgba(251,191,36,.4)}
/* findings feed */
.cf-feed{display:flex;flex-direction:column;gap:8px;max-height:340px;overflow:auto;padding-right:4px}
.cf-row{display:flex;gap:12px;align-items:baseline;padding:10px 13px;border-radius:11px;
border:1px solid var(--cf-line);background:rgba(255,255,255,.022);
opacity:0;transform:translateX(-10px);transition:opacity .45s ease,transform .45s ease}
.cf-row.cf-in{opacity:1;transform:none}
.cf-row .cf-step{font:700 11px var(--cf-mono);color:var(--cf-cy);flex:0 0 auto}
.cf-row .cf-kind{font:700 12.5px var(--cf-mono);flex:0 0 auto}
.cf-row .cf-what{color:var(--cf-mut);font-size:12.5px}
/* benchmark bars */
.cf-bar-row{margin-bottom:16px;opacity:0;transform:translateY(10px);
transition:opacity .5s ease,transform .5s ease}
.cf-bar-row.cf-in{opacity:1;transform:none}
.cf-bar-head{display:flex;justify-content:space-between;gap:12px;align-items:baseline;margin-bottom:7px}
.cf-bar-head .cf-name{font:700 13px var(--cf-mono)}
.cf-bar-head .cf-meta{font:11px var(--cf-mono);color:var(--cf-dim);text-align:right}
.cf-track{height:10px;border-radius:99px;background:rgba(255,255,255,.06);overflow:hidden;margin-bottom:5px}
.cf-fill{height:100%;width:0;border-radius:99px;transition:width 1s cubic-bezier(.2,.8,.25,1)}
.cf-fill.cf-vuln{background:linear-gradient(90deg,var(--cf-vio),var(--cf-red));
box-shadow:0 0 16px rgba(251,77,99,.5)}
.cf-fill.cf-sec{background:linear-gradient(90deg,#0e7490,var(--cf-cy));
box-shadow:0 0 16px rgba(34,211,238,.45)}
.cf-legend{display:flex;gap:18px;flex-wrap:wrap;margin-bottom:16px}
.cf-legend span{display:inline-flex;align-items:center;gap:7px;font-size:12px;color:var(--cf-mut)}
.cf-swatch{width:18px;height:8px;border-radius:99px}
/* scorecard */
.cf-score{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px}
.cf-ctrl{border:1px solid var(--cf-line);border-radius:14px;padding:16px;
background:rgba(255,255,255,.025);opacity:0;transform:translateY(12px);
transition:opacity .5s ease,transform .5s ease}
.cf-ctrl.cf-in{opacity:1;transform:none}
.cf-ctrl .cf-id{font:700 11px var(--cf-mono);color:var(--cf-dim);letter-spacing:.14em}
.cf-ctrl h3{margin:7px 0 6px;font-size:14.5px;line-height:1.35}
.cf-ctrl p{margin:0 0 12px;color:var(--cf-mut);font-size:12.5px}
.cf-ctrl .cf-ev{font:11px var(--cf-mono);color:var(--cf-dim)}
/* shimmer + errors + footer */
.cf-skel{border-radius:14px;min-height:86px;border:1px solid var(--cf-line);
background:linear-gradient(100deg,rgba(255,255,255,.03) 40%,rgba(139,92,246,.14) 50%,rgba(255,255,255,.03) 60%);
background-size:220% 100%;animation:cf-shimmer 1.25s linear infinite}
@keyframes cf-shimmer{to{background-position:-220% 0}}
.cf-err{border:1px solid rgba(251,77,99,.45);background:rgba(251,77,99,.08);color:#fecdd3;
border-radius:12px;padding:13px 16px;font-size:13.5px}
.cf-foot{display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;
padding:18px 6px 4px;color:var(--cf-dim);font-size:12.5px}
.cf-foot b{color:var(--cf-mut)}
::-webkit-scrollbar{width:9px;height:9px}
::-webkit-scrollbar-thumb{background:rgba(139,92,246,.35);border-radius:20px}
@media(prefers-reduced-motion:reduce){
*,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;
transition-duration:.01ms!important}
.cf-card,.cf-row,.cf-bar-row,.cf-ctrl{opacity:1;transform:none}}
"""

_PAGE_JS = """
"use strict";
const $=id=>document.getElementById(id);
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
function shimmer(el,n){el.innerHTML=Array.from({length:n},()=>'<div class="cf-skel" aria-hidden="true"></div>').join("")}
function showErr(el,err){el.innerHTML='<div class="cf-err" role="alert">'+esc(err.message||err)+"</div>"}
function stagger(el,sel){
  el.querySelectorAll(sel).forEach((node,i)=>{
    setTimeout(()=>node.classList.add("cf-in"),60*i+30)});
}
function setBusy(btn,busy,label){
  if(busy){btn.dataset.label=btn.textContent;btn.textContent=label;btn.disabled=true}
  else{btn.textContent=btn.dataset.label||btn.textContent;btn.disabled=false}
}
/* toggle */
const tgl=$("cf-toggle");
tgl.addEventListener("click",()=>{
  secure=!secure;
  tgl.setAttribute("aria-checked",String(secure));
  $("cf-mode-note").textContent=secure
    ?"Hardened mock CSMS — every attack should be blocked."
    :"Vulnerable mock CSMS — watch the authorization binding break.";
});
/* strategy chips */
document.querySelectorAll(".cf-chip").forEach(chip=>{
  chip.addEventListener("click",()=>{
    strategy=chip.dataset.strategy;
    document.querySelectorAll(".cf-chip").forEach(c=>
      c.setAttribute("aria-pressed",String(c===chip)));
  });
});
const budget=$("cf-budget"),budgetOut=$("cf-budget-out");
budget.addEventListener("input",()=>{budgetOut.textContent=budget.value});
/* attacks */
$("cf-run-attacks").addEventListener("click",async ev=>{
  const btn=ev.currentTarget,out=$("cf-attacks"),sum=$("cf-attacks-summary");
  setBusy(btn,true,"Running attacks…");sum.textContent="";shimmer(out,6);
  try{
    const d=await post("/api/attacks",{secure:secure});
    out.innerHTML=d.results.map(r=>
      '<article class="cf-card '+(r.succeeded?"cf-succeeded":"cf-blocked")+'">'+
      '<span class="cf-pill '+(r.succeeded?"cf-bad":"cf-ok")+'">'+
      (r.succeeded?"Succeeded":"Blocked")+"</span>"+
      '<div class="cf-name">'+esc(r.attack)+"</div>"+
      '<div class="cf-detail">'+esc(r.detail)+"</div></article>").join("");
    stagger(out,".cf-card");
    sum.innerHTML=(d.secure?"Secure target":"Vulnerable target")+" · <b>"+
      d.findings+" / "+d.results.length+" attacks succeeded</b>"+
      (d.findings===0?" · authorization binding held":" · findings need fixing");
  }catch(err){showErr(out,err);sum.textContent=""}
  setBusy(btn,false);
});
/* campaign */
$("cf-run-campaign").addEventListener("click",async ev=>{
  const btn=ev.currentTarget,out=$("cf-findings"),sum=$("cf-campaign-summary");
  setBusy(btn,true,"Fuzzing…");sum.textContent="";
  out.innerHTML='<div class="cf-skel" aria-hidden="true"></div>';
  try{
    const d=await post("/api/campaign",{strategy:strategy,secure:secure,
      seed:Number($("cf-seed").value||0),budget:Number(budget.value)});
    const total=d.findings_total==null?d.findings.length:d.findings_total;
    sum.innerHTML=esc(d.strategy)+" · "+(d.secure?"secure":"vulnerable")+
      " · seed "+esc(d.seed)+" · <b>"+total+" findings</b> in "+
      esc(d.steps)+" steps"+(d.first_bug_step!=null
        ?" · first bug at step "+esc(d.first_bug_step):"")+
      (d.findings_truncated?" · showing first "+d.findings.length:"");
    out.innerHTML=d.findings.length?d.findings.map(f=>
      '<div class="cf-row"><span class="cf-step">step '+esc(f.step)+"</span>"+
      '<span class="cf-kind">'+esc(f.kind)+"</span>"+
      '<span class="cf-what">'+esc(f.detail)+"</span></div>").join("")
      :'<div class="cf-empty">No findings — the target held for the whole budget.</div>';
    stagger(out,".cf-row");
  }catch(err){showErr(out,err);sum.textContent=""}
  setBusy(btn,false);
});
/* benchmark */
$("cf-run-benchmark").addEventListener("click",async ev=>{
  const btn=ev.currentTarget,out=$("cf-benchmark"),sum=$("cf-benchmark-summary");
  setBusy(btn,true,"Benchmarking…");sum.textContent="";
  out.innerHTML='<div class="cf-skel" aria-hidden="true"></div>';
  try{
    const d=await post("/api/benchmark",{budget:100});
    const rows=d.rows||d;
    const by={};
    rows.forEach(r=>{(by[r.strategy]=by[r.strategy]||{})[r.secure?"sec":"vuln"]=r});
    const max=Math.max(1,...rows.map(r=>r.mean_findings||0));
    out.innerHTML='<div class="cf-legend">'+
      '<span><i class="cf-swatch" style="background:linear-gradient(90deg,#8b5cf6,#fb4d63)"></i>Vulnerable — mean findings</span>'+
      '<span><i class="cf-swatch" style="background:linear-gradient(90deg,#0e7490,#22d3ee)"></i>Secure — mean findings</span></div>'+
      Object.keys(by).map(name=>{
        const v=by[name].vuln||{},s=by[name].sec||{};
        return '<div class="cf-bar-row"><div class="cf-bar-head">'+
        '<span class="cf-name">'+esc(name)+'</span>'+
        '<span class="cf-meta">vuln '+fmt(v.mean_findings)+" ± "+fmt(v.sd_findings)+
        " · first bug step "+fmt(v.mean_first_bug_step)+
        " · secure "+fmt(s.mean_findings)+"</span></div>"+
        '<div class="cf-track"><div class="cf-fill cf-vuln" data-w="'+
        Math.round(100*(v.mean_findings||0)/max)+'"></div></div>'+
        '<div class="cf-track"><div class="cf-fill cf-sec" data-w="'+
        Math.round(100*(s.mean_findings||0)/max)+'"></div></div></div>';
      }).join("");
    stagger(out,".cf-bar-row");
    requestAnimationFrame(()=>requestAnimationFrame(()=>{
      out.querySelectorAll(".cf-fill").forEach(f=>{f.style.width=f.dataset.w+"%"});
    }));
    sum.innerHTML="3 seeds · budget "+esc(d.budget||100)+
      " · equal budget per strategy · <b>secure target: 0 findings expected</b>";
  }catch(err){showErr(out,err);sum.textContent=""}
  setBusy(btn,false);
});
/* scorecard */
async function loadScorecard(){
  const out=$("cf-scorecard"),sum=$("cf-scorecard-summary");
  shimmer(out,4);
  try{
    const d=await api("/api/scorecard");
    const controls=d.controls||d;
    const pill=s=>s==="PASS"?"cf-pass":(s==="FAIL"?"cf-fail":"cf-na");
    out.innerHTML=controls.map(c=>
      '<article class="cf-ctrl"><div class="cf-id">'+esc(c.id)+"</div>"+
      "<h3>"+esc(c.title)+"</h3><p>"+esc(c.plain)+"</p>"+
      '<span class="cf-pill '+pill(c.status)+'">'+esc(c.status)+"</span>"+
      '<div class="cf-ev">'+esc(c.evidence)+"</div></article>").join("");
    stagger(out,".cf-ctrl");
    const pass=controls.filter(c=>c.status==="PASS").length;
    sum.innerHTML="<b>"+pass+" / "+controls.length+" controls passing</b>"+
      " · from budget-"+esc(d.budget||100)+" campaigns, secure + vulnerable";
  }catch(err){showErr(out,err);sum.textContent=""}
}
$("cf-run-scorecard").addEventListener("click",loadScorecard);
/* health + first paint */
(async()=>{
  try{
    const h=await api("/api/health");
    $("cf-status-text").textContent="Live · v"+h.version+" · localhost lab";
  }catch(e){
    $("cf-dot").classList.add("cf-down");
    $("cf-status-text").textContent="API unreachable";
  }
  loadScorecard();
})();
"""

_PAGE_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ChargeFuzz — OCPP authorization-binding fuzzer</title>
<style>__CSS__</style>
</head>
<body>
<div class="cf-bg" aria-hidden="true"><div class="cf-orb cf-o1"></div><div class="cf-orb cf-o2"></div><div class="cf-orb cf-o3"></div></div>
<div class="cf-wrap">
  <header class="cf-glass cf-mast">
    <div class="cf-brand">
      <span class="cf-mark" aria-hidden="true"><svg width="18" height="18" viewBox="0 0 24 24" fill="none"><path d="M13 2 4.5 13.5H11L9.5 22 19 10h-6.5L13 2z" fill="#05060d"/></svg></span>
      <span class="cf-word">CHARGEFUZZ</span>
      <span class="cf-mono">OCPP 1.6J / 2.0.1</span>
    </div>
    <div class="cf-status"><span class="cf-dot" id="cf-dot" aria-hidden="true"></span>
      <span class="cf-mono" id="cf-status-text">Connecting…</span></div>
  </header>

  <section class="cf-glass cf-hero">
    <div class="cf-mono">Authorization-binding security fuzzer · EV charging lab</div>
    <h1>Can charger B stop <span class="cf-grad-text">charger A&rsquo;s session?</span></h1>
    <p>Schema validation passes. Authorization binding is where CSMS implementations break.
    ChargeFuzz fires named, replayable attacks and AI-guided campaigns at a local mock
    charging server &mdash; and shows you exactly which ones land.</p>
    <div class="cf-hero-row">
      <button type="button" class="cf-tgl" id="cf-toggle" role="switch" aria-checked="true"
        aria-label="Target mode: secure or vulnerable">
        <span class="cf-th" aria-hidden="true"></span>
        <span class="cf-lb cf-l1">Secure</span><span class="cf-lb cf-l2">Vulnerable</span>
      </button>
      <button type="button" class="cf-btn cf-primary" id="cf-run-attacks">Run attacks</button>
      <span class="cf-mono" id="cf-mode-note">Hardened mock CSMS — every attack should be blocked.</span>
    </div>
    <div class="cf-stats">
      <div class="cf-stat"><b>9</b><span>Named attacks</span></div>
      <div class="cf-stat"><b>4</b><span>Search strategies</span></div>
      <div class="cf-stat"><b>0</b><span>Secure-target findings</span></div>
      <div class="cf-stat"><b>SS 722</b><span>Scorecard</span></div>
      <div class="cf-stat"><b>Local</b><span>Lab only, offline</span></div>
    </div>
  </section>

  <section class="cf-glass cf-panel" aria-labelledby="cf-attacks-h" style="margin-bottom:18px">
    <div class="cf-mono">01 · Named attack suite</div>
    <h2 id="cf-attacks-h">Replayable attacks, live verdicts</h2>
    <p class="cf-sub">Cross-station stop, impersonation, replay, idTag enumeration, billing
    manipulation and friends &mdash; against the target mode selected above.</p>
    <p class="cf-summary" id="cf-attacks-summary" aria-live="polite"></p>
    <div class="cf-cards" id="cf-attacks">
      <div class="cf-empty" style="grid-column:1/-1">Pick a target mode and hit <b>Run attacks</b>.</div>
    </div>
  </section>

  <div class="cf-grid">
    <section class="cf-glass cf-panel" aria-labelledby="cf-campaign-h">
      <div class="cf-mono">02 · Fuzz campaign</div>
      <h2 id="cf-campaign-h">AI-guided search</h2>
      <p class="cf-sub">Random, mutation, targeted auth-binding and a UCB bandit hunt for
      invariant violations under the same budget.</p>
      <div class="cf-controls">
        <div class="cf-field"><label class="cf-mono" id="cf-strategy-label">Strategy</label>
          <div class="cf-chips" role="group" aria-labelledby="cf-strategy-label">
            <button type="button" class="cf-chip" data-strategy="random" aria-pressed="false">random</button>
            <button type="button" class="cf-chip" data-strategy="mutation" aria-pressed="false">mutation</button>
            <button type="button" class="cf-chip" data-strategy="auth-binding" aria-pressed="true">auth-binding</button>
            <button type="button" class="cf-chip" data-strategy="bandit" aria-pressed="false">bandit</button>
          </div></div>
      </div>
      <div class="cf-controls">
        <div class="cf-field"><label class="cf-mono" for="cf-budget">Budget · <output id="cf-budget-out" for="cf-budget">200</output> steps</label>
          <input type="range" id="cf-budget" min="10" max="1000" step="10" value="200"></div>
        <div class="cf-field"><label class="cf-mono" for="cf-seed">Seed</label>
          <input type="number" id="cf-seed" value="0" step="1"></div>
        <button type="button" class="cf-btn cf-primary" id="cf-run-campaign">Run campaign</button>
      </div>
      <p class="cf-summary" id="cf-campaign-summary" aria-live="polite"></p>
      <div class="cf-feed" id="cf-findings">
        <div class="cf-empty">Findings will stream in here, step by step.</div>
      </div>
    </section>

    <section class="cf-glass cf-panel" aria-labelledby="cf-benchmark-h">
      <div class="cf-mono">03 · Benchmark</div>
      <h2 id="cf-benchmark-h">Which strategy finds bugs first?</h2>
      <p class="cf-sub">Equal budget, three seeds, secure and vulnerable targets.
      Honest numbers &mdash; learned search does not always beat the targeted test.</p>
      <div class="cf-controls">
        <button type="button" class="cf-btn cf-ghost" id="cf-run-benchmark">Run benchmark</button>
        <span class="cf-mono">Budget 100 · seeds 0–2</span>
      </div>
      <p class="cf-summary" id="cf-benchmark-summary" aria-live="polite"></p>
      <div id="cf-benchmark">
        <div class="cf-empty">Run the benchmark to compare strategies head to head.</div>
      </div>
    </section>
  </div>

  <section class="cf-glass cf-panel" aria-labelledby="cf-scorecard-h">
    <div class="cf-mono">04 · SS 722 scorecard</div>
    <h2 id="cf-scorecard-h">Singapore CSMS cybersecurity controls</h2>
    <p class="cf-sub">A lab self-assessment aid, not official certification &mdash; built live
    from budget-100 campaigns against both target modes.</p>
    <div class="cf-controls">
      <button type="button" class="cf-btn cf-ghost" id="cf-run-scorecard">Rebuild scorecard</button>
    </div>
    <p class="cf-summary" id="cf-scorecard-summary" aria-live="polite"></p>
    <div class="cf-score" id="cf-scorecard">
      <div class="cf-empty" style="grid-column:1/-1">Building scorecard…</div>
    </div>
  </section>

  <footer class="cf-foot">
    <span><b>Lab only.</b> ChargeFuzz refuses non-localhost targets. Never point it at
    live chargers or networks you don&rsquo;t own.</span>
    <span class="cf-mono">ChargeFuzz · offline · $0</span>
  </footer>
</div>
<script>__JS__</script>
</body>
</html>
"""


def dashboard_html() -> str:
    """The full self-contained dashboard page (no external references)."""
    css = _PAGE_CSS
    return _PAGE_HTML.replace("__CSS__", css).replace("__JS__", _PAGE_JS)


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
