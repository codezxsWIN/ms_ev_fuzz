"""ChargeFuzz design system — the "volt arc" identity.

Shared by the HTML report (report.py) and, later, the dashboard.
Self-contained by construction: inline CSS/SVG only, system font stacks,
no external URLs, fonts, or scripts — everything renders offline.

Identity notes (deliberately not a generic security template):
  * deep near-black indigo ground with an aurora mesh (electric violet ->
    cyan, lime used sparingly as a spark, never as a terminal cliché)
  * a single signature motif: the volt arc — a glowing gradient arc that
    recurs as hero art, the score-gauge ring, and card hairlines
  * glass cards with 1px gradient borders, huge tight-tracking display
    type, monospace micro-labels, glowing severity/status pills
"""

from __future__ import annotations

import html
import math

DESIGN_TOKENS = {
    "bg": "#07080d",
    "surface": "rgba(16,18,30,.62)",
    "ink": "#f4f6ff",
    "muted": "rgba(226,232,255,.66)",
    "faint": "rgba(226,232,255,.42)",
    "violet": "#7c3aed",
    "violet_soft": "#a78bfa",
    "cyan": "#22d3ee",
    "lime": "#a3e635",
    "high": "#fb7185",
    "medium": "#fbbf24",
    "low": "#34d399",
    "radius": "20px",
}

DESIGN_CSS = """
:root{
  --bg:#07080d; --bg2:#0b0d18;
  --surface:rgba(16,18,30,.62); --surface2:rgba(22,25,42,.72);
  --ink:#f4f6ff; --muted:rgba(226,232,255,.66); --faint:rgba(226,232,255,.42);
  --line:rgba(255,255,255,.09);
  --violet:#7c3aed; --violet-soft:#a78bfa; --cyan:#22d3ee; --lime:#a3e635;
  --high:#fb7185; --medium:#fbbf24; --low:#34d399;
  --grad:linear-gradient(100deg,#a78bfa 0%,#7c3aed 34%,#22d3ee 78%,#a3e635 115%);
  --font:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,Helvetica,Arial,sans-serif;
  --mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;
  --radius:20px;
  --shadow:0 24px 60px -24px rgba(0,0,0,.75),0 4px 18px -6px rgba(0,0,0,.5);
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{
  margin:0;color:var(--ink);font-family:var(--font);line-height:1.55;
  background:
    radial-gradient(1100px 620px at 88% -10%,rgba(124,58,237,.34),transparent 62%),
    radial-gradient(900px 560px at -12% 8%,rgba(34,211,238,.20),transparent 60%),
    radial-gradient(700px 500px at 55% 115%,rgba(163,230,53,.07),transparent 65%),
    linear-gradient(180deg,var(--bg2),var(--bg) 420px);
  background-color:var(--bg);min-height:100vh;-webkit-font-smoothing:antialiased;
}
/* fine grid + vignette, pure CSS gradients */
.cf-grid-bg{position:fixed;inset:0;pointer-events:none;z-index:0;
  background:
    linear-gradient(rgba(255,255,255,.035) 1px,transparent 1px),
    linear-gradient(90deg,rgba(255,255,255,.035) 1px,transparent 1px);
  background-size:56px 56px;
  -webkit-mask-image:radial-gradient(120% 70% at 50% 0%,#000 30%,transparent 78%);
          mask-image:radial-gradient(120% 70% at 50% 0%,#000 30%,transparent 78%);}
.cf-wrap{position:relative;z-index:1;max-width:1180px;margin:0 auto;padding:0 28px 72px}
::selection{background:rgba(124,58,237,.55);color:#fff}
a{color:var(--cyan)}

/* ---------- micro labels / pills ---------- */
.cf-eyebrow,.cf-micro{font-family:var(--mono);font-size:11px;letter-spacing:.22em;
  text-transform:uppercase;color:var(--faint)}
.cf-eyebrow{display:inline-flex;align-items:center;gap:10px}
.cf-eyebrow::before{content:"";width:26px;height:1px;background:var(--grad)}
.cf-pill{display:inline-flex;align-items:center;gap:7px;font-family:var(--mono);
  font-size:11px;font-weight:700;letter-spacing:.16em;text-transform:uppercase;
  padding:5px 12px;border-radius:999px;border:1px solid;white-space:nowrap}
.cf-pill::before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor;
  box-shadow:0 0 10px currentColor}
.cf-pill--high{color:var(--high);border-color:rgba(251,113,133,.45);
  background:rgba(251,113,133,.10);box-shadow:0 0 22px -6px rgba(251,113,133,.65)}
.cf-pill--medium{color:var(--medium);border-color:rgba(251,191,36,.42);
  background:rgba(251,191,36,.09);box-shadow:0 0 22px -6px rgba(251,191,36,.55)}
.cf-pill--low,.cf-pill--pass{color:var(--low);border-color:rgba(52,211,153,.42);
  background:rgba(52,211,153,.09);box-shadow:0 0 22px -6px rgba(52,211,153,.55)}
.cf-pill--fail{color:var(--high);border-color:rgba(251,113,133,.5);
  background:rgba(251,113,133,.12);box-shadow:0 0 24px -5px rgba(251,113,133,.75)}
.cf-pill--na{color:var(--muted);border-color:var(--line);background:rgba(255,255,255,.04)}
.cf-pill--na::before{box-shadow:none}
.cf-pill--cyan{color:var(--cyan);border-color:rgba(34,211,238,.4);
  background:rgba(34,211,238,.08);box-shadow:0 0 22px -6px rgba(34,211,238,.6)}
.cf-pill--violet{color:var(--violet-soft);border-color:rgba(167,139,250,.45);
  background:rgba(124,58,237,.14);box-shadow:0 0 22px -6px rgba(124,58,237,.8)}

/* ---------- glass cards ---------- */
.cf-card{position:relative;border-radius:var(--radius);background:var(--surface);
  -webkit-backdrop-filter:blur(16px) saturate(140%);backdrop-filter:blur(16px) saturate(140%);
  box-shadow:var(--shadow);padding:26px}
.cf-card::before{content:"";position:absolute;inset:0;border-radius:inherit;padding:1px;
  background:linear-gradient(160deg,rgba(255,255,255,.28),rgba(255,255,255,.05) 38%,
             rgba(124,58,237,.35) 78%,rgba(34,211,238,.30));
  -webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);
  -webkit-mask-composite:xor;mask-composite:exclude;pointer-events:none}
.cf-card--hover{transition:transform .35s cubic-bezier(.2,.8,.2,1),box-shadow .35s}
.cf-card--hover:hover{transform:translateY(-3px);
  box-shadow:0 34px 70px -26px rgba(0,0,0,.85),0 0 44px -18px rgba(124,58,237,.65)}

/* ---------- top bar / wordmark ---------- */
.cf-topbar{display:flex;align-items:center;justify-content:space-between;gap:16px;
  padding:26px 0 8px;flex-wrap:wrap}
.cf-wordmark{display:flex;align-items:center;gap:13px;font-weight:800;font-size:21px;
  letter-spacing:-.03em}
.cf-wordmark .cf-mark{width:34px;height:34px;flex:none;filter:drop-shadow(0 0 14px rgba(124,58,237,.8))}
.cf-wordmark em{font-style:normal;background:var(--grad);
  -webkit-background-clip:text;background-clip:text;color:transparent}
.cf-topbar-meta{display:flex;gap:10px;align-items:center;flex-wrap:wrap}

/* ---------- hero (asymmetric) ---------- */
.cf-hero{position:relative;display:grid;grid-template-columns:minmax(0,1.55fr) minmax(240px,.75fr);
  gap:36px;align-items:end;padding:64px 0 40px}
.cf-hero-arc{position:absolute;right:-70px;top:-46px;width:min(620px,80vw);opacity:.85;
  pointer-events:none;filter:drop-shadow(0 0 26px rgba(124,58,237,.55))}
.cf-verdict{margin:18px 0 6px;font-size:clamp(64px,11.5vw,138px);line-height:.88;
  font-weight:850;letter-spacing:-.045em;text-transform:uppercase}
.cf-verdict--hardened{background:linear-gradient(96deg,#f4f6ff 8%,#a78bfa 42%,#22d3ee 78%,#a3e635 108%);
  -webkit-background-clip:text;background-clip:text;color:transparent}
.cf-verdict--exposed{background:linear-gradient(96deg,#fff1f2 5%,#fb7185 45%,#fbbf24 95%);
  -webkit-background-clip:text;background-clip:text;color:transparent}
.cf-hero-lede{max-width:560px;color:var(--muted);font-size:17.5px;margin:14px 0 0}
.cf-hero-lede strong{color:var(--ink);font-weight:700}
.cf-hero-note{margin-top:18px;max-width:560px;color:var(--faint);font-size:13px}
.cf-gauge-box{justify-self:end;text-align:center;padding-bottom:6px;position:relative}
.cf-gauge{width:218px;height:218px;max-width:60vw}
.cf-gauge-track{stroke:rgba(255,255,255,.08)}
.cf-gauge-arc{stroke-linecap:round;transform:rotate(-90deg);transform-origin:center;
  filter:drop-shadow(0 0 10px rgba(34,211,238,.55));
  animation:cf-ring 1.5s cubic-bezier(.2,.8,.2,1) both}
.cf-gauge-num{font-family:var(--font);font-size:44px;font-weight:850;letter-spacing:-.04em;fill:var(--ink)}
.cf-gauge-cap{font-family:var(--mono);font-size:9.5px;letter-spacing:.24em;fill:var(--faint);
  text-transform:uppercase}
.cf-gauge-why{margin:10px auto 0;max-width:240px;color:var(--muted);font-size:13px}

/* ---------- stat rail ---------- */
.cf-stats{display:grid;grid-template-columns:repeat(6,1fr);gap:14px;margin:8px 0 56px}
.cf-stat{padding:20px 20px 16px;overflow:hidden}
.cf-stat::after{content:"";position:absolute;left:20px;right:20px;bottom:0;height:2px;
  background:var(--grad);opacity:.75;border-radius:2px}
.cf-stat-num{font-size:40px;font-weight:850;letter-spacing:-.04em;line-height:1;margin:8px 0 4px}
.cf-stat-num small{font-size:19px;color:var(--faint);font-weight:700;letter-spacing:-.02em}
.cf-stat--high .cf-stat-num{color:var(--high);text-shadow:0 0 26px rgba(251,113,133,.45)}
.cf-stat--medium .cf-stat-num{color:var(--medium);text-shadow:0 0 26px rgba(251,191,36,.4)}
.cf-stat--low .cf-stat-num{color:var(--low);text-shadow:0 0 26px rgba(52,211,153,.4)}
.cf-stat-sub{color:var(--faint);font-size:12.5px}

/* ---------- sections ---------- */
.cf-section{margin:0 0 64px}
.cf-section-head{display:flex;align-items:baseline;justify-content:space-between;gap:18px;
  flex-wrap:wrap;margin-bottom:22px}
.cf-section-title{margin:6px 0 0;font-size:clamp(30px,4.4vw,44px);font-weight:820;
  letter-spacing:-.035em;line-height:1.02}
.cf-section-title em{font-style:normal;background:var(--grad);
  -webkit-background-clip:text;background-clip:text;color:transparent}
.cf-section-sub{color:var(--muted);max-width:520px;margin:0;font-size:14.5px}
.cf-empty{padding:38px 28px;text-align:center;color:var(--muted)}
.cf-empty .cf-micro{display:block;margin-bottom:10px;color:var(--cyan)}

/* ---------- findings ---------- */
.cf-findings{display:grid;gap:16px}
.cf-finding{overflow:hidden;padding:0}
.cf-finding-head{display:flex;gap:22px;padding:24px 26px 20px;align-items:flex-start}
.cf-finding-idx{font-size:44px;font-weight:850;letter-spacing:-.05em;line-height:.95;
  color:transparent;-webkit-text-stroke:1.5px rgba(167,139,250,.55);flex:none;min-width:64px}
.cf-finding-main{flex:1;min-width:0}
.cf-finding-title{margin:4px 0 6px;font-size:23px;font-weight:780;letter-spacing:-.025em;line-height:1.15}
.cf-finding-detail{color:var(--muted);margin:0;max-width:760px}
.cf-finding-meta{display:flex;gap:9px;align-items:center;flex-wrap:wrap;flex:none}
.cf-poc{border-top:1px solid var(--line);background:rgba(4,5,10,.45)}
.cf-poc summary{cursor:pointer;list-style:none;padding:15px 26px;display:flex;
  align-items:center;gap:12px;font-family:var(--mono);font-size:11px;letter-spacing:.2em;
  text-transform:uppercase;color:var(--cyan);transition:background .25s}
.cf-poc summary::-webkit-details-marker{display:none}
.cf-poc summary::after{content:"+";margin-left:auto;font-size:17px;letter-spacing:0;color:var(--faint)}
.cf-poc[open] summary::after{content:"\\2212"}
.cf-poc summary:hover{background:rgba(34,211,238,.05)}
.cf-poc pre{margin:0;padding:4px 26px 24px;overflow:auto;font-family:var(--mono);
  font-size:12.5px;line-height:1.65;color:#c9d6ff;tab-size:2}
.cf-poc pre::-webkit-scrollbar{height:8px}
.cf-poc pre::-webkit-scrollbar-thumb{background:rgba(124,58,237,.5);border-radius:8px}

/* ---------- controls ---------- */
.cf-controls{display:grid;grid-template-columns:repeat(auto-fill,minmax(315px,1fr));gap:16px}
.cf-control{padding:24px;display:flex;flex-direction:column;gap:10px}
.cf-control-top{display:flex;justify-content:space-between;align-items:center;gap:12px}
.cf-control-id{font-family:var(--mono);font-size:12px;letter-spacing:.18em;color:var(--violet-soft)}
.cf-control-title{margin:2px 0 0;font-size:18.5px;font-weight:760;letter-spacing:-.02em;line-height:1.25}
.cf-control-plain{color:var(--muted);margin:0;font-size:14.5px;flex:1}
.cf-control-evidence{border-top:1px dashed var(--line);padding-top:12px;color:var(--faint);
  font-family:var(--mono);font-size:11.5px;line-height:1.6;word-break:break-word}
.cf-control--pass{box-shadow:var(--shadow),0 0 40px -22px rgba(52,211,153,.8)}
.cf-control--fail{box-shadow:var(--shadow),0 0 44px -20px rgba(251,113,133,.9)}

/* ---------- benchmark ---------- */
.cf-bench-grid{display:grid;grid-template-columns:minmax(0,1.15fr) minmax(0,.85fr);gap:16px;
  align-items:stretch;margin-bottom:16px}
.cf-chart-card{padding:24px 24px 14px}
.cf-chart{width:100%;height:auto;display:block}
.cf-bar{transform-box:fill-box;transform-origin:50% 100%;
  animation:cf-grow 1.1s cubic-bezier(.2,.8,.2,1) both}
.cf-chart-label{font-family:var(--mono);font-size:11px;letter-spacing:.06em;fill:var(--muted)}
.cf-chart-value{font-family:var(--font);font-size:15px;font-weight:800;fill:var(--ink)}
.cf-chart-grid{stroke:rgba(255,255,255,.07);stroke-dasharray:3 5}
.cf-bars{display:flex;flex-direction:column;gap:18px;justify-content:center;padding:26px}
.cf-bar-row{display:grid;grid-template-columns:118px 1fr 52px;gap:14px;align-items:center}
.cf-bar-name{font-family:var(--mono);font-size:11.5px;letter-spacing:.04em;color:var(--muted);
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.cf-bar-track{height:12px;border-radius:999px;background:rgba(255,255,255,.06);
  box-shadow:inset 0 1px 3px rgba(0,0,0,.6);overflow:hidden;position:relative}
.cf-bar-fill{height:100%;width:var(--w,0%);border-radius:999px;background:var(--grad);
  box-shadow:0 0 16px -2px rgba(34,211,238,.75);position:relative;
  animation:cf-fill 1.2s cubic-bezier(.2,.8,.2,1) both}
.cf-bar-fill::after{content:"";position:absolute;inset:0;border-radius:inherit;
  background:linear-gradient(100deg,transparent 20%,rgba(255,255,255,.45) 50%,transparent 80%);
  background-size:200% 100%;animation:cf-shimmer 2.6s ease-in-out infinite}
.cf-bar-val{font-weight:800;font-size:15px;text-align:right;letter-spacing:-.02em}
.cf-table-card{padding:8px 10px;overflow-x:auto}
table.cf-table{width:100%;border-collapse:collapse;font-size:14px;min-width:640px}
.cf-table th{font-family:var(--mono);font-size:10.5px;letter-spacing:.18em;text-transform:uppercase;
  color:var(--faint);text-align:left;padding:16px 14px 12px;border-bottom:1px solid var(--line);
  font-weight:600;white-space:nowrap}
.cf-table td{padding:14px;border-bottom:1px solid rgba(255,255,255,.05);color:var(--muted);
  white-space:nowrap}
.cf-table tbody tr{transition:background .2s}
.cf-table tbody tr:hover{background:rgba(124,58,237,.07)}
.cf-table tbody tr:last-child td{border-bottom:none}
.cf-table td.cf-cell-strong{color:var(--ink);font-weight:700}
.cf-table td.cf-cell-num{font-family:var(--mono);font-size:13px}

/* ---------- footer ---------- */
.cf-footer{margin-top:8px;padding:30px 0 0;border-top:1px solid var(--line);
  display:flex;justify-content:space-between;gap:24px;flex-wrap:wrap;color:var(--faint);
  font-size:13px}
.cf-footer strong{color:var(--muted)}
.cf-footer .cf-micro{line-height:1.9}

/* ---------- motion ---------- */
@keyframes cf-rise{from{opacity:0;transform:translateY(18px)}to{opacity:1;transform:none}}
@keyframes cf-grow{from{transform:scaleY(0)}to{transform:scaleY(1)}}
@keyframes cf-fill{from{width:0}to{width:var(--w,0%)}}
@keyframes cf-ring{from{stroke-dashoffset:var(--ring-full,100)}}
@keyframes cf-shimmer{0%{background-position:180% 0}55%,100%{background-position:-60% 0}}
@keyframes cf-drift{0%,100%{transform:translateY(0)}50%{transform:translateY(-10px)}}
.cf-rise{animation:cf-rise .8s cubic-bezier(.2,.8,.2,1) both}
.cf-d1{animation-delay:.06s}.cf-d2{animation-delay:.13s}.cf-d3{animation-delay:.2s}
.cf-d4{animation-delay:.27s}.cf-d5{animation-delay:.34s}
.cf-hero-arc{animation:cf-drift 9s ease-in-out infinite}
@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{animation-duration:.001s!important;animation-iteration-count:1!important;
    transition-duration:.001s!important}
  html{scroll-behavior:auto}
}

/* ---------- responsive ---------- */
@media (max-width:960px){
  .cf-hero{grid-template-columns:1fr;padding-top:44px}
  .cf-gauge-box{justify-self:start}
  .cf-stats{grid-template-columns:repeat(3,1fr)}
  .cf-bench-grid{grid-template-columns:1fr}
}
@media (max-width:600px){
  .cf-wrap{padding:0 18px 56px}
  .cf-stats{grid-template-columns:repeat(2,1fr)}
  .cf-finding-head{flex-direction:column;gap:12px}
  .cf-bar-row{grid-template-columns:88px 1fr 44px}
}

/* ---------- print: light & clean ---------- */
@media print{
  :root{--ink:#111827;--muted:#374151;--faint:#6b7280;--line:#e5e7eb;
    --surface:#fff;--surface2:#fff;--shadow:none}
  body{background:#fff;color:#111827}
  .cf-grid-bg,.cf-hero-arc{display:none}
  .cf-wrap{max-width:none;padding:0}
  .cf-card{box-shadow:none;border:1px solid #e5e7eb;break-inside:avoid;
    -webkit-backdrop-filter:none;backdrop-filter:none}
  .cf-card::before{display:none}
  .cf-verdict,.cf-section-title em,.cf-wordmark em{color:#111827;
    -webkit-text-fill-color:#111827}
  .cf-finding-idx{color:#6b7280;-webkit-text-stroke:0}
  .cf-poc{background:#f9fafb}
  .cf-poc pre{color:#1f2937;white-space:pre-wrap}
  .cf-gauge-num{fill:#111827}.cf-chart-value{fill:#111827}
  .cf-chart-label,.cf-gauge-cap{fill:#6b7280}
  .cf-table td{color:#374151}.cf-table td.cf-cell-strong{color:#111827}
  *{animation:none!important;transition:none!important}
}
"""


def _esc(value) -> str:
    return html.escape(str(value))


def volt_arc_svg(css_class: str = "cf-hero-arc") -> str:
    """The signature volt arc: a glowing gradient arc with a spark node."""
    return (
        f'<svg class="{_esc(css_class)}" viewBox="0 0 620 360" fill="none" '
        'aria-hidden="true" focusable="false">'
        "<defs>"
        '<linearGradient id="cf-arc-grad" x1="0" y1="1" x2="1" y2="0">'
        '<stop offset="0%" stop-color="#7c3aed"/>'
        '<stop offset="55%" stop-color="#22d3ee"/>'
        '<stop offset="100%" stop-color="#a3e635"/>'
        "</linearGradient>"
        "</defs>"
        '<path d="M24 336 C 180 60, 430 18, 596 150" stroke="url(#cf-arc-grad)" '
        'stroke-width="2.5" stroke-linecap="round"/>'
        '<path d="M24 336 C 210 120, 420 70, 570 196" stroke="url(#cf-arc-grad)" '
        'stroke-width="1" stroke-linecap="round" opacity=".38"/>'
        '<path d="M24 336 C 150 30, 400 -6, 596 150" stroke="#a78bfa" '
        'stroke-width="1" stroke-linecap="round" opacity=".22"/>'
        '<circle cx="596" cy="150" r="5" fill="#a3e635"/>'
        '<circle cx="596" cy="150" r="13" fill="none" stroke="#a3e635" opacity=".4"/>'
        '<circle cx="24" cy="336" r="4" fill="#a78bfa"/>'
        "</svg>"
    )


def mark_svg(css_class: str = "cf-mark") -> str:
    """Small wordmark mark: a bolt struck through an arc ring."""
    return (
        f'<svg class="{_esc(css_class)}" viewBox="0 0 40 40" fill="none" '
        'aria-hidden="true" focusable="false">'
        "<defs>"
        '<linearGradient id="cf-mark-grad" x1="0" y1="1" x2="1" y2="0">'
        '<stop offset="0%" stop-color="#7c3aed"/>'
        '<stop offset="60%" stop-color="#22d3ee"/>'
        '<stop offset="100%" stop-color="#a3e635"/>'
        "</linearGradient>"
        "</defs>"
        '<circle cx="20" cy="20" r="16.5" stroke="url(#cf-mark-grad)" '
        'stroke-width="2.4" stroke-dasharray="78 26" stroke-linecap="round" '
        'transform="rotate(-38 20 20)"/>'
        '<path d="M22.5 9 L13.5 22.5 h5.6 L17 31.5 L27 17.5 h-5.8 z" '
        'fill="url(#cf-mark-grad)"/>'
        "</svg>"
    )


def score_gauge_svg(percent: float, caption: str = "score") -> str:
    """Animated gradient ring gauge. ``percent`` is clamped to 0..100."""
    pct = max(0.0, min(100.0, float(percent or 0)))
    radius = 84.0
    circumference = 2 * math.pi * radius
    filled = circumference * pct / 100.0
    return (
        '<svg class="cf-gauge" viewBox="0 0 200 200" role="img" '
        f'aria-label="{_esc(caption)} {pct:.0f} percent">'
        "<defs>"
        '<linearGradient id="cf-gauge-grad" x1="0" y1="1" x2="1" y2="0">'
        '<stop offset="0%" stop-color="#7c3aed"/>'
        '<stop offset="58%" stop-color="#22d3ee"/>'
        '<stop offset="100%" stop-color="#a3e635"/>'
        "</linearGradient>"
        "</defs>"
        f'<circle class="cf-gauge-track" cx="100" cy="100" r="{radius:.0f}" '
        'fill="none" stroke-width="11"/>'
        f'<circle class="cf-gauge-arc" cx="100" cy="100" r="{radius:.0f}" fill="none" '
        'stroke="url(#cf-gauge-grad)" stroke-width="11" '
        f'stroke-dasharray="{filled:.1f} {circumference:.1f}" '
        f'style="--ring-full:{circumference:.1f}"/>'
        f'<text class="cf-gauge-num" x="100" y="104" text-anchor="middle">{pct:.0f}%</text>'
        f'<text class="cf-gauge-cap" x="100" y="130" text-anchor="middle">{_esc(caption)}</text>'
        "</svg>"
    )


_SEVERITIES = ("high", "medium", "low")
_STATUSES = {"PASS": "pass", "FAIL": "fail"}


def severity_pill(severity: str) -> str:
    sev = str(severity or "medium").lower()
    if sev not in _SEVERITIES:
        sev = "medium"
    return f'<span class="cf-pill cf-pill--{sev}">{_esc(sev)}</span>'


def status_pill(status: str) -> str:
    raw = str(status or "NOT TESTED").upper()
    cls = _STATUSES.get(raw, "na")
    return f'<span class="cf-pill cf-pill--{cls}">{_esc(raw)}</span>'


__all__ = [
    "DESIGN_CSS",
    "DESIGN_TOKENS",
    "mark_svg",
    "score_gauge_svg",
    "severity_pill",
    "status_pill",
    "volt_arc_svg",
]
