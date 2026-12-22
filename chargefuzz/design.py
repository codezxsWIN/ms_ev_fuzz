"""ChargeFuzz design system — original, Hermes principles only.

Deep racing-green flat field, condensed grotesque display with one
italic serif line, the two-station "stolen stop" diagram as signature
artwork, tiny mono labels, white slabs for data. Signal yellow for the
attacker line, safety orange only on failures. Flat colour only,
no decorative effects — banned-element grep must stay zero.
Shared by the HTML report and the live dashboard.
"""

from __future__ import annotations

import html

DESIGN_CSS = """
:root{--paper:#ffffff;--ink:#0a0a12;--mut:#55534c;--faint:#8a867a;
--rule:#0a0a12;--hair:#d8d5cc;--orange:#ff4d00;--field:#0a3d2a;--cream:#f2ead8;--signal:#ffd23f;
--sans:"Helvetica Neue",Helvetica,Arial,ui-sans-serif,system-ui,sans-serif;
--mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--field);color:var(--cream);
font:400 15px/1.55 var(--sans)}
::selection{background:var(--signal);color:var(--field)}
a{color:inherit}
:focus-visible{outline:2px solid var(--orange);outline-offset:2px}
.wrap{max-width:1120px;margin:0 auto;padding:0 28px 72px}
.mono{font-family:var(--mono);font-variant-numeric:tabular-nums}
.micro{font-family:var(--mono);font-size:10.5px;letter-spacing:.18em;
text-transform:uppercase;color:var(--mut)}
.micro b{color:var(--ink);font-weight:700}
.mast{display:flex;justify-content:space-between;align-items:baseline;
gap:24px;flex-wrap:wrap;padding:30px 0 16px;border-bottom:1px solid rgba(242,234,216,.4);color:var(--cream)}
.wordmark{font-family:"Arial Narrow","Helvetica Neue",Arial,sans-serif;font-size:26px;font-weight:800;letter-spacing:.04em;text-transform:uppercase}
.wordmark sup{font-family:var(--mono);font-size:10px;letter-spacing:.14em;
font-weight:400;margin-left:8px;color:rgba(242,234,216,.75)}
.mast-meta{text-align:right;font-family:var(--mono);font-size:11px;
letter-spacing:.1em;text-transform:uppercase;color:rgba(242,234,216,.75);line-height:1.9}
.mast-meta b{color:var(--signal)}
.verdict{padding:48px 0 40px;color:var(--cream)}
.verdict .micro{color:rgba(242,234,216,.7)}.verdict .micro b{color:var(--signal)}
.verdict .lede{color:var(--cream)}.verdict .note{color:rgba(242,234,216,.75)}
.hero-cols{display:grid;grid-template-columns:1fr 300px;gap:48px;align-items:start}
@media(max-width:820px){.hero-cols{grid-template-columns:1fr}}
.verdict .readout{background:#fff;color:var(--ink);border:0}
.verdict .readout .row{border-color:var(--hair)}
.verdict .readout dt{color:var(--mut)}
.verdict .readout .micro{color:var(--mut)}
.verdict .connector figcaption{color:rgba(242,234,216,.7)}
.verdict .connector figcaption b{color:var(--signal)}
.verdict h1{margin:14px 0 18px;font-family:"Arial Narrow","Helvetica Neue",Arial,sans-serif;
font-size:clamp(56px,8.6vw,118px);line-height:.9;letter-spacing:-.01em;
font-weight:800;text-transform:uppercase}
.verdict h1 em{font-family:Georgia,"Times New Roman",serif;font-style:italic;
text-transform:none;font-weight:400;color:var(--signal);letter-spacing:-.02em}
.verdict h1 .fail{color:var(--orange)}
.lede{font-size:18px;line-height:1.5;max-width:34em;margin:0}
.note{margin:18px 0 0;font-size:13px;color:var(--mut);max-width:38em}
.readout{border:1px solid var(--rule);background:#fff;color:var(--ink);padding:18px 20px 14px;align-self:start}
.readout .big{font-family:var(--mono);font-size:52px;line-height:1;
letter-spacing:-.04em;font-variant-numeric:tabular-nums}
.readout .big small{font-size:20px;color:var(--mut)}
.readout dl{margin:16px 0 0;border-top:1px solid var(--hair)}
.readout .row{display:flex;justify-content:space-between;gap:16px;
padding:7px 0;border-bottom:1px solid var(--hair);
font-family:var(--mono);font-size:12px}
.readout dt{color:var(--mut);text-transform:uppercase;letter-spacing:.1em;
font-size:10.5px;padding-top:2px}
.readout dd{margin:0;font-weight:700;text-align:right}
.readout dd.fail{color:var(--orange)}
section{background:#fff;color:var(--ink);padding:34px 36px 30px;margin-top:28px}
.sec-head{display:grid;grid-template-columns:64px 1fr 320px;gap:24px;
align-items:baseline;border-top:3px solid var(--rule);padding-top:14px;margin-bottom:8px}
@media(max-width:820px){.sec-head{grid-template-columns:48px 1fr}
.sec-head .sub{grid-column:2}}
.sec-no{font-family:var(--mono);font-size:13px;font-weight:700}
.sec-head h2{margin:0;font-size:30px;letter-spacing:-.03em;font-weight:800;
text-transform:uppercase;line-height:1.05}
.sec-head .sub{margin:0;font-size:13px;color:var(--mut);line-height:1.55}
table{width:100%;border-collapse:collapse;font-size:13.5px}
caption{text-align:left;padding:10px 0 6px}
th{font-family:var(--mono);font-size:10.5px;letter-spacing:.14em;
text-transform:uppercase;color:var(--mut);font-weight:400;text-align:left;
padding:10px 12px 8px 0;border-bottom:1px solid var(--rule);white-space:nowrap}
td{padding:11px 12px 11px 0;border-bottom:1px solid var(--hair);vertical-align:top}
td.num,th.num{text-align:right;font-family:var(--mono);
font-variant-numeric:tabular-nums;padding-right:18px}
td.num:last-child,th.num:last-child{padding-right:0}
td .kind{font-family:var(--mono);font-size:12px;color:var(--mut)}
tbody tr:hover td{background:var(--ink);color:var(--paper)}
tbody tr:hover .kind,tbody tr:hover .detail{color:var(--hair)}
tbody tr:hover .mark-fail{color:var(--orange)}
.mark{font-family:var(--mono);font-weight:700;white-space:nowrap}
.mark-fail{color:var(--orange)}
.detail{color:var(--mut);font-size:13px;max-width:44em}
.sev{font-family:var(--mono);font-size:11px;text-transform:uppercase;letter-spacing:.1em}
.sev-high{color:var(--orange);font-weight:700}
details{margin:0}
summary{cursor:pointer;font-family:var(--mono);font-size:11px;
letter-spacing:.12em;text-transform:uppercase;padding:6px 0;list-style:none}
summary::-webkit-details-marker{display:none}
summary::before{content:"+ "}
details[open] summary::before{content:"\\2013 "}
summary:hover{background:var(--ink);color:var(--paper)}
.transcript{background:var(--ink);color:var(--paper);padding:16px 18px;
font-family:var(--mono);font-size:12px;line-height:1.75;overflow-x:auto;
white-space:pre;margin:4px 0 14px}
.transcript .t{color:var(--faint)}
.transcript .bad{color:var(--orange)}
.bars{margin:14px 0 6px}
.bar-row{display:grid;grid-template-columns:150px 1fr 72px;gap:16px;
align-items:center;padding:8px 0;border-bottom:1px solid var(--hair)}
.bar-row .name{font-family:var(--mono);font-size:12.5px}
.bar-track{height:14px;border-left:1px solid var(--rule)}
.bar-fill{height:100%;background:var(--ink)}
.bar-fill.fast{background:var(--orange)}
.bar-val{font-family:var(--mono);font-size:13px;text-align:right;
font-variant-numeric:tabular-nums}
.diagram{border:1px solid rgba(242,234,216,.55);padding:22px 26px 14px;margin:34px 0 8px}
.diagram figcaption{font-family:var(--mono);font-size:10.5px;letter-spacing:.14em;
text-transform:uppercase;color:rgba(242,234,216,.7);margin-bottom:8px}
.diagram figcaption b{color:var(--signal)}
.diagram svg{width:100%;height:auto;display:block}
.connector{display:flex;gap:28px;align-items:center;flex-wrap:wrap;padding:20px 0 4px}
.connector figcaption{font-family:var(--mono);font-size:10.5px;
letter-spacing:.14em;text-transform:uppercase;color:var(--mut);line-height:2}
.connector figcaption b{color:var(--ink)}
footer{margin-top:48px;border-top:1px solid rgba(242,234,216,.4);padding-top:16px;color:rgba(242,234,216,.85);
display:grid;grid-template-columns:1fr 280px;gap:32px;font-size:13px}
@media(max-width:820px){footer{grid-template-columns:1fr}}
footer .fn{font-family:var(--mono);font-size:11px;line-height:2;text-align:right}
.empty{border:1px solid var(--hair);padding:16px 18px;font-size:14px;color:var(--mut)}
.empty b{color:var(--ink);display:block;font-family:var(--mono);font-size:11px;
letter-spacing:.14em;text-transform:uppercase;margin-bottom:6px}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
@media print{body{background:#fff}.wrap{max-width:none}
tbody tr:hover td{background:none;color:var(--ink)}}
"""


def diagram_svg() -> str:
    """Signature: the stolen stop — station B reaching for A's session."""
    cream, signal, orange = "#f2ead8", "#ffd23f", "#ff4d00"
    return f"""<svg viewBox="0 0 1000 210" role="img"
aria-label="Diagram: station B sends StopTransaction for station A's transaction 1001 through the CSMS">
<g font-family="monospace" font-size="13" fill="{cream}">
<rect x="16" y="58" width="180" height="84" fill="none" stroke="{cream}" stroke-width="2"/>
<text x="40" y="94" font-weight="bold">STATION A</text>
<text x="40" y="118" opacity=".7">tx 1001 · charging</text>
<rect x="40" y="126" width="72" height="6" fill="{signal}"/><rect x="112" y="126" width="48" height="6" fill="none" stroke="{cream}" opacity=".5"/>
<rect x="410" y="42" width="180" height="116" fill="none" stroke="{cream}" stroke-width="2"/>
<text x="468" y="94" font-weight="bold">CSMS</text>
<text x="440" y="118" opacity=".7">binding held?</text>
<text x="440" y="140" opacity=".45" font-size="11">owner(tx1001) = A ?</text>
<rect x="804" y="58" width="180" height="84" fill="none" stroke="{signal}" stroke-width="2"/>
<text x="828" y="94" font-weight="bold" fill="{signal}">STATION B</text>
<text x="828" y="118" opacity=".7">attacker</text>
<line x1="196" y1="100" x2="410" y2="100" stroke="{cream}" stroke-width="2"/>
<text x="222" y="86">StartTransaction</text>
<line x1="590" y1="78" x2="804" y2="78" stroke="{cream}" stroke-dasharray="5 5"/>
<text x="622" y="64">BootNotification</text>
<path d="M804 132 C 600 196, 400 196, 200 130" fill="none" stroke="{orange}" stroke-width="3"/>
<text x="352" y="206" fill="{orange}">StopTransaction tx=1001 — not B's to stop</text>
</g></svg>"""


def mark(ok: bool, ok_text: str, fail_text: str) -> str:
    if ok:
        return f'<span class="mark">✓ {html.escape(ok_text)}</span>'
    return f'<span class="mark mark-fail">✕ {html.escape(fail_text)}</span>'
