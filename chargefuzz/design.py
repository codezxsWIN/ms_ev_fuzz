"""ChargeFuzz design system: an instrument readout, not a landing page.

Flat warm paper, ink black, one safety-orange accent reserved for
failures. No gradients, no glass, no glow, no rounded cards. Hairline
rules, numbered sections, tabular monospace data, tables first.
The one signature element is a line-art Type-2 connector pin diagram.
Shared by the HTML report and the live dashboard.
"""

from __future__ import annotations

import html

DESIGN_CSS = """
:root{--paper:#f4f1ea;--ink:#141310;--mut:#5c594f;--faint:#8a867a;
--rule:#141310;--hair:#c9c4b6;--orange:#ff4d00;
--sans:"Helvetica Neue",Helvetica,Arial,ui-sans-serif,system-ui,sans-serif;
--mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--paper);color:var(--ink);
font:400 15px/1.55 var(--sans)}
::selection{background:var(--ink);color:var(--paper)}
a{color:var(--ink)}
:focus-visible{outline:2px solid var(--orange);outline-offset:2px}
.wrap{max-width:1120px;margin:0 auto;padding:0 28px 72px}
.mono{font-family:var(--mono);font-variant-numeric:tabular-nums}
.micro{font-family:var(--mono);font-size:10.5px;letter-spacing:.18em;
text-transform:uppercase;color:var(--mut)}
.micro b{color:var(--ink);font-weight:700}
.mast{display:flex;justify-content:space-between;align-items:baseline;
gap:24px;flex-wrap:wrap;padding:26px 0 14px;border-bottom:3px solid var(--rule)}
.wordmark{font-size:26px;font-weight:800;letter-spacing:-.03em;text-transform:uppercase}
.wordmark sup{font-family:var(--mono);font-size:10px;letter-spacing:.14em;
font-weight:400;margin-left:8px;color:var(--mut)}
.mast-meta{text-align:right;font-family:var(--mono);font-size:11px;
letter-spacing:.1em;text-transform:uppercase;color:var(--mut);line-height:1.9}
.mast-meta b{color:var(--ink)}
.verdict{display:grid;grid-template-columns:1fr 300px;gap:48px;
padding:44px 40px 40px;background:var(--ink);color:var(--paper);margin-top:28px}
.verdict .micro{color:var(--faint)}.verdict .micro b{color:var(--paper)}
.verdict .lede{color:var(--paper)}.verdict .note{color:var(--hair)}
.verdict .readout{border-color:var(--paper)}
.verdict .readout .row{border-color:#3a382f}
.verdict .readout dt{color:var(--faint)}
.verdict .connector figcaption{color:var(--faint)}
.verdict .connector figcaption b{color:var(--paper)}
@media(max-width:820px){.verdict{grid-template-columns:1fr}}
.verdict h1{margin:14px 0 18px;font-family:Georgia,"Times New Roman",serif;
font-size:clamp(48px,6.4vw,80px);line-height:.98;letter-spacing:-.015em;
font-weight:400;text-transform:uppercase}
.verdict h1 .fail{color:var(--orange)}
.lede{font-size:18px;line-height:1.5;max-width:34em;margin:0}
.note{margin:18px 0 0;font-size:13px;color:var(--mut);max-width:38em}
.readout{border:1px solid var(--rule);padding:18px 20px 14px;align-self:start}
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
section{padding:40px 0 8px}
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
.connector{display:flex;gap:28px;align-items:center;flex-wrap:wrap;padding:20px 0 4px}
.connector figcaption{font-family:var(--mono);font-size:10.5px;
letter-spacing:.14em;text-transform:uppercase;color:var(--mut);line-height:2}
.connector figcaption b{color:var(--ink)}
footer{margin-top:56px;border-top:3px solid var(--rule);padding-top:16px;
display:grid;grid-template-columns:1fr 280px;gap:32px;font-size:13px;color:var(--mut)}
@media(max-width:820px){footer{grid-template-columns:1fr}}
footer .fn{font-family:var(--mono);font-size:11px;line-height:2;text-align:right}
.empty{border:1px solid var(--hair);padding:16px 18px;font-size:14px;color:var(--mut)}
.empty b{color:var(--ink);display:block;font-family:var(--mono);font-size:11px;
letter-spacing:.14em;text-transform:uppercase;margin-bottom:6px}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
@media print{body{background:#fff}.wrap{max-width:none}
tbody tr:hover td{background:none;color:var(--ink)}}
"""


def connector_svg(stroke: str = "#141310") -> str:
    """Signature element: Type-2 connector pin diagram, pure line-art."""
    pins = [(70, 52, "PE"), (38, 78, "N"), (102, 78, "L1"), (38, 112, "L2"),
            (102, 112, "L3"), (56, 138, "PP"), (84, 138, "CP")]
    circles = "".join(
        f'<circle cx="{x}" cy="{y}" r="11" fill="none" stroke="{stroke}" stroke-width="1.5"/>'
        f'<text x="{x}" y="{y + 3.5}" text-anchor="middle" font-family="monospace" '
        f'font-size="8.5" fill="{stroke}">{label}</text>'
        for x, y, label in pins
    )
    return (
        f'<svg width="140" height="172" viewBox="0 0 140 172" role="img" '
        'aria-label="Type 2 connector pin diagram">'
         f'<path d="M34 8 h72 l20 26 v84 q0 46 -56 46 q-56 0 -56 -46 V34 z" fill="none" stroke="{stroke}" stroke-width="2"/>'
        f"{circles}</svg>"
    )


def mark(ok: bool, ok_text: str, fail_text: str) -> str:
    if ok:
        return f'<span class="mark">✓ {html.escape(ok_text)}</span>'
    return f'<span class="mark mark-fail">✕ {html.escape(fail_text)}</span>'
