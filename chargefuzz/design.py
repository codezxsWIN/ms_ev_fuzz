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
:root{--paper:#ffffff;--ink:#0a0a12;--mut:#55534c;--faint:#8a867a;
--rule:#0a0a12;--hair:#d8d5cc;--orange:#ff4d00;--field:#0019c8;
--sans:"Helvetica Neue",Helvetica,Arial,ui-sans-serif,system-ui,sans-serif;
--mono:ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--field);color:#fff;
font:400 15px/1.55 var(--sans)}
::selection{background:#fff;color:var(--field)}
a{color:inherit}
:focus-visible{outline:2px solid var(--orange);outline-offset:2px}
.wrap{max-width:1120px;margin:0 auto;padding:0 28px 72px}
.mono{font-family:var(--mono);font-variant-numeric:tabular-nums}
.micro{font-family:var(--mono);font-size:10.5px;letter-spacing:.18em;
text-transform:uppercase;color:var(--mut)}
.micro b{color:var(--ink);font-weight:700}
.mast{display:flex;justify-content:space-between;align-items:baseline;
gap:24px;flex-wrap:wrap;padding:30px 0 16px;border-bottom:1px solid rgba(255,255,255,.35);color:#fff}
.wordmark{font-family:Georgia,"Times New Roman",serif;font-size:28px;font-weight:400;letter-spacing:.02em;text-transform:uppercase}
.wordmark sup{font-family:var(--mono);font-size:10px;letter-spacing:.14em;
font-weight:400;margin-left:8px;color:rgba(255,255,255,.75)}
.mast-meta{text-align:right;font-family:var(--mono);font-size:11px;
letter-spacing:.1em;text-transform:uppercase;color:rgba(255,255,255,.75);line-height:1.9}
.mast-meta b{color:#fff}
.verdict{display:grid;grid-template-columns:1fr 300px;gap:48px;
padding:52px 0 44px;color:#fff}
.verdict .micro{color:rgba(255,255,255,.7)}.verdict .micro b{color:#fff}
.verdict .lede{color:#fff}.verdict .note{color:rgba(255,255,255,.75)}
.verdict .readout{background:#fff;color:var(--ink);border:0}
.verdict .readout .row{border-color:var(--hair)}
.verdict .readout dt{color:var(--mut)}
.verdict .readout .micro{color:var(--mut)}
.verdict .connector figcaption{color:rgba(255,255,255,.7)}
.verdict .connector figcaption b{color:#fff}
@media(max-width:820px){.verdict{grid-template-columns:1fr}}
.verdict h1{margin:14px 0 18px;font-family:Georgia,"Times New Roman",serif;
font-size:clamp(48px,6.4vw,80px);line-height:.98;letter-spacing:-.015em;
font-weight:400;text-transform:uppercase}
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
.connector{display:flex;gap:28px;align-items:center;flex-wrap:wrap;padding:20px 0 4px}
.connector figcaption{font-family:var(--mono);font-size:10.5px;
letter-spacing:.14em;text-transform:uppercase;color:var(--mut);line-height:2}
.connector figcaption b{color:var(--ink)}
footer{margin-top:48px;border-top:1px solid rgba(255,255,255,.35);padding-top:16px;color:rgba(255,255,255,.8);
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


def connector_svg(stroke: str = "#ffffff") -> str:
    """Signature: Type-2 connector engraved line-art, radiating rays."""
    import math
    rays = []
    for i in range(36):
        a = math.radians(i * 10)
        r1, r2 = 62, 118 if i % 2 == 0 else 96
        x1, y1 = 110 + r1 * math.cos(a), 110 + r1 * math.sin(a)
        x2, y2 = 110 + r2 * math.cos(a), 110 + r2 * math.sin(a)
        rays.append(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" '
                    f'y2="{y2:.1f}" stroke="{stroke}" stroke-width="1"/>')
    pins = [(110, 78, "PE"), (84, 98, "N"), (136, 98, "L1"), (84, 126, "L2"),
            (136, 126, "L3"), (98, 148, "PP"), (122, 148, "CP")]
    circles = "".join(
        f'<circle cx="{x}" cy="{y}" r="10" fill="none" stroke="{stroke}" stroke-width="1.5"/>'
        f'<text x="{x}" y="{y + 3}" text-anchor="middle" font-family="monospace" '
        f'font-size="8" fill="{stroke}">{label}</text>'
        for x, y, label in pins)
    hatch = "".join(
        f'<line x1="{66 + i * 7}" y1="168" x2="{60 + i * 7}" y2="182" '
        f'stroke="{stroke}" stroke-width="1"/>' for i in range(14))
    return (
        f'<svg width="220" height="220" viewBox="0 0 220 220" role="img" '
        'aria-label="Type 2 connector, engraved line art with radiating lines">'
        + "".join(rays)
        + f'<circle cx="110" cy="110" r="62" fill="none" stroke="{stroke}" stroke-width="1"/>'
        + f'<path d="M82 52 h56 l16 20 v66 q0 38 -44 38 q-44 0 -44 -38 V72 z" '
          f'fill="none" stroke="{stroke}" stroke-width="2"/>'
        + circles + hatch + "</svg>")


def mark(ok: bool, ok_text: str, fail_text: str) -> str:
    if ok:
        return f'<span class="mark">✓ {html.escape(ok_text)}</span>'
    return f'<span class="mark mark-fail">✕ {html.escape(fail_text)}</span>'
