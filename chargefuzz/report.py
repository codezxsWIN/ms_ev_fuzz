"""ChargeFuzz HTML / SARIF / JSON report builder.

Dict shapes used throughout:
    campaign finding: {"kind": str, "step": int, "detail": str,
                       "sequence": [[station_id, [..ocpp msgs..]], ...]}
    attack result:    {"attack": str, "secure": bool, "succeeded": bool,
                       "detail": str, "sequence": [[station_id, msg], ...]}
    benchmark row:    {"strategy": str, "secure": bool, "runs": int,
                       "total_findings": int, "mean_first_bug_step": float|None,
                       "mean_actions_covered": float, "mean_steps": float}
    scorecard control:{"id": str, "title": str, "plain": str,
                       "status": "PASS"|"FAIL"|"NOT TESTED", "evidence": str}
    campaign result:  {"strategy","secure","seed","budget","steps","findings",
                       "actions_covered","first_bug_step"}
"""

from __future__ import annotations

import html
import json
import os
from typing import Any

_SEVERITY_MAP = {
    "cross_station_stop": "high",
    "station_impersonation": "high",
    "billing_manipulation": "high",
    "replay_stop": "medium",
    "session_displacement": "medium",
    "idtag_enumeration": "medium",
    "double_start": "medium",
    "unknown_tx_stop": "medium",
    "out_of_order_stop": "medium",
    "malformed_payload": "low",
    "invalid_tag_start": "high",
    "invalid_tag_authorized": "medium",
}

_LEVEL_MAP = {"high": "error", "medium": "warning", "low": "note"}
_STATUS_COLOR = {"PASS": "#1b7f3b", "FAIL": "#b22222", "NOT TESTED": "#888"}


def _severity(kind: str) -> str:
    return _SEVERITY_MAP.get(kind, "low")


def _kind_kind(raw: dict) -> str:
    if "kind" in raw:
        return raw["kind"]
    return raw.get("attack", "").lower() or "finding"


def normalize_findings(findings):
    """Normalize campaign findings / attack results into a uniform list."""
    out = []
    seq = 0
    for raw in findings or []:
        kind = _kind_kind(raw)
        # attack results only yield a finding when they succeeded
        if "attack" in raw and not raw.get("succeeded"):
            continue
        seq += 1
        detail = raw.get("detail", "")
        out.append(
            {
                "id": f"CF-FINDING-{seq:03d}",
                "kind": kind,
                "title": kind.replace("_", " ").title(),
                "severity": _severity(kind),
                "detail": detail,
                "sequence": raw.get("sequence", []),
            }
        )
    return out


def build_demo_data(budget=200):
    """Build a populated demo report by actually running the fuzzer stack."""
    from chargefuzz.attacks import run_attacks
    from chargefuzz.benchmark import run_benchmark
    from chargefuzz.campaign import run_campaign, STRATEGIES
    from chargefuzz.scorecard import build_scorecard

    vuln_attacks = run_attacks(secure=False)
    secure_attacks = run_attacks(secure=True)
    benchmark = run_benchmark(seeds=(0, 1, 2), budget=budget)
    campaign_results = [
        run_campaign(s, secure=sec, seed=0, budget=budget)
        for s in STRATEGIES
        for sec in (True, False)
    ]
    controls = build_scorecard(campaign_results)

    # Campaign results embed findings; collect them plus successful attacks.
    campaign_findings = []
    for cr in campaign_results:
        for f in cr.get("findings", []):
            campaign_findings.append(f)
    successful = [a for a in vuln_attacks if a.get("succeeded")] + [
        a for a in secure_attacks if a.get("succeeded")
    ]
    # Dedupe by kind (attacks first) so the report shows one PoC per bug
    # class instead of hundreds of bandit repeats.
    seen, unique = set(), []
    for item in successful + campaign_findings:
        kind = item.get("kind") or item.get("attack")
        if kind not in seen:
            seen.add(kind); unique.append(item)
    findings = normalize_findings(unique)

    summarize = lambda ks: sum(1 for f in findings if _severity(f["kind"]) == ks)
    summary = {
        "total_findings": len(findings),
        "attacks_succeeded_vulnerable": sum(
            1 for a in vuln_attacks if a.get("succeeded")
        ),
        "attacks_succeeded_secure": sum(
            1 for a in secure_attacks if a.get("succeeded")
        ),
        "attacks_total": len(vuln_attacks),
        "high": summarize("high"),
        "medium": summarize("medium"),
        "low": summarize("low"),
        "generated_note": (
            "Local lab mock targets only. The SS 722 scorecard is a lab "
            "self-assessment and is NOT an official certification."
        ),
    }
    return {
        "findings": findings,
        "benchmark": benchmark,
        "controls": controls,
        "summary": summary,
    }



from chargefuzz.design import DESIGN_CSS, diagram_svg, mark


def _num(value, default=0):
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


def _int(value, default=0):
    return int(_num(value, default))


def _fmt(value):
    """Compact number: 3.0 -> '3', 6.60 -> '6.6', None -> 'n/a'."""
    if value is None:
        return "n/a"
    v = _num(value, float("nan"))
    if v != v:  # NaN / unparseable
        return str(value)
    return f"{v:.2f}".rstrip("0").rstrip(".") or "0"


def _short_detail(text):
    import re
    return re.sub(r"[0-9a-f]{16,}", lambda m: m.group(0)[:8] + "…", str(text))


def _transcript(sequence):
    """PoC as a raw protocol transcript: one frame per line."""
    lines = []
    for i, entry in enumerate(sequence or []):
        try:
            station, frame = entry[0], entry[1]
        except (TypeError, IndexError):
            station, frame = "?", entry
        action = ""
        if isinstance(frame, (list, tuple)) and len(frame) >= 3 and frame[0] == 2:
            action = str(frame[2])
        payload = json.dumps(frame, separators=(",", ":"))
        cls = ' class="bad"' if action in (
            "StopTransaction", "TransactionEvent") else ""
        lines.append(
            f'<span class="t">t+{i:02d}</span>  {html.escape(str(station)):<12}'
            f'<span{cls}>{html.escape(payload)}</span>'
        )
    return "\n".join(lines) or '<span class="t">(no frames recorded)</span>'


def _bar_chart(rows):
    """Flat ink SVG bars: mean steps to first bug, vulnerable target."""
    vuln = [r for r in (rows or []) if not r.get("secure", True)]
    if not vuln:
        return ""
    esc = lambda v: html.escape(str(v))
    vals = [0.0 if r.get("mean_first_bug_step") is None
            else _num(r.get("mean_first_bug_step")) for r in vuln]
    max_v = max(vals) if vals else 0.0
    width, row_h, label_w = 720, 34, 150
    height = row_h * len(vuln) + 8
    fastest = min((v for v in vals if v > 0), default=0.0)
    parts = [f'<svg viewBox="0 0 {width} {height}" width="100%" role="img" '
             'aria-label="Mean steps to first bug, vulnerable target">']
    for i, (row, value) in enumerate(zip(vuln, vals)):
        y = i * row_h + 4
        w = (value / max_v * (width - label_w - 70)) if max_v else 0.0
        w = max(w, 2.0)
        fill = "#ff4d00" if value == fastest and value > 0 else "#141310"
        label = "n/a" if row.get("mean_first_bug_step") is None else _fmt(value)
        parts.append(
            f'<text x="0" y="{y + 17}" font-family="monospace" font-size="12" '
            f'fill="#141310">{esc(row.get("strategy", ""))}</text>'
            f'<rect x="{label_w}" y="{y + 4}" width="{w:.1f}" height="14" fill="{fill}"/>'
            f'<text x="{label_w + w + 10:.1f}" y="{y + 17}" font-family="monospace" '
            f'font-size="12" fill="#141310">{esc(label)}</text>'
            f'<line x1="0" y1="{y + row_h - 2}" x2="{width}" y2="{y + row_h - 2}" '
            'stroke="#c9c4b6" stroke-width="1"/>'
        )
    parts.append("</svg>")
    return "".join(parts)


def render_html(data):
    data = data or {}
    findings = data.get("findings") or []
    if findings and "id" not in findings[0]:
        findings = normalize_findings(findings)
    benchmark = data.get("benchmark") or []
    controls = data.get("controls") or []
    summary = data.get("summary") or {}
    esc = lambda v: html.escape(str(v))

    total = _int(summary.get("total_findings", len(findings)))
    high = _int(summary.get("high")); medium = _int(summary.get("medium"))
    low = _int(summary.get("low"))
    vuln_ok = _int(summary.get("attacks_succeeded_vulnerable"))
    secure_ok = _int(summary.get("attacks_succeeded_secure"))
    attacks_total = _int(summary.get("attacks_total"))
    note = summary.get("generated_note", "")
    hardened = bool(summary) and attacks_total > 0 and secure_ok == 0
    verdict = "Hardened" if hardened else 'Exposed<span class="fail">.</span>'
    passed = sum(1 for c in controls
                 if str(c.get("status", "")).upper() == "PASS")
    if hardened:
        lede = (f"<b>{vuln_ok} of {attacks_total} attacks</b> broke the vulnerable "
                f"target. <b>Zero</b> broke the hardened one. Authorization "
                "binding held on every named attack in this run.")
    else:
        lede = (f"<b>{secure_ok} of {attacks_total} attacks</b> broke the hardened "
                "target. Each one is listed below with the exact frame "
                "sequence that did it.")

    readout_rows = [
        ("Findings", str(total), False),
        ("High / med / low", f"{high} / {medium} / {low}", False),
        ("Vulnerable target", f"{vuln_ok}/{attacks_total} succeeded", vuln_ok > 0),
        ("Hardened target", f"{secure_ok}/{attacks_total} succeeded", secure_ok > 0),
        ("SS 722 controls", f"{passed}/{len(controls)} pass" if controls else "—",
         bool(controls) and passed < len(controls)),
    ]
    readout = "".join(
        f'<div class="row"><dt>{esc(k)}</dt>'
        f'<dd class="{"fail" if bad else ""}">{esc(v)}</dd></div>'
        for k, v, bad in readout_rows)

    if findings:
        rows = []
        for i, f in enumerate(findings, 1):
            sev = str(f.get("severity", "low"))
            rows.append(
                "<tr>"
                f'<td class="num">{i:02d}</td>'
                f'<td><b>{esc(f.get("title", ""))}</b><br>'
                f'<span class="kind">{esc(f.get("id", ""))} · {esc(f.get("kind", ""))}</span>'
                f'<div class="detail">{esc(_short_detail(f.get("detail", "")))}</div>'
                "<details><summary>Frame transcript</summary>"
                f'<div class="transcript">{_transcript(f.get("sequence", []))}</div>'
                "</details></td>"
                f'<td><span class="sev sev-{esc(sev)}">{esc(sev)}</span></td>'
                f'<td>{mark(False, "", "PROVEN")}</td>'
                "</tr>")
        findings_html = (
            "<table><caption class=\"micro\">Table 1 — Proven findings, "
            "replayable</caption><thead><tr><th class=\"num\">№</th>"
            "<th>Finding</th><th>Severity</th><th>Result</th></tr></thead>"
            f'<tbody>{"".join(rows)}</tbody></table>')
    else:
        findings_html = ('<div class="empty"><b>No findings</b>Nothing broke, '
                         "on either target, in this run.</div>")

    if controls:
        rows = []
        for c in controls:
            status = str(c.get("status", "NOT TESTED")).upper()
            rows.append(
                "<tr>"
                f'<td class="mono">{esc(c.get("id", ""))}</td>'
                f'<td><b>{esc(c.get("title", ""))}</b>'
                f'<div class="detail">{esc(c.get("plain", ""))}</div></td>'
                f'<td class="detail">{esc(c.get("evidence", ""))}</td>'
                f'<td>{mark(status == "PASS", "PASS", status)}</td>'
                "</tr>")
        controls_html = (
            "<table><caption class=\"micro\">Table 2 — SS 722 controls, "
            "lab self-assessment</caption><thead><tr><th>ID</th><th>Control</th>"
            "<th>Evidence</th><th>Status</th></tr></thead>"
            f'<tbody>{"".join(rows)}</tbody></table>')
    else:
        controls_html = ('<div class="empty"><b>Not scored</b>No SS 722 '
                         "controls were evaluated in this run.</div>")

    chart = _bar_chart(benchmark)
    bench_html = ""
    if chart:
        bench_html += (
            '<p class="micro" style="margin:14px 0 4px">Fig. 1 — Mean steps to '
            "first bug, vulnerable target. Shorter is faster; orange is fastest.</p>"
            + chart)
    if benchmark:
        rows = []
        for r in benchmark:
            rows.append(
                "<tr>"
                f'<td class="mono">{esc(r.get("strategy", ""))}</td>'
                f'<td>{esc("secure" if r.get("secure") else "vulnerable")}</td>'
                f'<td class="num">{esc(_fmt(r.get("runs")))}</td>'
                f'<td class="num">{esc(_fmt(r.get("total_findings")))}</td>'
                f'<td class="num">{esc(_fmt(r.get("mean_first_bug_step")))}</td>'
                f'<td class="num">{esc(_fmt(r.get("mean_actions_covered")))}</td>'
                f'<td class="num">{esc(_fmt(r.get("mean_steps")))}</td></tr>')
        bench_html += (
            "<table><caption class=\"micro\">Table 3 — Strategy benchmark, "
            "equal budget</caption><thead><tr><th>Strategy</th><th>Target</th>"
            '<th class="num">Runs</th><th class="num">Findings</th>'
            '<th class="num">Mean 1st bug</th><th class="num">Actions</th>'
            '<th class="num">Mean steps</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table>')
    if not bench_html:
        bench_html = ('<div class="empty"><b>No benchmark</b>Run the benchmark '
                      "to compare strategies at equal budget.</div>")

    note_html = f'<p class="note">{esc(note)}</p>' if note else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ChargeFuzz test report — {"HARDENED" if hardened else "EXPOSED"}</title>
<style>{DESIGN_CSS}</style></head>
<body><div class="wrap">
<header class="mast">
  <div class="wordmark">ChargeFuzz<sup>OCPP 1.6J / 2.0.1</sup></div>
  <div class="mast-meta">Test report <b>v1.3.0</b><br>
  Lab targets only · renders offline</div>
</header>

<div class="verdict">
  <p class="micro"><b>Verdict</b> — hardened target, named attack suite</p>
  <h1>{verdict}</h1>
  <div class="hero-cols">
    <div>
      <p class="lede">{lede}</p>
      {note_html}
    </div>
    <aside class="readout" aria-label="Run readout">
    <p class="micro" style="margin:0 0 10px">Readout</p>
    <div class="big">{secure_ok}<small>/{attacks_total}</small></div>
    <p class="micro" style="margin:8px 0 0">attacks succeeded<br>hardened target</p>
    <dl>{readout}</dl>
    </aside>
  </div>
  <figure class="diagram">
    <figcaption><b>Fig. 1</b> — the stolen stop</figcaption>
    {diagram_svg()}
  </figure>
</div>

<section>
  <div class="sec-head"><span class="sec-no">01</span><h2>Findings</h2>
  <p class="sub">Every finding carries its frame transcript. Replay it
  against the lab target; it either reproduces or it does not ship.</p></div>
  {findings_html}
</section>

<section>
  <div class="sec-head"><span class="sec-no">02</span><h2>SS 722 controls</h2>
  <p class="sub">Singapore charging-security controls scored from actual
  fuzz runs. Plain language first, evidence attached.</p></div>
  {controls_html}
</section>

<section>
  <div class="sec-head"><span class="sec-no">03</span><h2>Benchmark</h2>
  <p class="sub">Same budget, same seeds, every strategy. Fewer steps to
  the first finding is a sharper fuzzer; learned search is not exempt.</p></div>
  {bench_html}
</section>

<footer>
  <div><b>Lab only.</b> Local mock targets. Never test live chargers or
  networks you do not own or hold written permission for. This scorecard
  is a lab self-assessment, not an official SS 722 certification.</div>
  <div class="fn">CHARGEFUZZ v1.3.0<br>SELF-CONTAINED · OFFLINE<br>NO TRACKING, NO FONTS, NO CDN</div>
</footer>
</div></body></html>"""


def to_sarif(findings):
    if findings and "id" not in findings[0]:
        findings = normalize_findings(findings)
    kinds = {}
    for f in findings:
        k = f.get("kind", "unknown")
        if k not in kinds:
            kinds[k] = {
                "title": f.get("title", k.replace("_", " ").title()),
                "detail": f.get("detail", ""),
                "severity": f.get("severity", "medium")
            }
    rules = []
    for k, v in kinds.items():
        rules.append({
            "id": k,
            "name": v["title"].replace(" ", ""),
            "shortDescription": {"text": v["title"]},
            "fullDescription": {"text": v["detail"] or v["title"]},
            "defaultConfiguration": {"level": _LEVEL_MAP.get(v["severity"], "note")}
        })
    results = []
    for f in findings:
        k = f.get("kind", "unknown")
        sev = f.get("severity", "medium")
        results.append({
            "ruleId": k,
            "level": _LEVEL_MAP.get(sev, "note"),
            "message": {"text": f.get("detail") or f.get("title", "")},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": "ocpp://lab-target"},
                    "region": {"startLine": 1}
                }
            }],
            "properties": {
                "findingId": f.get("id", ""),
                "severity": sev,
                "sequence": f.get("sequence", [])
            }
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ChargeFuzz",
                    "version": "1.3.0",
                    "informationUri": "https://github.com/codezxsWIN/ms_ev_fuzz",
                    "rules": rules
                }
            },
            "results": results
        }]
    }

def to_json(findings, benchmark=None, controls=None):
    if findings and "id" not in findings[0]:
        findings = normalize_findings(findings)
    return json.dumps({
        "tool": "ChargeFuzz",
        "version": "1.3.0",
        "findings": findings,
        "benchmark": benchmark or [],
        "controls": controls or []
    }, indent=2)

def write_report(out_dir, data=None, budget=200):
    os.makedirs(out_dir, exist_ok=True)
    data = data or build_demo_data(budget)
    html_path = os.path.join(out_dir, "report.html")
    sarif_path = os.path.join(out_dir, "findings.sarif")
    json_path = os.path.join(out_dir, "findings.json")
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(render_html(data))
    with open(sarif_path, "w", encoding="utf-8") as f:
        json.dump(to_sarif(data["findings"]), f, indent=2)
    with open(json_path, "w", encoding="utf-8") as f:
        f.write(to_json(data["findings"], data.get("benchmark"), data.get("controls")))
    return {"html": html_path, "sarif": sarif_path, "json": json_path}

if __name__ == "__main__":
    findings = [{"kind": "cross_station_stop", "step": 3, "detail": "B stopped A <script>", "sequence": [["STATION-B", [2, "1", "StopTransaction", {"transactionId": 1}]]]}]
    benchmark = [
        {"strategy": "auth-binding", "secure": False, "runs": 3, "total_findings": 15, "mean_first_bug_step": 3.0, "mean_actions_covered": 3.0, "mean_steps": 15.0},
        {"strategy": "random", "secure": True, "runs": 3, "total_findings": 0, "mean_first_bug_step": None, "mean_actions_covered": 6.0, "mean_steps": 200.0}
    ]
    controls = [{"id": "CF-01", "title": "Cross-station", "plain": "x", "status": "PASS", "evidence": "y"}]
    summary = {
        "total_findings": 1,
        "attacks_succeeded_vulnerable": 1,
        "attacks_succeeded_secure": 0,
        "attacks_total": 1,
        "high": 0,
        "medium": 1,
        "low": 0,
        "generated_note": "Self-test"
    }
    data = {"findings": findings, "benchmark": benchmark, "controls": controls, "summary": summary}
    out = write_report("/tmp/chargefuzz_test", data)
    with open(out["html"], encoding="utf-8") as f:
        html = f.read()
    assert "<svg" in html and "<rect" in html and "Cross Station Stop" in html and "<script>" not in html
    with open(out["sarif"], encoding="utf-8") as f:
        sarif = json.load(f)
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == 1
    with open(out["json"], encoding="utf-8") as f:
        j = json.load(f)
    assert j["findings"][0]["kind"] == "cross_station_stop"
    print("report self-test passed")
