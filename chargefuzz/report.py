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


import html
import json
import os

def _bar_chart(rows):
    vuln = [r for r in rows if not r.get("secure", True)]
    if not vuln:
        return ""
    vals = []
    for r in vuln:
        v = r.get("mean_first_bug_step")
        vals.append(0 if v is None else float(v))
    max_v = max(vals) if vals else 1
    svg_w, svg_h = 400, 200
    bar_w = 30
    gap = 10
    left = 40
    bottom = 30
    top = 20
    scale = (svg_h - top - bottom) / max_v if max_v else 1
    parts = ['<svg width="{}" height="{}" xmlns="http://www.w3.org/2000/svg">'.format(svg_w, svg_h)]
    parts.append('<text x="200" y="15" text-anchor="middle" font-size="12" fill="#333">Mean steps to first bug (vulnerable target, lower = faster)</text>')
    for i, r in enumerate(vuln):
        v = vals[i]
        h = v * scale
        x = left + i * (bar_w + gap)
        y = svg_h - bottom - h
        label = "n/a" if r.get("mean_first_bug_step") is None else str(r.get("mean_first_bug_step"))
        strategy = html.escape(str(r.get("strategy", "")))
        parts.append('<rect x="{}" y="{}" width="{}" height="{}" fill="#b22222"/>'.format(x, y, bar_w, h))
        parts.append('<text x="{}" y="{}" text-anchor="middle" font-size="10" fill="#333">{}</text>'.format(x + bar_w/2, svg_h - bottom + 15, strategy))
        parts.append('<text x="{}" y="{}" text-anchor="middle" font-size="10" fill="#333">{}</text>'.format(x + bar_w/2, y - 5, html.escape(label)))
    parts.append('</svg>')
    return "".join(parts)

def render_html(data):
    findings = data.get("findings", [])
    if findings and "id" not in findings[0]:
        findings = normalize_findings(findings)
    benchmark = data.get("benchmark", [])
    controls = data.get("controls", [])
    summary = data.get("summary", {})
    esc = lambda v: html.escape(str(v))
    style = """
    <style>
    body{font-family:sans-serif;margin:2rem;line-height:1.5}
    h1,h2,h3{color:#222}
    .badge{display:inline-block;padding:0.1rem 0.4rem;border-radius:4px;color:#fff;font-size:0.8rem;margin-left:0.5rem}
    .high{background:#b22222}.medium{background:#d2691e}.low{background:#1b7f3b}
    table{border-collapse:collapse;width:100%;margin:1rem 0}
    th,td{border:1px solid #ddd;padding:0.4rem;text-align:left;font-size:0.9rem}
    th{background:#f5f5f5}
    pre{background:#f8f8f8;padding:0.5rem;overflow:auto;font-size:0.85rem}
    .status{color:#fff;padding:0.1rem 0.4rem;border-radius:3px;font-size:0.85rem}
    footer{margin-top:2rem;font-size:0.8rem;color:#666}
    </style>
    """
    sev_class = {"high": "high", "medium": "medium", "low": "low"}
    findings_html = ""
    for f in findings:
        sev = f.get("severity", "medium")
        findings_html += (
            "<details><summary><strong>{}</strong> <span class='badge {}'>{}</span></summary>"
            "<p>{}</p>"
            "<pre>{}</pre>"
            "</details>"
        ).format(
            esc(f.get("title", "")),
            sev_class.get(sev, "medium"),
            esc(sev.upper()),
            esc(f.get("detail", "")),
            esc(json.dumps(f.get("sequence", []), indent=2))
        )
    controls_html = ""
    for c in controls:
        status = c.get("status", "NOT TESTED")
        color = _STATUS_COLOR.get(status, "#888")
        controls_html += (
            "<tr>"
            "<td>{}</td><td>{}</td><td>{}</td>"
            "<td><span class='status' style='background:{}'>{}</span></td>"
            "<td>{}</td>"
            "</tr>"
        ).format(
            esc(c.get("id", "")), esc(c.get("title", "")), esc(c.get("plain", "")),
            color, esc(status), esc(c.get("evidence", ""))
        )
    bench_chart = _bar_chart(benchmark)
    bench_rows = ""
    for r in benchmark:
        target = "Secure" if r.get("secure") else "Vulnerable"
        mfb = r.get("mean_first_bug_step")
        bench_rows += (
            "<tr>"
            "<td>{}</td><td>{}</td><td>{}</td><td>{}</td>"
            "<td>{}</td><td>{}</td><td>{}</td>"
            "</tr>"
        ).format(
            esc(r.get("strategy", "")), esc(target), esc(r.get("runs", "")), esc(r.get("total_findings", "")),
            esc("n/a" if mfb is None else str(mfb)),
            esc(r.get("mean_actions_covered", "")), esc(r.get("mean_steps", ""))
        )
    html_doc = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>ChargeFuzz Report</title>{style}</head>
<body>
<h1>ChargeFuzz Report</h1>
<p>Total findings: {total} | High: {high} | Medium: {medium} | Low: {low}</p>
<p>{note}</p>
<h2>Findings</h2>
{findings}
<h2>SS 722 Controls</h2>
<table><thead><tr><th>ID</th><th>Title</th><th>Plain</th><th>Status</th><th>Evidence</th></tr></thead>
<tbody>{controls}</tbody></table>
<h2>Benchmark</h2>
{chart}
<table><thead><tr><th>Strategy</th><th>Target</th><th>Runs</th><th>Findings</th><th>Mean First Bug</th><th>Mean Actions</th><th>Mean Steps</th></tr></thead>
<tbody>{bench}</tbody></table>
<footer>Local lab only. Never test live chargers. This scorecard is not an official certification.</footer>
</body></html>""".format(
        style=style,
        total=summary.get("total_findings", 0),
        high=summary.get("high", 0),
        medium=summary.get("medium", 0),
        low=summary.get("low", 0),
        note=esc(summary.get("generated_note", "")),
        findings=findings_html,
        controls=controls_html,
        chart=bench_chart,
        bench=bench_rows
    )
    return html_doc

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
                    "version": "2.0.0",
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
        "version": "2.0.0",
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
