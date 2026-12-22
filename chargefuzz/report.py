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



from chargefuzz.design import (
    DESIGN_CSS,
    mark_svg,
    score_gauge_svg,
    severity_pill,
    status_pill,
    volt_arc_svg,
)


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


def _bar_chart(rows):
    """SVG column chart: mean steps to first bug, vulnerable target only.

    One gradient <rect> per vulnerable row; lower = the fuzzer found a
    bug faster. Returns '' when there are no vulnerable rows.
    """
    vuln = [r for r in (rows or []) if not r.get("secure", True)]
    if not vuln:
        return ""
    esc = lambda v: html.escape(str(v))
    vals = [0.0 if r.get("mean_first_bug_step") is None
            else _num(r.get("mean_first_bug_step")) for r in vuln]
    max_v = max(vals) if vals else 0.0

    width, height = 720, 330
    left, right, top, bottom = 34, 18, 44, 52
    plot_w = width - left - right
    plot_h = height - top - bottom
    slot = plot_w / len(vuln)
    bar_w = min(92.0, slot * 0.56)

    parts = [
        f'<svg class="cf-chart" viewBox="0 0 {width} {height}" role="img" '
        'aria-label="Mean steps to first bug on the vulnerable target, '
        'lower is faster">',
        "<defs>",
        '<linearGradient id="cf-bar-grad" x1="0" y1="1" x2="0" y2="0">',
        '<stop offset="0%" stop-color="#7c3aed"/>',
        '<stop offset="62%" stop-color="#22d3ee"/>',
        '<stop offset="100%" stop-color="#a3e635"/>',
        "</linearGradient>",
        "</defs>",
    ]
    # dashed gridlines at 25/50/75/100% of max
    for frac in (0.25, 0.5, 0.75, 1.0):
        y = top + plot_h * (1 - frac)
        parts.append(
            f'<line class="cf-chart-grid" x1="{left}" y1="{y:.1f}" '
            f'x2="{width - right}" y2="{y:.1f}"/>'
        )
    baseline = top + plot_h
    parts.append(
        f'<line x1="{left}" y1="{baseline}" x2="{width - right}" y2="{baseline}" '
        'stroke="rgba(255,255,255,.22)" stroke-width="1"/>'
    )
    for i, (row, value) in enumerate(zip(vuln, vals)):
        h = (value / max_v * plot_h) if max_v else 0.0
        h = max(h, 3.0)  # keep a visible sliver for 0 / n/a
        x = left + slot * i + (slot - bar_w) / 2
        y = baseline - h
        delay = f"{i * 0.12:.2f}s"
        parts.append(
            f'<rect class="cf-bar" x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" '
            f'height="{h:.1f}" rx="9" fill="url(#cf-bar-grad)" '
            f'style="animation-delay:{delay}"/>'
        )
        # lime spark cap on top of each bar
        parts.append(
            f'<circle cx="{x + bar_w / 2:.1f}" cy="{y:.1f}" r="3.5" fill="#a3e635"/>'
        )
        label = "n/a" if row.get("mean_first_bug_step") is None else _fmt(value)
        parts.append(
            f'<text class="cf-chart-value" x="{x + bar_w / 2:.1f}" y="{y - 14:.1f}" '
            f'text-anchor="middle">{esc(label)}</text>'
        )
        parts.append(
            f'<text class="cf-chart-label" x="{x + bar_w / 2:.1f}" '
            f'y="{baseline + 26}" text-anchor="middle">'
            f'{esc(row.get("strategy", ""))}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


def _css_bars(rows):
    """Animated CSS bars mirroring the chart (vulnerable rows only)."""
    vuln = [r for r in (rows or []) if not r.get("secure", True)]
    if not vuln:
        return ""
    esc = lambda v: html.escape(str(v))
    vals = [0.0 if r.get("mean_first_bug_step") is None
            else _num(r.get("mean_first_bug_step")) for r in vuln]
    max_v = max(vals) if vals else 0.0
    out = ['<div class="cf-micro" style="margin-bottom:2px">'
           "Steps to first bug &middot; vulnerable</div>"]
    for row, value in zip(vuln, vals):
        pct = (value / max_v * 100.0) if max_v else 0.0
        pct = max(pct, 2.0)
        label = "n/a" if row.get("mean_first_bug_step") is None else _fmt(value)
        out.append(
            '<div class="cf-bar-row">'
            f'<span class="cf-bar-name">{esc(row.get("strategy", ""))}</span>'
            '<span class="cf-bar-track">'
            f'<span class="cf-bar-fill" style="--w:{pct:.1f}%;display:block"></span>'
            "</span>"
            f'<span class="cf-bar-val">{esc(label)}</span>'
            "</div>"
        )
    out.append(
        '<p class="cf-stat-sub" style="margin:2px 0 0">Shorter bar = bug found '
        "in fewer steps. Auth-binding strategies should win this race.</p>"
    )
    return "".join(out)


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
    high = _int(summary.get("high"))
    medium = _int(summary.get("medium"))
    low = _int(summary.get("low"))
    vuln_ok = _int(summary.get("attacks_succeeded_vulnerable"))
    secure_ok = _int(summary.get("attacks_succeeded_secure"))
    attacks_total = _int(summary.get("attacks_total"))
    note = summary.get("generated_note", "")

    # ---- verdict + score -------------------------------------------------
    hardened = secure_ok == 0
    verdict = "HARDENED" if hardened else "EXPOSED"
    verdict_cls = "cf-verdict--hardened" if hardened else "cf-verdict--exposed"
    if controls:
        passed = sum(1 for c in controls
                     if str(c.get("status", "")).upper() == "PASS")
        score = passed / len(controls) * 100.0
        score_why = (f"{passed} of {len(controls)} SS 722 controls passing "
                     "on the hardened lab target.")
        score_cap = "controls pass"
    elif attacks_total:
        blocked = max(attacks_total - secure_ok, 0)
        score = blocked / attacks_total * 100.0
        score_why = (f"{blocked} of {attacks_total} attacks blocked on the "
                     "hardened lab target.")
        score_cap = "attacks blocked"
    else:
        score, score_cap = 100.0, "no attacks run"
        score_why = "No controls or attacks in this run yet."
    if hardened:
        lede = (f"<strong>{vuln_ok} of {attacks_total} attacks</strong> broke the "
                f"vulnerable target. <strong>Zero</strong> broke the hardened "
                "one. The arc held.")
    else:
        lede = (f"<strong>{secure_ok} of {attacks_total} attacks</strong> still "
                "broke the hardened target. The arc is leaking — findings "
                "below show exactly where.")

    # ---- stat rail -------------------------------------------------------
    def stat(label, value, sub, cls="", delay=""):
        return (
            f'<div class="cf-card cf-card--hover cf-stat {cls} cf-rise {delay}">'
            f'<div class="cf-micro">{esc(label)}</div>'
            f'<div class="cf-stat-num">{value}</div>'
            f'<div class="cf-stat-sub">{esc(sub)}</div></div>'
        )

    stats = "".join([
        stat("Findings", total, "distinct bug classes proven", delay="cf-d1"),
        stat("High", high, "session / billing takeover", "cf-stat--high", "cf-d2"),
        stat("Medium", medium, "replay & displacement", "cf-stat--medium", "cf-d3"),
        stat("Low", low, "hardening gaps", "cf-stat--low", "cf-d4"),
        stat("Vuln. target", f"{vuln_ok}<small>/{attacks_total}</small>",
             "attacks succeeded", delay="cf-d5"),
        stat("Hardened", f"{secure_ok}<small>/{attacks_total}</small>",
             "attacks succeeded", "cf-stat--low" if hardened else "cf-stat--high",
             "cf-d5"),
    ])

    # ---- findings --------------------------------------------------------
    if findings:
        cards = []
        for i, f in enumerate(findings, 1):
            poc = esc(json.dumps(f.get("sequence", []), indent=2))
            cards.append(
                '<article class="cf-card cf-finding cf-rise">'
                '<div class="cf-finding-head">'
                f'<div class="cf-finding-idx">{i:02d}</div>'
                '<div class="cf-finding-main">'
                f'<div class="cf-micro">{esc(f.get("id", ""))} &middot; '
                f'{esc(f.get("kind", ""))}</div>'
                f'<h3 class="cf-finding-title">{esc(f.get("title", ""))}</h3>'
                f'<p class="cf-finding-detail">{esc(f.get("detail", ""))}</p>'
                "</div>"
                f'<div class="cf-finding-meta">{severity_pill(f.get("severity"))}</div>'
                "</div>"
                '<details class="cf-poc"><summary>Proof of concept'
                " &middot; replay sequence</summary>"
                f"<pre>{poc}</pre></details>"
                "</article>"
            )
        findings_html = f'<div class="cf-findings">{"".join(cards)}</div>'
    else:
        findings_html = (
            '<div class="cf-card cf-empty"><span class="cf-micro">All quiet</span>'
            "No findings in this run — nothing broke, on either target.</div>"
        )

    # ---- controls --------------------------------------------------------
    if controls:
        cards = []
        for c in controls:
            status = str(c.get("status", "NOT TESTED")).upper()
            cls = {"PASS": "cf-control--pass", "FAIL": "cf-control--fail"}.get(status, "")
            cards.append(
                f'<article class="cf-card cf-card--hover cf-control {cls} cf-rise">'
                '<div class="cf-control-top">'
                f'<span class="cf-control-id">{esc(c.get("id", ""))}</span>'
                f"{status_pill(status)}</div>"
                f'<h3 class="cf-control-title">{esc(c.get("title", ""))}</h3>'
                f'<p class="cf-control-plain">{esc(c.get("plain", ""))}</p>'
                f'<div class="cf-control-evidence">{esc(c.get("evidence", ""))}</div>'
                "</article>"
            )
        controls_html = f'<div class="cf-controls">{"".join(cards)}</div>'
    else:
        controls_html = (
            '<div class="cf-card cf-empty"><span class="cf-micro">Not scored</span>'
            "No SS 722 controls were evaluated in this run.</div>"
        )

    # ---- benchmark -------------------------------------------------------
    chart = _bar_chart(benchmark)
    bars = _css_bars(benchmark)
    if chart:
        bench_visual = (
            '<div class="cf-bench-grid">'
            '<div class="cf-card cf-chart-card cf-rise">'
            '<div class="cf-micro">Mean steps to first bug &middot; '
            "vulnerable target &middot; lower = faster</div>"
            f"{chart}</div>"
            f'<div class="cf-card cf-bars cf-rise cf-d2">{bars}</div>'
            "</div>"
        )
    else:
        bench_visual = (
            '<div class="cf-card cf-empty" style="margin-bottom:16px">'
            '<span class="cf-micro">No vulnerable runs</span>'
            "Benchmark the vulnerable target to see which strategy finds "
            "bugs fastest.</div>"
        )
    if benchmark:
        rows = []
        for r in benchmark:
            secure = bool(r.get("secure"))
            target = ('<span class="cf-pill cf-pill--cyan">Secure</span>' if secure
                      else '<span class="cf-pill cf-pill--violet">Vulnerable</span>')
            rows.append(
                "<tr>"
                f'<td class="cf-cell-strong">{esc(r.get("strategy", ""))}</td>'
                f"<td>{target}</td>"
                f'<td class="cf-cell-num">{esc(_fmt(r.get("runs")))}</td>'
                f'<td class="cf-cell-num">{esc(_fmt(r.get("total_findings")))}</td>'
                f'<td class="cf-cell-num">{esc(_fmt(r.get("mean_first_bug_step")))}</td>'
                f'<td class="cf-cell-num">{esc(_fmt(r.get("mean_actions_covered")))}</td>'
                f'<td class="cf-cell-num">{esc(_fmt(r.get("mean_steps")))}</td>'
                "</tr>"
            )
        bench_table = (
            '<div class="cf-card cf-table-card cf-rise"><table class="cf-table">'
            "<thead><tr><th>Strategy</th><th>Target</th><th>Runs</th>"
            "<th>Findings</th><th>Mean first bug</th><th>Mean actions</th>"
            "<th>Mean steps</th></tr></thead>"
            f'<tbody>{"".join(rows)}</tbody></table></div>'
        )
    else:
        bench_table = ""

    note_html = f'<p class="cf-hero-note">{esc(note)}</p>' if note else ""

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ChargeFuzz Report — {verdict}</title>
<style>{DESIGN_CSS}</style></head>
<body>
<div class="cf-grid-bg" aria-hidden="true"></div>
<div class="cf-wrap">
  <header class="cf-topbar cf-rise">
    <div class="cf-wordmark">{mark_svg()}Charge<em>Fuzz</em></div>
    <div class="cf-topbar-meta">
      <span class="cf-pill cf-pill--violet">OCPP security lab</span>
      <span class="cf-pill cf-pill--na">Report v1.1.0</span>
    </div>
  </header>

  <section class="cf-hero">
    {volt_arc_svg()}
    <div>
      <span class="cf-eyebrow cf-rise">Verdict &middot; hardened target</span>
      <h1 class="cf-verdict {verdict_cls} cf-rise cf-d1">{verdict}</h1>
      <p class="cf-hero-lede cf-rise cf-d2">{lede}</p>
      {note_html}
    </div>
    <div class="cf-gauge-box cf-rise cf-d3">
      {score_gauge_svg(score, score_cap)}
      <p class="cf-gauge-why">{esc(score_why)}</p>
    </div>
  </section>

  <section class="cf-stats" aria-label="Run summary">{stats}</section>

  <section class="cf-section">
    <div class="cf-section-head">
      <div><span class="cf-eyebrow">01 &middot; What broke</span>
      <h2 class="cf-section-title">Findings, <em>proven</em></h2></div>
      <p class="cf-section-sub">Every finding ships its replayable message
      sequence. Expand a proof of concept and re-run it against the lab.</p>
    </div>
    {findings_html}
  </section>

  <section class="cf-section">
    <div class="cf-section-head">
      <div><span class="cf-eyebrow">02 &middot; SS 722 scorecard</span>
      <h2 class="cf-section-title">Controls, <em>checked</em></h2></div>
      <p class="cf-section-sub">Singapore SS 722 charging-security controls,
      scored from actual fuzz runs — plain language first, evidence attached.</p>
    </div>
    {controls_html}
  </section>

  <section class="cf-section">
    <div class="cf-section-head">
      <div><span class="cf-eyebrow">03 &middot; Strategy benchmark</span>
      <h2 class="cf-section-title">Fastest to <em>first bug</em></h2></div>
      <p class="cf-section-sub">Same budget, same seeds, every strategy.
      Fewer steps to the first finding means a sharper fuzzer.</p>
    </div>
    {bench_visual}
    {bench_table}
  </section>

  <footer class="cf-footer">
    <div><strong>Lab only.</strong> Local mock targets — never test live
    chargers or networks you do not own. This scorecard is a lab
    self-assessment, not an official SS 722 certification.</div>
    <div class="cf-micro">ChargeFuzz &middot; volt arc report<br>
    Self-contained &middot; renders offline</div>
  </footer>
</div>
</body></html>"""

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
                    "version": "1.1.0",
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
        "version": "1.1.0",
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
