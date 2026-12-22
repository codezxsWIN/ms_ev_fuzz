# chargefuzz/scorecard.py - SS 722 compliance scorecard (lab self-assessment, NOT official certification)
from typing import List, Dict, Any

CONTROLS = [
    {"id": "CF-01", "title": "Cross-station transaction protection", "plain": "Another charger must not stop your charging session"},
    {"id": "CF-02", "title": "Unknown transaction rejection", "plain": "Made-up session ids must be rejected"},
    {"id": "CF-03", "title": "Secure target clean run", "plain": "No findings against the hardened configuration"},
    {"id": "CF-04", "title": "Protocol coverage", "plain": "Tester exercised at least 5 OCPP actions"},
]

def build_scorecard(campaign_results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    secure_results = [r for r in campaign_results if r.get("secure")]
    has_secure = bool(secure_results)
    secure_findings = [f for r in secure_results for f in r.get("findings", [])]
    cross_station = any(f.get("kind") == "cross_station_stop" for f in secure_findings)
    unknown_tx = any(f.get("kind") == "unknown_tx_stop" for f in secure_findings)
    total_secure_findings = len(secure_findings)
    max_actions = max((len(r.get("actions_covered", [])) for r in campaign_results), default=0)

    scorecard = []
    for c in CONTROLS:
        cid = c["id"]
        if cid == "CF-01":
            if not has_secure:
                status, evidence = "NOT TESTED", "No secure configuration results"
            elif cross_station:
                status, evidence = "FAIL", "Found cross_station_stop finding in secure run"
            else:
                status, evidence = "PASS", "No cross_station_stop findings in secure runs"
        elif cid == "CF-02":
            if not has_secure:
                status, evidence = "NOT TESTED", "No secure configuration results"
            elif unknown_tx:
                status, evidence = "FAIL", "Found unknown_tx_stop finding in secure run"
            else:
                status, evidence = "PASS", "No unknown_tx_stop findings in secure runs"
        elif cid == "CF-03":
            if not has_secure:
                status, evidence = "NOT TESTED", "No secure configuration results"
            elif total_secure_findings == 0:
                status, evidence = "PASS", "Zero findings across all secure runs"
            else:
                status, evidence = "FAIL", f"{total_secure_findings} finding(s) in secure runs"
        elif cid == "CF-04":
            if max_actions >= 5:
                status, evidence = "PASS", f"Maximum actions covered in a run: {max_actions}"
            elif campaign_results:
                status, evidence = "FAIL", f"Maximum actions covered in a run: {max_actions} (<5)"
            else:
                status, evidence = "NOT TESTED", "No campaign results"
        else:
            status, evidence = "NOT TESTED", "Unknown control"
        scorecard.append({"id": cid, "title": c["title"], "plain": c["plain"], "status": status, "evidence": evidence})
    return scorecard

def render_scorecard(campaign_results: List[Dict[str, Any]]) -> str:
    sc = build_scorecard(campaign_results)
    lines = [
        "# SS 722 Cybersecurity Compliance Scorecard",
        "",
        "> **Disclaimer**: This is a lab self-assessment aid, NOT official certification.",
        "",
        "| ID | Control | Status | Evidence |",
        "|----|---------|--------|----------|",
    ]
    for c in sc:
        lines.append(f"| {c['id']} | {c['title']} | {c['status']} | {c['evidence']} |")
    lines.append("")
    lines.append("## Plain-language Summary")
    for c in sc:
        lines.append(f"### {c['id']}: {c['title']}")
        lines.append(f"**Requirement**: {c['plain']}")
        lines.append(f"**Result**: {c['status']}")
        lines.append(f"**Evidence**: {c['evidence']}")
        lines.append("")
    return "\n".join(lines)

def write_scorecard(path: str, campaign_results: List[Dict[str, Any]]) -> str:
    md = render_scorecard(campaign_results)
    with open(path, "w", encoding="utf-8") as f:
        f.write(md)
    return md

if __name__ == "__main__":
    clean = {"strategy": "secure", "secure": True, "findings": [], "actions_covered": ["a"]*5}
    dirty = {"strategy": "secure", "secure": True, "findings": [{"kind": "cross_station_stop"}], "actions_covered": ["a"]*5}
    md1 = render_scorecard([clean])
    md2 = render_scorecard([dirty])
    assert "PASS" in md1 and "CF-01" in md1
    assert "FAIL" in md2 and "CF-01" in md2
    assert "not official" in md1.lower()
    print("Self-test passed")
