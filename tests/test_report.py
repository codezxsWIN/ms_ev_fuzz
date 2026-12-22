import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from chargefuzz.report import (
    normalize_findings, render_html, to_sarif, to_json, write_report,
)
from chargefuzz.__main__ import main

FINDINGS = [
    {"kind": "cross_station_stop", "step": 3, "detail": "B stopped A's tx",
     "sequence": [["STATION-A", [2, "1", "StartTransaction", {"connectorId": 1}]],
                  ["STATION-B", [2, "2", "StopTransaction", {"transactionId": 1001}]]]},
    {"attack": "replay_stop", "secure": False, "succeeded": True,
     "detail": "stop replayed", "sequence": [["STATION-A", [2, "3", "StopTransaction", {}]]]},
    {"attack": "double_start", "secure": True, "succeeded": False,
     "detail": "blocked", "sequence": []},
]
BENCHMARK = [
    {"strategy": "auth-binding", "secure": False, "runs": 3, "total_findings": 15,
     "mean_first_bug_step": 3.0, "mean_actions_covered": 3.0, "mean_steps": 15.0},
    {"strategy": "random", "secure": False, "runs": 3, "total_findings": 15,
     "mean_first_bug_step": 6.6, "mean_actions_covered": 5.8, "mean_steps": 37.4},
    {"strategy": "random", "secure": True, "runs": 3, "total_findings": 0,
     "mean_first_bug_step": None, "mean_actions_covered": 6.0, "mean_steps": 200.0},
]
CONTROLS = [{"id": "CF-01", "title": "Cross-station transaction protection",
             "plain": "Another charger must not stop your session",
             "status": "PASS", "evidence": "No findings in secure runs"}]
DATA = {"findings": FINDINGS, "benchmark": BENCHMARK, "controls": CONTROLS,
        "summary": {"total_findings": 2, "attacks_succeeded_vulnerable": 9,
                    "attacks_succeeded_secure": 0, "attacks_total": 9,
                    "high": 1, "medium": 1, "low": 0,
                    "generated_note": "Local lab mock targets only."}}


def test_normalize_filters_blocked_attacks():
    out = normalize_findings(FINDINGS)
    assert [f["kind"] for f in out] == ["cross_station_stop", "replay_stop"]
    assert out[0]["severity"] == "high" and out[0]["id"] == "CF-FINDING-001"


def test_html_has_chart_findings_controls():
    html = render_html(DATA)
    assert "<svg" in html and html.count("<rect") >= 2  # one bar per vulnerable row
    assert "auth-binding" in html and "Cross Station Stop" in html
    assert "StopTransaction" in html  # PoC sequence pretty JSON
    assert "CF-01" in html and "PASS" in html
    # self-contained: no external fetches (svg xmlns namespace URI is fine)
    assert 'src="http' not in html and 'href="http' not in html and "@import" not in html
    assert "<script" not in html


def test_html_escapes_detail():
    data = dict(DATA, findings=[{"kind": "x", "detail": "<script>alert(1)</script>",
                                 "sequence": []}])
    assert "<script>alert" not in render_html(data)


def test_sarif_structure():
    sarif = to_sarif(FINDINGS)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "ChargeFuzz"
    rules = run["tool"]["driver"]["rules"]
    assert {r["id"] for r in rules} == {"cross_station_stop", "replay_stop"}
    results = run["results"]
    assert len(results) == 2
    assert results[0]["ruleId"] == "cross_station_stop"
    assert results[0]["level"] == "error"  # high severity
    assert results[0]["properties"]["sequence"]


def test_json_round_trip():
    parsed = json.loads(to_json(FINDINGS, BENCHMARK, CONTROLS))
    assert parsed["tool"] == "ChargeFuzz"
    assert [f["kind"] for f in parsed["findings"]] == ["cross_station_stop", "replay_stop"]
    assert parsed["benchmark"] == BENCHMARK
    assert parsed["controls"] == CONTROLS


def test_write_report_and_cli_smoke(tmp_path):
    paths = write_report(str(tmp_path / "out"), data=DATA)
    for p in paths.values():
        assert os.path.isfile(p)
    assert json.loads(open(paths["sarif"]).read())["version"] == "2.1.0"

    cli_out = tmp_path / "cli"
    assert main(["report", "--out", str(cli_out), "--budget", "30"]) == 0
    for name in ("report.html", "findings.sarif", "findings.json"):
        assert (cli_out / name).is_file()
    html = (cli_out / "report.html").read_text()
    assert "<svg" in html and "Cross Station Stop" in html
    findings = json.loads((cli_out / "findings.json").read_text())["findings"]
    assert findings and all(f["sequence"] is not None for f in findings)
