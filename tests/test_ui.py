"""Live-dashboard tests: real server on an ephemeral localhost port."""
import json
import os
import re
import sys
import threading
import urllib.error
import urllib.request

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from chargefuzz.ui import make_server  # noqa: E402


@pytest.fixture(scope="module")
def base_url():
    server = make_server(host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def _request(base_url, path, payload=None):
    data = None if payload is None else json.dumps(payload).encode()
    req = urllib.request.Request(
        base_url + path, data=data,
        headers={"Content-Type": "application/json"},
        method="GET" if payload is None else "POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, resp.headers, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read().decode()


def _get_json(base_url, path):
    status, headers, body = _request(base_url, path)
    return status, headers, json.loads(body)


def _post_json(base_url, path, payload):
    status, headers, body = _request(base_url, path, payload)
    return status, headers, json.loads(body)


def test_dashboard_page_is_self_contained(base_url):
    status, headers, body = _request(base_url, "/")
    assert status == 200
    assert headers.get_content_type() == "text/html"
    assert "no-cache" in headers["Cache-Control"]
    assert "ChargeFuzz" in body
    # Offline guarantee: no external src/href, no CDN/fonts/URLs at all.
    assert not re.search(r'(?:src|href)\s*=\s*["\']https?://', body)
    assert "http://" not in body and "https://" not in body
    # The interactive pieces are on the page.
    for marker in ('role="switch"', "Run attacks", "auth-binding",
                   "aria-live", "SS 722"):
        assert marker in body


def test_health_and_strategies(base_url):
    status, headers, data = _get_json(base_url, "/api/health")
    assert status == 200
    assert headers.get_content_type() == "application/json"
    assert data["ok"] is True and data["version"]

    status, _, strategies = _get_json(base_url, "/api/strategies")
    assert status == 200
    assert strategies == ["random", "mutation", "auth-binding", "bandit"]


def test_attacks_secure_blocked_vulnerable_succeed(base_url):
    status, _, data = _post_json(base_url, "/api/attacks", {"secure": True})
    assert status == 200
    assert data["secure"] is True and data["findings"] == 0
    assert len(data["results"]) == 9
    assert all(set(r) == {"attack", "succeeded", "detail"}
               for r in data["results"])
    assert not any(r["succeeded"] for r in data["results"])

    status, _, data = _post_json(base_url, "/api/attacks", {"secure": False})
    assert status == 200
    assert data["secure"] is False and data["findings"] == 9
    assert all(r["succeeded"] for r in data["results"])


def test_campaign_findings_and_validation(base_url):
    status, _, data = _post_json(base_url, "/api/campaign", {
        "strategy": "auth-binding", "secure": False, "seed": 0, "budget": 50})
    assert status == 200
    assert data["findings_total"] > 0
    assert len(data["findings"]) == min(50, data["findings_total"])
    assert data["findings"][0]["kind"] == "cross_station_stop"

    status, _, data = _post_json(base_url, "/api/campaign", {
        "strategy": "nope", "secure": False, "seed": 0, "budget": 50})
    assert status == 400 and "error" in data

    for bad_budget in (0, 2001, "lots"):
        status, _, data = _post_json(base_url, "/api/campaign", {
            "strategy": "random", "budget": bad_budget})
        assert status == 400 and "error" in data


def test_benchmark_rows(base_url):
    status, _, data = _post_json(base_url, "/api/benchmark", {"budget": 30})
    assert status == 200
    assert data["budget"] == 30
    rows = data["rows"]
    assert len(rows) == 10  # 5 strategies x secure/vulnerable
    assert {r["strategy"] for r in rows} == {
        "random", "mutation", "auth-binding", "bandit", "qlearning"}
    secure_rows = [r for r in rows if r["secure"]]
    assert all(r["total_findings"] == 0 for r in secure_rows)


def test_scorecard_controls(base_url):
    status, _, data = _get_json(base_url, "/api/scorecard")
    assert status == 200
    controls = data["controls"]
    assert [c["id"] for c in controls] == ["CF-01", "CF-02", "CF-03", "CF-04"]
    assert all(c["status"] in {"PASS", "FAIL", "NOT TESTED"}
               for c in controls)
    assert all(c["title"] and c["evidence"] for c in controls)


def test_errors_are_json_without_tracebacks(base_url):
    status, headers, data = _get_json(base_url, "/api/nope")
    assert status == 404 and "error" in data
    assert headers.get_content_type() == "application/json"

    req = urllib.request.Request(
        base_url + "/api/attacks", data=b"{not json",
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        urllib.request.urlopen(req, timeout=15)
        raise AssertionError("expected HTTP 400")
    except urllib.error.HTTPError as exc:
        assert exc.code == 400
        body = exc.read().decode()
        assert "error" in json.loads(body)
        assert "Traceback" not in body


def test_non_loopback_host_refused():
    for host in ("0.0.0.0", "192.168.1.10", "example.com"):
        with pytest.raises(ValueError):
            make_server(host=host, port=0)
