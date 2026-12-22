import sys, os, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from chargefuzz.campaign import run_campaign, replay, STRATEGIES
from chargefuzz.benchmark import run_benchmark, render_markdown
from chargefuzz.scorecard import build_scorecard, render_scorecard
from chargefuzz import messages

def test_messages_fixed():
    b = messages.boot_notification("CB1")[3]
    assert b["chargePointVendor"] and b["chargePointModel"]
    assert isinstance(messages.stop_transaction("1001", 5)[3]["transactionId"], int)

def test_secure_clean_all_strategies():
    for st in STRATEGIES:
        r = run_campaign(st, secure=True, seed=1, budget=200)
        assert r["findings"] == [], (st, r["findings"])
        assert r["steps"] <= 200
        json.dumps(r)

def test_vulnerable_found_and_replays():
    r = run_campaign("auth-binding", secure=False, seed=0, budget=50)
    assert r["findings"] and r["first_bug_step"] == 3
    assert replay(r["findings"][0], secure=False)
    assert not replay(r["findings"][0], secure=True)

def test_unknown_strategy():
    try:
        run_campaign("nope"); assert False
    except ValueError:
        pass

def test_benchmark_rows():
    rows = run_benchmark(seeds=(0, 1), budget=60)
    assert len(rows) == 10
    assert all(r["total_findings"] == 0 for r in rows if r["secure"])
    assert "auth-binding" in render_markdown(rows)

def test_scorecard_logic():
    clean = [{"strategy": "random", "secure": True, "findings": [], "actions_covered": ["a"]*6}]
    bad = [{"strategy": "auth-binding", "secure": True,
            "findings": [{"kind": "cross_station_stop"}], "actions_covered": []}]
    assert {c["id"]: c["status"] for c in build_scorecard(clean)}["CF-01"] == "PASS"
    assert {c["id"]: c["status"] for c in build_scorecard(bad)}["CF-01"] == "FAIL"
    assert "not official" in render_scorecard(clean).lower()
