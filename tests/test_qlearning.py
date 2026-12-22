import json
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from chargefuzz.qlearning import (
    ACTIONS, QLearningAgent, run_qlearning_campaign,
)
from chargefuzz.benchmark import (
    BENCHMARK_STRATEGIES, run_benchmark, render_markdown,
)


def test_agent_q_update_and_epsilon_decay():
    agent = QLearningAgent(actions=("a", "b"), epsilon=1.0, seed=0)
    state, nxt = ("idle", False, False), ("booted", False, False)
    agent.update(state, "a", 10.0, nxt)
    assert agent.q[(state, "a")] > 0
    assert agent.epsilon < 1.0
    for _ in range(5000):
        agent.update(state, "a", 0.0, nxt)
    assert agent.epsilon == agent.epsilon_min  # decay floors, never 0


def test_secure_clean_vulnerable_finds():
    for seed in range(3):
        sec = run_qlearning_campaign(secure=True, seed=seed, budget=200)
        assert sec["findings"] == [], (seed, sec["findings"])
        assert sec["first_bug_step"] is None
        vuln = run_qlearning_campaign(secure=False, seed=seed, budget=200)
        assert len(vuln["findings"]) >= 1
        assert vuln["first_bug_step"] is not None
        assert vuln["steps"] == 200
        json.dumps(vuln)  # result must stay JSON-serializable


def test_coverage_grows_and_agent_learns():
    r = run_qlearning_campaign(secure=False, seed=0, budget=200)
    curve = r["coverage_curve"]
    assert len(curve) == 20  # sampled every 10 steps
    assert curve == sorted(curve)  # cumulative coverage never shrinks
    assert curve[-1] > curve[0]  # exploration keeps finding transitions
    assert r["coverage_transitions"] == curve[-1]
    assert set(r["actions_covered"]) <= set(ACTIONS)
    assert r["q_table_size"] > len(ACTIONS)  # state-conditioned, not per-arm
    assert r["epsilon_final"] < 1.0


def test_deterministic_given_seed():
    a = run_qlearning_campaign(secure=False, seed=7, budget=200)
    b = run_qlearning_campaign(secure=False, seed=7, budget=200)
    assert [f["kind"] for f in a["findings"]] == [f["kind"] for f in b["findings"]]
    assert a["first_bug_step"] == b["first_bug_step"]
    assert a["coverage_transitions"] == b["coverage_transitions"]


def test_benchmark_stats_shape():
    rows = run_benchmark(seeds=(0, 1, 2), budget=60,
                         strategies=BENCHMARK_STRATEGIES)
    assert len(rows) == 2 * len(BENCHMARK_STRATEGIES) == 10
    for r in rows:
        for key in ("strategy", "secure", "runs", "total_findings",
                    "mean_findings", "sd_findings", "mean_first_bug_step",
                    "sd_first_bug_step", "runs_with_bug",
                    "mean_actions_covered", "sd_actions_covered",
                    "mean_coverage_transitions", "sd_coverage_transitions",
                    "mean_steps"):
            assert key in r, (key, r)
        assert r["runs"] == 3
        if r["secure"]:
            assert r["total_findings"] == 0
            assert r["mean_first_bug_step"] is None
    q_rows = [r for r in rows if r["strategy"] == "qlearning"]
    assert all(r["mean_coverage_transitions"] > 0 for r in q_rows)
    assert all(r["mean_coverage_transitions"] is None
               for r in rows if r["strategy"] != "qlearning")
    md = render_markdown(rows, budget=60)
    assert "qlearning" in md and "±" in md and "supersedes" in md
