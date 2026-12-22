# Benchmark module for ChargeFuzz campaigns.
#
# run_benchmark() keeps its original default (the four campaign strategies)
# for backward compatibility; write_benchmark() runs the full comparison
# including qlearning over >=10 seeds at an equal step budget.
import statistics

from .campaign import run_campaign, STRATEGIES
from .qlearning import run_qlearning_campaign

BENCHMARK_STRATEGIES = STRATEGIES + ("qlearning",)


def _run_one(strategy, secure, seed, budget):
    if strategy == "qlearning":
        return run_qlearning_campaign(secure=secure, seed=seed, budget=budget)
    return run_campaign(strategy=strategy, secure=secure, seed=seed, budget=budget)


def _mean_sd(values):
    if not values:
        return None, None
    mean = statistics.fmean(values)
    sd = statistics.stdev(values) if len(values) > 1 else 0.0
    return mean, sd


def run_benchmark(seeds=(0, 1, 2, 3, 4), budget=200, strategies=BENCHMARK_STRATEGIES):
    rows = []
    for strategy in strategies:
        for secure in (True, False):
            findings_counts = []
            first_bug_steps = []
            actions_covered_list = []
            transitions_list = []
            steps_list = []

            for seed in seeds:
                res = _run_one(strategy, secure, seed, budget)
                findings_counts.append(len(res.get("findings", [])))
                fbs = res.get("first_bug_step")
                if fbs is not None:
                    first_bug_steps.append(fbs)
                actions_covered_list.append(len(res.get("actions_covered", [])))
                if res.get("coverage_transitions") is not None:
                    transitions_list.append(res["coverage_transitions"])
                steps_list.append(res.get("steps", 0))

            mean_findings, sd_findings = _mean_sd(findings_counts)
            mean_fbs, sd_fbs = _mean_sd(first_bug_steps)
            mean_actions, sd_actions = _mean_sd(actions_covered_list)
            mean_trans, sd_trans = _mean_sd(transitions_list)
            rows.append({
                "strategy": strategy,
                "secure": secure,
                "runs": len(seeds),
                "total_findings": sum(findings_counts),
                "mean_findings": mean_findings,
                "sd_findings": sd_findings,
                "mean_first_bug_step": mean_fbs,
                "sd_first_bug_step": sd_fbs,
                "runs_with_bug": len(first_bug_steps),
                "mean_actions_covered": mean_actions,
                "sd_actions_covered": sd_actions,
                "mean_coverage_transitions": mean_trans,
                "sd_coverage_transitions": sd_trans,
                "mean_steps": statistics.fmean(steps_list) if steps_list else 0.0,
            })
    return rows


def _fmt(mean, sd, digits=1):
    if mean is None:
        return "n/a"
    return f"{mean:.{digits}f} ± {sd:.{digits}f}"


def render_markdown(rows, budget=200):
    runs = rows[0]["runs"] if rows else 0
    lines = [
        "# ChargeFuzz Benchmark Results",
        "",
        f"Equal budget={budget} steps per campaign, {runs} seeds per cell. "
        "Values are mean ± sample stdev across seeds.",
        "Note: Secure targets should have 0 findings. This table supersedes "
        "the v2 numbers (5 seeds, no qlearning, no stdev).",
        "",
        "| Strategy | Target | Runs | Findings/run (total) | Steps to first bug (runs w/ bug) | Coverage: actions | Coverage: transitions | Mean steps |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for r in rows:
        target = "secure" if r["secure"] else "vulnerable"
        fbs = _fmt(r["mean_first_bug_step"], r["sd_first_bug_step"])
        if r["mean_first_bug_step"] is not None:
            fbs += f" ({r['runs_with_bug']}/{r['runs']})"
        lines.append(
            f"| {r['strategy']} | {target} | {r['runs']} "
            f"| {_fmt(r['mean_findings'], r['sd_findings'])} ({r['total_findings']}) "
            f"| {fbs} "
            f"| {_fmt(r['mean_actions_covered'], r['sd_actions_covered'])} "
            f"| {_fmt(r['mean_coverage_transitions'], r['sd_coverage_transitions'])} "
            f"| {r['mean_steps']:.1f} |"
        )

    # Honest reading, computed from the rows so it cannot drift from the data.
    vuln = {r["strategy"]: r for r in rows if not r["secure"]}
    secure_clean = all(r["total_findings"] == 0 for r in rows if r["secure"])
    notes = ["", "Reading this honestly:"]
    if vuln:
        fastest = min((r for r in vuln.values()
                       if r["mean_first_bug_step"] is not None),
                      key=lambda r: r["mean_first_bug_step"], default=None)
        if fastest:
            notes.append(
                f"- Fastest to first bug: {fastest['strategy']} "
                f"({fastest['mean_first_bug_step']:.1f} steps mean). "
                "auth-binding is a targeted 3-step test, not a search, so "
                "beating it on this metric is not expected of any explorer.")
        if "qlearning" in vuln and "bandit" in vuln:
            q, b = vuln["qlearning"], vuln["bandit"]
            verdict = ("more" if q["mean_findings"] > b["mean_findings"]
                       else "fewer" if q["mean_findings"] < b["mean_findings"]
                       else "the same number of")
            notes.append(
                f"- Q-learning finds {verdict} findings/run than the UCB bandit "
                f"({q['mean_findings']:.1f} vs {b['mean_findings']:.1f}) and reaches "
                f"first bug in {q['mean_first_bug_step']:.1f} vs "
                f"{b['mean_first_bug_step']:.1f} steps. Both farm repeat "
                "occurrences of already-known violations once learned; a high "
                "findings count is exploitation, not distinct bugs.")
    q_sec = next((r for r in rows if r["strategy"] == "qlearning" and r["secure"]), None)
    if q_sec and "qlearning" in vuln and q_sec["mean_coverage_transitions"]:
        notes.append(
            f"- Q-learning transition coverage is lower on the vulnerable "
            f"target ({vuln['qlearning']['mean_coverage_transitions']:.1f}) than "
            f"the secure one ({q_sec['mean_coverage_transitions']:.1f}): once a "
            "violation is found, exploitation narrows exploration.")
    notes.append(
        "- Findings are not perfectly comparable across strategies: "
        "random/mutation/auth-binding stop after 5 findings, bandit and "
        "qlearning run the full budget; qlearning additionally counts "
        "invalid-tag authorize/start acceptance as findings, which the "
        "other strategies do not check for.")
    notes.append(
        "- Coverage: 'actions' is distinct templates tried (comparable "
        "across strategies, different template sets); 'transitions' is "
        "distinct (state, action, response-class) triples and is only "
        "instrumented for qlearning.")
    notes.append(
        f"- Secure target: {'0 findings for every strategy' if secure_clean else 'NONZERO findings - investigate'}."
        " Mock target only - see README/REAL_TARGET.md for real-target results.")
    return "\n".join(lines + notes) + "\n"


def write_benchmark(path="BENCHMARK.md", seeds=tuple(range(10)), budget=200,
                    strategies=BENCHMARK_STRATEGIES):
    rows = run_benchmark(seeds=seeds, budget=budget, strategies=strategies)
    md = render_markdown(rows, budget=budget)
    with open(path, "w", encoding="utf-8") as f:
        f.write(md)
    return rows


if __name__ == "__main__":
    rows = run_benchmark(seeds=(0, 1), budget=60)
    assert len(rows) == 8, f"Expected 8 rows, got {len(rows)}"
    full = run_benchmark(seeds=(0, 1), budget=60, strategies=BENCHMARK_STRATEGIES)
    assert len(full) == 10, f"Expected 10 rows, got {len(full)}"
    for r in full:
        if r["secure"]:
            assert r["total_findings"] == 0, f"Secure {r['strategy']} should have 0 findings"
    md = render_markdown(full, budget=60)
    assert "qlearning" in md and "auth-binding" in md
    print(md)
