"""ChargeFuzz CLI: python -m chargefuzz campaign|benchmark|scorecard
Local lab targets only. Never point this at live chargers."""
import argparse, json, sys
from .campaign import run_campaign, STRATEGIES
from .benchmark import write_benchmark, render_markdown, run_benchmark
from .scorecard import write_scorecard

def main(argv=None):
    p = argparse.ArgumentParser(prog="chargefuzz", description="OCPP security fuzzer (local lab only)")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("campaign"); c.add_argument("--strategy", choices=STRATEGIES, default="auth-binding")
    c.add_argument("--vulnerable", action="store_true", help="test the deliberately vulnerable mock")
    c.add_argument("--seed", type=int, default=0); c.add_argument("--budget", type=int, default=200)
    b = sub.add_parser("benchmark"); b.add_argument("--budget", type=int, default=200)
    b.add_argument("--out", default="BENCHMARK.md")
    s = sub.add_parser("scorecard"); s.add_argument("--budget", type=int, default=200)
    s.add_argument("--out", default="SCORECARD.md")
    a = p.parse_args(argv)
    if a.cmd == "campaign":
        r = run_campaign(a.strategy, secure=not a.vulnerable, seed=a.seed, budget=a.budget)
        print(json.dumps(r, indent=2))
        return 1 if (r["findings"] and not a.vulnerable) else 0
    if a.cmd == "benchmark":
        rows = write_benchmark(a.out, budget=a.budget)
        print(render_markdown(rows, budget=a.budget)); print(f"Wrote {a.out}")
        return 0
    if a.cmd == "scorecard":
        results = [run_campaign(st, secure=sec, seed=0, budget=a.budget)
                   for st in STRATEGIES for sec in (True, False)]
        print(write_scorecard(a.out, results)); print(f"Wrote {a.out}")
        return 0

if __name__ == "__main__":
    sys.exit(main())
