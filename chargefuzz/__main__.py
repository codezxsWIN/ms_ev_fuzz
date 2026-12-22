"""ChargeFuzz CLI. Local lab targets only. Never point this at live chargers."""
import argparse, asyncio, json, sys
from .campaign import run_campaign, STRATEGIES
from .benchmark import write_benchmark, render_markdown, run_benchmark
from .scorecard import write_scorecard


def main(argv=None):
    p = argparse.ArgumentParser(prog="chargefuzz", description="OCPP security fuzzer (local lab only)")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("campaign"); c.add_argument("--strategy", choices=STRATEGIES, default="auth-binding")
    c.add_argument("--vulnerable", action="store_true"); c.add_argument("--seed", type=int, default=0)
    c.add_argument("--budget", type=int, default=200)
    b = sub.add_parser("benchmark"); b.add_argument("--budget", type=int, default=200)
    b.add_argument("--out", default="BENCHMARK.md")
    s = sub.add_parser("scorecard"); s.add_argument("--budget", type=int, default=200)
    s.add_argument("--out", default="SCORECARD.md")
    sv = sub.add_parser("serve"); sv.add_argument("--port", type=int, default=8765)
    sv.add_argument("--vulnerable", action="store_true")
    at = sub.add_parser("attack"); at.add_argument("--vulnerable", action="store_true")
    fz = sub.add_parser("fuzz-url"); fz.add_argument("url", help="localhost ws:// URL only")
    rp = sub.add_parser("report", help="HTML + SARIF + JSON report from a local lab run")
    rp.add_argument("--out", default="report-out", help="output directory")
    rp.add_argument("--budget", type=int, default=200)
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
    if a.cmd == "serve":
        from .transport import serve_csms
        from .mock_csms import MockCSMS
        async def _serve():
            server = await serve_csms("127.0.0.1", a.port, MockCSMS(secure=not a.vulnerable))
            print(f"mock CSMS ({'vulnerable' if a.vulnerable else 'secure'}) "
                  f"ws://127.0.0.1:{a.port}/<station-id>", flush=True)
            await server.wait_closed()
        asyncio.run(_serve()); return 0
    if a.cmd == "attack":
        from .attacks import run_attacks
        for r in run_attacks(secure=not a.vulnerable):
            print(f"{r['attack']:24s} {'SUCCEEDED' if r['succeeded'] else 'blocked'}")
        return 0
    if a.cmd == "report":
        from .report import write_report
        paths = write_report(a.out, budget=a.budget)
        for kind, path in paths.items():
            print(f"Wrote {path}")
        return 0
    if a.cmd == "fuzz-url":
        from .ws_attacks import run_ws_attacks
        for r in run_ws_attacks(a.url):
            print(f"{r['attack']:24s} {'SUCCEEDED' if r['succeeded'] else 'blocked'}  {r['detail'][:100]}")
        return 0


if __name__ == "__main__":
    sys.exit(main())
