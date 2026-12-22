"""ChargeFuzz CLI. Local lab targets only by default.

Exit codes (CI semantics, findings always win):
  0  clean / no findings (or a generator command — report, benchmark,
     scorecard, serve — completed successfully)
  1  findings: an attack succeeded (attack, fuzz-url) or a campaign found
     bugs. This includes --vulnerable demo runs: findings are findings,
     so a demo against the vulnerable mock exits 1. Gate CI on the secure
     target exiting 0.
  2  usage/runtime error: bad URL, permission gate refusal, connection
     refused, bad config. Message on stderr, no traceback.

--json may be given before or after the subcommand
(``chargefuzz --json attack`` and ``chargefuzz attack --json`` both work);
logs and warnings always go to stderr so stdout stays parseable.

Configuration precedence: CLI flags > CHARGEFUZZ_* env vars > config file
(--config / CHARGEFUZZ_CONFIG, TOML or JSON) > defaults
(timeout=5.0, retries=2, log_level=INFO). See chargefuzz/config.py.
"""
import argparse
import asyncio
import json
import logging
import sys

from .campaign import STRATEGIES, run_campaign
from .benchmark import render_markdown, write_benchmark
from .config import LOG_LEVELS, load_config
from .scorecard import write_scorecard
from .transport import ChargeFuzzError, assert_local_url, is_local_url

logger = logging.getLogger("chargefuzz.cli")

PERMISSION_BANNER = """\
========================================================================
WARNING: --i-have-written-permission given for a NON-LOCAL target:
  {url}
You are asserting you own this system or have written authorization to
security-test it. Testing systems without authorization may be illegal.
Proceeding...
========================================================================"""


def setup_logging(level):
    """Structured logs to stderr: ``<timestamp> <LEVEL> <name>: <msg>``."""
    logging.basicConfig(
        level=getattr(logging, level),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
        stream=sys.stderr,
        force=True,
    )


def _add_common(parser, suppress_defaults=False):
    """Flags accepted both globally and per-subcommand."""
    d = argparse.SUPPRESS if suppress_defaults else None
    parser.add_argument("--json", action="store_true", default=d if suppress_defaults else False,
                        help="machine-readable JSON on stdout (logs stay on stderr)")
    parser.add_argument("--verbose", "-v", action="store_true",
                        default=d if suppress_defaults else False,
                        help="DEBUG logging (overrides --log-level)")
    parser.add_argument("--log-level", choices=LOG_LEVELS, default=d,
                        help="log level (default INFO, or config/env)")
    parser.add_argument("--config", default=d, metavar="PATH",
                        help="TOML/JSON config file (or CHARGEFUZZ_CONFIG)")
    parser.add_argument("--timeout", type=float, default=d, metavar="SECONDS",
                        help="connect/call timeout (default 5.0, or config/env)")
    parser.add_argument("--retries", type=int, default=d, metavar="N",
                        help="connect retries after first attempt (default 2)")


def build_parser():
    p = argparse.ArgumentParser(
        prog="chargefuzz",
        description="OCPP security fuzzer (local lab only by default)",
        epilog="Exit codes: 0 clean/no findings, 1 findings (including "
               "--vulnerable demos), 2 usage/runtime error. --json works "
               "before or after the subcommand.")
    _add_common(p)
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, **kw):
        sp = sub.add_parser(name, **kw)
        _add_common(sp, suppress_defaults=True)
        return sp

    c = add("campaign", help="run a fuzzing campaign against the local mock")
    c.add_argument("--strategy", choices=STRATEGIES, default="auth-binding")
    c.add_argument("--vulnerable", action="store_true")
    c.add_argument("--seed", type=int, default=0)
    c.add_argument("--budget", type=int, default=200)

    b = add("benchmark", help="benchmark strategies, write BENCHMARK.md")
    b.add_argument("--budget", type=int, default=200)
    b.add_argument("--out", default="BENCHMARK.md")

    s = add("scorecard", help="write SCORECARD.md")
    s.add_argument("--budget", type=int, default=200)
    s.add_argument("--out", default="SCORECARD.md")

    sv = add("serve", help="serve the mock CSMS on localhost")
    sv.add_argument("--port", type=int, default=8765)
    sv.add_argument("--vulnerable", action="store_true")

    at = add("attack", help="run the attack suite against the local mock")
    at.add_argument("--vulnerable", action="store_true")

    fz = add("fuzz-url", help="run the attack suite over WebSocket against a URL "
                              "(localhost unless --i-have-written-permission)")
    fz.add_argument("url", help="ws:// URL (localhost by default)")
    fz.add_argument("--i-have-written-permission", action="store_true",
                    help="allow a NON-LOCAL target you own or are authorized "
                         "in writing to test (prints a loud warning)")

    rp = add("report", help="HTML + SARIF + JSON report from a local lab run")
    rp.add_argument("--out", default="report-out", help="output directory")
    rp.add_argument("--budget", type=int, default=200)

    ui = add("ui", help="serve the live dashboard on localhost")
    ui.add_argument("--port", type=int, default=8766)
    ui.add_argument("--host", default="127.0.0.1",
                    help="bind host (loopback only)")
    return p


def _check_budget(a):
    if getattr(a, "budget", 1) <= 0:
        raise ValueError(f"--budget must be > 0, got {a.budget}")


def _dispatch(a, cfg):
    _check_budget(a)
    logger.info("command=%s timeout=%s retries=%s log_level=%s",
                a.cmd, cfg.timeout, cfg.retries, cfg.log_level)

    if a.cmd == "campaign":
        r = run_campaign(a.strategy, secure=not a.vulnerable,
                         seed=a.seed, budget=a.budget)
        print(json.dumps(r, indent=2))  # campaign output is always JSON
        findings = len(r.get("findings") or [])
        logger.info("campaign strategy=%s vulnerable=%s findings=%d",
                    a.strategy, a.vulnerable, findings)
        return 1 if findings else 0

    if a.cmd == "benchmark":
        rows = write_benchmark(a.out, budget=a.budget)
        if a.json:
            print(json.dumps({"command": "benchmark", "out": a.out,
                              "budget": a.budget, "rows": rows}, indent=2))
        else:
            print(render_markdown(rows, budget=a.budget))
            print(f"Wrote {a.out}")
        return 0

    if a.cmd == "scorecard":
        results = [run_campaign(st, secure=sec, seed=0, budget=a.budget)
                   for st in STRATEGIES for sec in (True, False)]
        text = write_scorecard(a.out, results)
        if a.json:
            print(json.dumps({"command": "scorecard", "out": a.out,
                              "results": results}, indent=2))
        else:
            print(text)
            print(f"Wrote {a.out}")
        return 0

    if a.cmd == "serve":
        if not (0 <= a.port <= 65535):
            raise ValueError(f"--port must be 0-65535, got {a.port}")
        from .mock_csms import MockCSMS
        from .transport import serve_csms

        async def _serve():
            server = await serve_csms("127.0.0.1", a.port,
                                      MockCSMS(secure=not a.vulnerable))
            url = f"ws://127.0.0.1:{a.port}/<station-id>"
            if a.json:
                print(json.dumps({"command": "serve", "url": url,
                                  "vulnerable": a.vulnerable}), flush=True)
            else:
                print(f"mock CSMS ({'vulnerable' if a.vulnerable else 'secure'}) {url}",
                      flush=True)
            logger.info("serving mock CSMS vulnerable=%s url=%s",
                        a.vulnerable, url)
            await server.wait_closed()

        try:
            asyncio.run(_serve())
        except KeyboardInterrupt:
            logger.info("serve stopped by user")
        return 0

    if a.cmd == "attack":
        from .attacks import run_attacks
        results = run_attacks(secure=not a.vulnerable)
        findings = sum(1 for r in results if r["succeeded"])
        for r in results:
            logger.info("attack %-24s %s", r["attack"],
                        "SUCCEEDED" if r["succeeded"] else "blocked")
        if a.json:
            print(json.dumps({"command": "attack", "vulnerable": a.vulnerable,
                              "findings": findings, "results": results},
                             indent=2))
        else:
            for r in results:
                print(f"{r['attack']:24s} "
                      f"{'SUCCEEDED' if r['succeeded'] else 'blocked'}")
        return 1 if findings else 0

    if a.cmd == "report":
        from .report import write_report
        paths = write_report(a.out, budget=a.budget)
        if a.json:
            print(json.dumps({"command": "report", "paths": paths}, indent=2))
        else:
            for path in paths.values():
                print(f"Wrote {path}")
        # Report generation is not a scan verdict (it demos vulnerable
        # findings by design); success = 0. See module docstring.
        return 0

    if a.cmd == "ui":
        if not (0 <= a.port <= 65535):
            raise ValueError(f"--port must be 0-65535, got {a.port}")
        from .ui import serve_ui
        try:
            serve_ui(host=a.host, port=a.port)
        except KeyboardInterrupt:
            logger.info("ui stopped by user")
        return 0

    if a.cmd == "fuzz-url":
        allow_remote = bool(a.i_have_written_permission)
        # Permission gate first: raises (exit 2) before any connection.
        assert_local_url(a.url, allow_remote=allow_remote)
        if allow_remote and not is_local_url(a.url):
            print(PERMISSION_BANNER.format(url=a.url), file=sys.stderr)
            logger.warning("remote target authorized by flag: %s", a.url)
        from .ws_attacks import run_ws_attacks
        results = run_ws_attacks(a.url, allow_remote=allow_remote,
                                 timeout=cfg.timeout, retries=cfg.retries)
        findings = sum(1 for r in results if r["succeeded"])
        if a.json:
            print(json.dumps({"command": "fuzz-url", "url": a.url,
                              "findings": findings, "results": results},
                             indent=2))
        else:
            for r in results:
                print(f"{r['attack']:24s} "
                      f"{'SUCCEEDED' if r['succeeded'] else 'blocked'}  "
                      f"{r['detail'][:100]}")
        return 1 if findings else 0

    raise ValueError(f"unknown command: {a.cmd}")  # pragma: no cover


def main(argv=None):
    """CLI entry point. Returns the exit code (see module docstring)."""
    a = build_parser().parse_args(argv)  # argparse usage errors exit 2
    try:
        cfg = load_config(a.config)
        # CLI flags override env/file/defaults.
        if a.timeout is not None:
            cfg.timeout = a.timeout
            cfg.__post_init__()  # re-validate
        if a.retries is not None:
            cfg.retries = a.retries
            cfg.__post_init__()
        if a.log_level is not None:
            cfg.log_level = a.log_level
        if a.verbose:
            cfg.log_level = "DEBUG"
        setup_logging(cfg.log_level)
        return _dispatch(a, cfg)
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 2
    except (ChargeFuzzError, ValueError, OSError, TimeoutError) as exc:
        # Expected errors: clean message, no traceback, exit 2.
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
