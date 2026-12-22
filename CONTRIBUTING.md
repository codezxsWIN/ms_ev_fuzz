# Contributing to ChargeFuzz

Thanks for helping. ChargeFuzz is a security tester for EV-charger software
(OCPP), so the safety rules come first.

## Ground rules

- **Local lab targets only.** Never point ChargeFuzz at live chargers,
  third-party charging networks, or anything you do not own and control.
  The CLI enforces localhost for `fuzz-url`; do not weaken that guard.
- Found a real bug in real software? Follow [SECURITY.md](SECURITY.md)
  (responsible disclosure) instead of opening a public issue with a PoC.
- Keep the core dependency-free: `chargefuzz/` uses the standard library,
  except `transport.py`/`ws_attacks.py` which need `websockets`. Lab-only
  extras (e.g. the `ocpp` library in `lab/real_csms.py`) stay in `lab/`.

## Dev setup

```bash
python -m venv .venv
.venv/bin/pip install -e . pytest websockets   # Windows: .venv\Scripts\pip
.venv/bin/python -m pytest -q
```

Python 3.10+. CI runs the same suite on Python 3.12 for every push/PR.

## Making changes

1. Add or update tests in `tests/` for anything you change — especially
   new attacks (must be blocked by the secure mock and succeed against
   the vulnerable mock, or the test must explain why not) and new
   strategies (must produce 0 findings on the secure target).
2. Every finding must carry a replayable `sequence` of
   `[station_id, ocpp_message]` pairs. A finding without a PoC is a bug
   in ChargeFuzz, not a finding.
3. Keep benchmark claims honest: if a strategy is slower, say so in
   BENCHMARK.md rather than tuning the benchmark until it wins.
4. Run the full suite before opening a PR: `.venv/bin/python -m pytest -q`.

## Good first contributions

- New named attacks in `chargefuzz/attacks.py` (OCPP 1.6J first).
- OCPP 2.0.1 message builders + security-profile downgrade tests.
- Docker lab targets (SteVe / CitrineOS / EVerest) — see `lab/LAB.md`.
- Report/export formats in `chargefuzz/report.py`.

## License

MIT — contributions are accepted under the same license.
