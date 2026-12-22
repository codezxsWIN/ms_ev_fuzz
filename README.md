# ChargeFuzz

**Plain version:** EV chargers talk to a central server using a language called OCPP. If that conversation can be faked, one charger can pretend to be another, stop someone else's charging session, or mess with billing. ChargeFuzz automatically tries those tricks against charger software running safely in a local lab, and reports which ones wrongly succeed — with a reproducible proof sequence for every finding.

## Safety first

- **Local lab targets only.** Never test live chargers or third-party charging networks without written permission.
- The included mock server has a deliberately vulnerable mode for benchmarking. It is not a real charger.
- Found a real bug in real software? Use responsible disclosure.

## Quick start

No dependencies. Python 3.10+.

```bash
python -m chargefuzz campaign --strategy auth-binding --vulnerable
python -m chargefuzz benchmark
python -m chargefuzz scorecard
python -m pytest tests/   # or run the test functions directly
```

## How it works

| Module | What it does |
|---|---|
| `chargefuzz/messages.py` | OCPP 1.6J message builders (Boot, Authorize, Start/StopTransaction, MeterValues, Heartbeat) |
| `chargefuzz/mock_csms.py` | Local mock central system, secure and deliberately vulnerable modes |
| `chargefuzz/mutations.py` | Payload and sequence mutations (drop field, wrong type, negative numbers, replay, reorder) |
| `chargefuzz/oracle.py` | Invariant checks: auth binding, meter monotonicity, session displacement, schema |
| `chargefuzz/campaign.py` | Campaign runner: `random`, `mutation`, and targeted `auth-binding` strategies; findings carry replayable sequences |
| `chargefuzz/benchmark.py` | Compares strategies over fixed seeds and budgets |
| `chargefuzz/scorecard.py` | SS 722-flavoured plain-language compliance scorecard (lab self-assessment, not official certification) |

The targeted strategy exists because the repeated real-world failure pattern is **authorization binding**: a server accepting a StopTransaction from a station that does not own the transaction. Singapore's SS 722 (effective 1 April 2026) added cybersecurity requirements for charging station management systems, which is what the scorecard maps to.

## Benchmark (real run, budget 200, 5 seeds)

See [BENCHMARK.md](BENCHMARK.md). Headline: against the vulnerable mock, auth-binding finds the bug in **3 steps every run**; random needs ~38 steps on average and mutation ~56 — targeted authorization tests beat blind fuzzing for this bug class. Against the secure mock, all strategies find **0** — no false positives.

## Roadmap

- Real lab targets in Docker: SteVe, CitrineOS, EVerest, MicroOcpp
- AI-guided stateful sequence generation vs the baselines above, measured honestly
- OCPP 2.0.1 security-profile downgrade tests
- WebSocket transport for lab servers

## How this was built

Built by free-tier worker models (Qwen via Groq, Gemini Flash-Lite, Nemotron via OpenRouter free) under human/AI oversight: every module was briefed, reviewed, tested, and sent back or fixed when wrong. Total model spend: **$0**. See BUILD_LOG.md and COST_GUARD.md.

## License

MIT — see LICENSE.
