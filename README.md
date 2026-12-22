# ChargeFuzz

**Plain version:** EV chargers talk to a central server using a language called OCPP. If that conversation can be faked, one charger can pretend to be another, stop someone else's charging session, or mess with billing. ChargeFuzz automatically tries those tricks against charger software running safely in a local lab, and reports which ones wrongly succeed — with a reproducible proof sequence for every finding.

## Safety first

- **Local lab targets only.** Never test live chargers or third-party charging networks without written permission.
- The included mock server has a deliberately vulnerable mode for benchmarking. It is not a real charger.
- Found a real bug in real software? Use responsible disclosure.

## Quick start

Python 3.10+. Core fuzzer has no dependencies; WebSocket transport needs `websockets`
(`pip install websockets`; the real-target lab also uses `ocpp`).

```bash
python -m chargefuzz attack                 # 9-attack suite vs secure mock: all blocked
python -m chargefuzz attack --vulnerable    # same vs vulnerable mock: all succeed
python -m chargefuzz campaign --strategy bandit --vulnerable
python -m chargefuzz benchmark
python -m chargefuzz serve --port 8765      # mock CSMS over real WebSocket
python -m chargefuzz fuzz-url ws://127.0.0.1:8765   # attack suite over the wire (localhost only, enforced)
python lab/real_csms.py                     # real mobilityhouse-ocpp central system, then fuzz-url it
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
| `chargefuzz/transport.py` | Real OCPP 1.6J over WebSocket client + server (subprotocol `ocpp1.6`), localhost guard |
| `chargefuzz/attacks.py` | 9 named replayable attacks: cross-station stop, impersonation, session displacement, replay, idTag enumeration, billing manipulation, out-of-order, double-start, malformed |
| `chargefuzz/bandit.py` | UCB1 multi-armed bandit sequencing over action templates |
| `chargefuzz/ws_attacks.py` | Attack suite over a real WebSocket against a local CSMS URL |
| `lab/real_csms.py` | Real target: central system on the mobilityhouse `ocpp` library |

The targeted strategy exists because the repeated real-world failure pattern is **authorization binding**: a server accepting a StopTransaction from a station that does not own the transaction. Singapore's SS 722 (effective 1 April 2026) added cybersecurity requirements for charging station management systems, which is what the scorecard maps to.

## Benchmark (real run, budget 200, 5 seeds)

See [BENCHMARK.md](BENCHMARK.md). Honest headline: targeted auth-binding is fastest to first bug (3.0 steps). The UCB bandit is slower to first bug (12.6) than random (6.6) but finds far more total findings (670 vs capped 25) by learning to exploit rewarding templates. All strategies: **0 findings on the secure target**.

## Real target

Against a real central system built on the mobilityhouse `ocpp` library (example pattern, real WebSocket, real schema validation): **5 of 6 attacks succeeded** - cross-station stop, replay, idTag enumeration (20/20), negative-meter billing, out-of-order stop. Malformed payload was blocked by library schema validation. Full detail and honest scope limits: [REAL_TARGET.md](REAL_TARGET.md). Still mock: SteVe/CitrineOS production CSMS targets need Docker/Java (roadmap).

## Roadmap

- Production CSMS targets in Docker: SteVe, CitrineOS, EVerest, MicroOcpp
- Bandit v2: sequence-level (not just template-level) learning, vs baselines
- OCPP 2.0.1 security-profile downgrade tests
- TLS / basic-auth profile tests (OCPP security profiles 2-3)

## How this was built

Built by free-tier worker models (Qwen via Groq, Gemini Flash-Lite, Nemotron via OpenRouter free) under human/AI oversight: every module was briefed, reviewed, tested, and sent back or fixed when wrong. Total model spend: **$0**. See BUILD_LOG.md and COST_GUARD.md.

## License

MIT — see LICENSE.
