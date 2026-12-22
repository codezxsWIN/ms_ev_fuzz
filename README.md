# ChargeFuzz

**Can station B stop, bill, or corrupt station A's charging session — and how fast can we prove it, per CSMS, against generic search baselines?**

That is the whole product. ChargeFuzz is a small authorization-binding test suite for OCPP charger servers (CSMS): cross-station stop, station impersonation, session displacement, replay, billing manipulation, and related binding failures, with replayable proof, an SS 722-flavoured scorecard, and a benchmark of steps-to-first-bug. See [BENCHMARK_AUTH.md](BENCHMARK_AUTH.md).

**Plain version:** EV chargers talk to a central server using a language called OCPP. A charger can ask the server to start charging, stop charging, and record how much electricity was used (that's the bill). ChargeFuzz checks whether the server can be tricked by the *wrong* charger — in a local lab only — and reports exactly which attacks worked.

**What this is not:** a general OCPP fuzzer. EVSEFuzz (Argonne National Laboratory, schema/datatype/sequence fuzzing, published CVEs) and OCPPStorm (NDSS VehicleSec, message-management fuzzing, published CVEs) own general OCPP fuzzing, and this project does not compete with them there. Generic mutation/bandit/Q-learning code remains in this repo only as benchmark baselines — they lose to targeted authorization-binding tests on speed, which is a reported finding, not a feature. OCPP 2.0.1 and TLS-profile code is appendix material, not the pitch.

**Honest claim:** in the published literature and public tooling we checked, we found no benchmark dedicated to this cross-station authorization-binding bug class. Vendor-internal suites and non-academic reports may cover it; we do not claim otherwise, and we do not claim the bug class is new — it is proven real in production (e.g. SteVe CVE-2026-28230, where a different charge point could stop a transaction it did not own). Full write-up: [PAPER.md](PAPER.md).

> **Lab only.** ChargeFuzz refuses non-localhost targets. Never point it at live chargers or networks you don't own. See [SECURITY.md](SECURITY.md).

## What's real, honestly

- Real OCPP 1.6J over WebSocket; 9 named attacks (9/9 blocked by the secure mock, 9/9 succeed against the vulnerable mock).
- OCPP 2.0.1 messages + mock CSMS + 6 attacks (6/6 blocked secure, 6/6 succeed vulnerable).
- Security profiles 0-3: plain ws, ws+basic-auth, wss+basic-auth, wss+mTLS, self-signed/lab-CA generation, and a TLS-downgrade probe.
- Search: random, mutation, targeted auth-binding, UCB bandit, sequence-level Q-learning. Benchmark (10 seeds, budget 200): targeted test fastest to first bug (3.0 steps), Q-learning 5.3 ± 4.5, random 10.1 ± 11.7; **0 findings on the secure target for every strategy**. Learned strategies do not beat the targeted test on speed — see [BENCHMARK.md](BENCHMARK.md).
- Third-party CSMS software run locally in a lab and fuzzed over the wire (not production deployments): mobilityhouse `ocpp` example-pattern CSMS (**5/6 attacks succeeded**, [REAL_TARGET.md](REAL_TARGET.md)) and production OCPP.Core V1.9.0 (**4/6 Accepted on the wire** with auth off; with charge-point auth **on**: 0/6 unauthenticated, insider stops Accepted on wire but ignored in DB, negative meter persisted; [lab/PRODUCTION_TARGETS.md](lab/PRODUCTION_TARGETS.md)).
- Not yet run: SteVe / CitrineOS / EVerest (need Docker/Java/Postgres — blockers documented; one-command Docker lab in [lab/LAB.md](lab/LAB.md)).
- 94 tests passing. Deploy: see [DEPLOY.md](DEPLOY.md) (pip/Docker/Windows lab).

## Dashboard & report UI

```bash
.venv/bin/python -m chargefuzz ui        # http://127.0.0.1:8766/
.venv/bin/python -m chargefuzz report --out report-out
```

Live dashboard (localhost only): secure/vulnerable target switch, attack
matrix, AI-guided campaign runner, benchmark, SS 722 scorecard — single
self-contained page, no CDN, works offline. Dashboard and HTML report
share one design system (`chargefuzz/design.py`): deep racing-green flat
field, condensed grotesque display with one italic serif line, the
two-station "stolen stop" diagram as signature artwork, tiny mono labels,
white slabs for data tables. Signal yellow marks the attacker; safety
orange appears only on failures. Flat colour only, no decorative effects.

![ChargeFuzz live dashboard](docs/dashboard.png)

![ChargeFuzz HTML report](docs/report.png)

## Quick start

```bash
python3 -m venv .venv && .venv/bin/pip install -e . pytest
.venv/bin/python -m pytest -q
.venv/bin/python -m chargefuzz attack
.venv/bin/python -m chargefuzz attack --vulnerable
.venv/bin/python -m chargefuzz.attacks201
.venv/bin/python -m chargefuzz benchmark
.venv/bin/python -m chargefuzz campaign
.venv/bin/python -m chargefuzz scorecard
.venv/bin/python -m chargefuzz report --out report-out
.venv/bin/python -m chargefuzz serve
.venv/bin/python -m chargefuzz fuzz-url ws://127.0.0.1:8765
```

## Layout

| Path | What |
|---|---|
| `chargefuzz/messages.py`, `ocpp201.py` | OCPP 1.6J / 2.0.1 builders + 2.0.1 mock |
| `chargefuzz/mock_csms.py` | Secure/vulnerable 1.6J mock CSMS |
| `chargefuzz/attacks.py`, `attacks201.py`, `ws_attacks.py` | Named replayable attacks |
| `chargefuzz/campaign.py`, `mutations.py`, `oracle.py` | Campaigns + invariant oracle |
| `chargefuzz/bandit.py`, `qlearning.py`, `benchmark.py` | AI-guided search + benchmark |
| `chargefuzz/transport.py`, `tls_profiles.py` | WebSocket transport, profiles 0-3, downgrade probe |
| `chargefuzz/report.py`, `scorecard.py` | HTML/SARIF/JSON reports, SS 722 scorecard |
| `lab/` | Real-target runners/results, Docker lab |
| `PAPER.md` | Research write-up |

## Why this exists

2026 CSMS CVEs repeatedly show well-formed messages accepted from the wrong station — schema validation passes, authorization binding doesn't. Singapore's SS 722 now adds CSMS cybersecurity requirements. ChargeFuzz is a reproducible, zero-cost way to test that bug class before deployment. Built with free-tier worker models under overseer review; total API spend $0 (COST_GUARD.md, BUILD_LOG.md).

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md). MIT licensed.
