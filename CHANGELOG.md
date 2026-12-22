# Changelog

All notable changes to ChargeFuzz. Dates are when the work landed.

## v1.3.0 (UI originality redo) — 2026-12-22

- v1.2.0 rejected as a Hermes clone (cobalt + serif + radiating engraving).
  Hermes is the standard to improve on, not copy.
- Three original directions explored and critiqued as screenshots first
  (racing green / oxblood transcript wall / volt chartreuse blueprint);
  racing green chosen for the product-derived stolen-stop diagram.
- New identity: deep racing-green field, condensed grotesque + italic
  serif display, full-width two-station diagram, mono labels, white slabs.

## v1.2.0 (UI redo) — 2026-12-22

- v1.1.0 UI rejected as AI-generated-looking (aurora mesh, glass cards,
  glowing pills, gradient text). All of it removed.
- New shared design system in the Hermes language: saturated cobalt flat
  field, huge serif display headlines, engraved radiating line-art Type-2
  connector, tiny mono labels, white slabs for data (attack matrix,
  findings, SS 722 checklist), PoC frame transcripts, flat ink benchmark
  bars. Safety orange only on failures. Instant hover inversion, no
  animation theatre. (First redo attempt was a paper/orange datasheet;
  rejected against the Hermes reference and pivoted.)
- Dashboard and HTML report rebuilt on it; endpoints unchanged.
  94 tests passing. Banned-element grep (gradient/aurora/glass/glow/
  shimmer/purple palette) returns zero.

## v1.1.0 (UI) — 2026-12-22

- New live dashboard: `chargefuzz ui` (stdlib HTTP server, localhost
  only) — secure/vulnerable toggle, attack suite with live verdict
  cards, campaign runner with strategy picker, benchmark bars, SS 722
  scorecard. JSON API: /api/health, /api/strategies, /api/attacks,
  /api/campaign, /api/benchmark, /api/scorecard.
- HTML report redesigned ("volt arc" design system in
  `chargefuzz/design.py`): dark aurora glass dashboard, verdict hero
  (HARDENED/EXPOSED), score gauge, severity-glow findings with
  expandable PoC sequences, animated benchmark, print stylesheet.
  Fully self-contained/offline, no external dependencies.
- 94 tests passing.

## v1.0.0 (deploy-ready) — 2026-12-22

- Packaging: wheel+sdist, `chargefuzz` console entry point, clean-venv
  install verified outside the repo. Dockerfile (non-root, slim) +
  chargefuzz service in lab compose. DEPLOY.md.
- Hardening: config file + CHARGEFUZZ_* env vars, structured logging,
  transport timeouts/retries/reconnect, garbage-server resilience,
  exit codes 0 clean / 1 findings / 2 error, --json output,
  --i-have-written-permission gate for non-localhost targets.
- OCPP.Core auth-on retest: 0/6 unauthenticated; insider 4/6 Accepted
  on wire but stops ignored in DB (negative meter persisted).
  Headline corrected to "Accepted on the wire".
- 86 tests passing.

## v3 (final) — 2026-12-22

- Sequence-level Q-learning agent (`qlearning.py`) + 10-seed benchmark with
  stdev and transition coverage (BENCHMARK.md regenerated; Q-learning
  5.3 ± 4.5 steps to first bug, bandit most findings, targeted auth-binding
  still fastest; 0 findings secure for all strategies).
- OCPP 2.0.1 support (`ocpp201.py`, `attacks201.py`): 6 attacks, 6/6 blocked
  secure, 6/6 succeed vulnerable.
- Security profiles 0-3 + TLS/mTLS + downgrade probe (`tls_profiles.py`).
- Production target: OCPP.Core V1.9.0 run locally and fuzzed — 4/6 attacks
  Accepted on the wire (see v1.0.0 correction). CitrineOS/SteVe blockers documented in
  lab/PRODUCTION_TARGETS.md.
- PAPER.md research write-up; README rewritten; 52 tests passing.

- HTML report generator (`chargefuzz/report.py`): self-contained report
  (inline CSS + inline SVG benchmark chart) with summary, findings with
  replayable PoC sequences, SS 722 controls table, and benchmark
  chart/table. SARIF 2.1.0 and JSON exports of findings.
- New CLI command: `python -m chargefuzz report --out <dir>` writes
  `report.html`, `findings.sarif`, `findings.json`.
- GitHub Actions CI: pytest on Python 3.12 for every push/PR
  (no lab-only dependencies required).
- Docker lab for production CSMS targets: `lab/docker-compose.yml` +
  `lab/LAB.md` (SteVe, CitrineOS, EVerest simulator; localhost only).
- CONTRIBUTING.md, SECURITY.md (responsible disclosure, lab-only rules),
  this CHANGELOG.

## v2 — 2026-12-22

- Real OCPP 1.6J over WebSocket transport (`transport.py`, subprotocol
  `ocpp1.6`, localhost guard enforced) and `serve` / `fuzz-url` CLI
  commands.
- 9 named replayable attacks (`attacks.py`): cross-station stop, station
  impersonation, session displacement, replay stop, idTag enumeration,
  billing manipulation, out-of-order stop, double start, malformed
  payload. All 9 blocked by the secure mock, all 9 succeed against the
  vulnerable mock.
- UCB1 multi-armed bandit sequencing strategy (`bandit.py`). Honest
  benchmark result: slower to first bug than targeted auth-binding
  (12.6 vs 3.0 mean steps) but far more total findings (670 vs capped
  25); 0 findings on the secure target for every strategy.
- Real-target run against a central system built on the mobilityhouse
  `ocpp` library (`lab/real_csms.py`): 5 of 6 wire attacks succeeded;
  malformed payload blocked by library schema validation. See
  REAL_TARGET.md for scope limits.
- 15/15 pytest passing.

## v1 — 2026-12-22

- Campaign runner with `random`, `mutation`, and targeted
  `auth-binding` strategies; findings carry replayable sequences with
  transaction-id remapping on replay.
- Strategy benchmark over fixed seeds/budgets (`benchmark.py`,
  BENCHMARK.md): auth-binding fastest to first bug (3.0 mean steps vs
  6.6 random); 0 findings on the secure target.
- SS 722-flavoured plain-language compliance scorecard (`scorecard.py`,
  SCORECARD.md) — lab self-assessment aid, not official certification.
- CLI: `campaign`, `benchmark`, `scorecard`.

## v0 — 2026-12-22

- OCPP 1.6J message builders, payload/sequence mutations, invariant
  oracle (auth binding, meter monotonicity, session displacement,
  schema), and a local mock CSMS with secure and deliberately
  vulnerable modes. Cross-station stop demonstrated end to end.
