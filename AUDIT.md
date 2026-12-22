# AUDIT — checker/validator validation (2026-12-22)

Goal (Zack): one model CHECKS (grills every file/functionality), a
different model VALIDATES findings + fixes. Free models only, $0.

- Checker: Nemotron 3 Ultra free (OpenRouter, cost 0) batches 1-4;
  Gemini 3.5 Flash-Lite batch 5 (Nemotron timed out, auto-switch).
- Validator: Qwen3.8-27B (Groq free) — different model, verifies below.
- Inventory: all 20 package modules, 9 test files, 11 docs, lab scripts,
  compose, Dockerfile, pyproject, CI — 5 batches, line-numbered.

## Fixed (verified real before fixing)
1. campaign replay remapped every later tx id to first created id —
   multi-transaction replay broken. Now order-preserving per distinct id.
2. campaign boot_notification passed int chargeBoxId (spec: string).
3. Finding-kind drift: bandit/qlearning emitted `cross_station_stop_accepted`
   / `replay_stop_accepted`; scorecard/report expect canonical
   `cross_station_stop` / `replay_stop` — CF-01 could miss bandit findings.
   Canonicalised.
4. InvariantOracle instantiated but never consulted — campaign now asserts
   auth-binding oracle on cross-station findings.
5. Bandit dead `elif False` branch removed.
6. Benchmark parity: run_benchmark default omitted qlearning, so UI
   benchmark ≠ CLI benchmark. Default now full BENCHMARK_STRATEGIES;
   tests updated 8→10 rows.
7. Report severity map missing unknown_tx_stop/out_of_order_stop/
   malformed_payload/invalid_tag_* (defaulted low). Completed.
8. Report claimed HARDENED when summary missing (secure_ok default 0).
   Now requires summary + attacks_total > 0.
9. Scorecard CF-04 said NOT TESTED when tested and coverage <5. Now FAIL.
10. UI budget slider max 1000 vs API cap 2000. Slider now 2000.
11. transport: station_id not URL-quoted; non-serializable payload leaked
    raw TypeError. Both fixed (quote + ChargeFuzzError).
12. tls_profiles serve_profile accepted malformed frames transport rejects.
    Frame validation parity added.

## Rejected with reason (checker hallucinations / by-design)
- "qlearning invalid_tag_start false positive" — code guards tx_id > 0;
  secure runs produce 0 findings (tests prove it).
- "fuzz-url subcommand missing" — exists; `--help` lists it; compose
  command form is correct with ENTRYPOINT ["chargefuzz"].
- Vulnerable-mode mock accepting attacks — that is the simulation's purpose.
- Test-brittleness majors (hardcoded counts/steps) — intentional regression
  pins for a deterministic lab tool; several updated where behaviour changed.
- Docker/SteVe/CitrineOS unverified — already disclosed in DEPLOY/LAB as
  known gaps, not hidden claims.

## Remaining known gaps (unchanged, disclosed)
Docker image + compose profiles never run (no Docker on authoring machine);
SteVe/CitrineOS untested; no PyPI/GitHub Release; transport client lacks
Basic-Auth header for auth-on targets via CLI; README PNGs + CI workflow
cannot push through GitHub App.

Tests: 94/94 after fixes. Spend: $0 (OpenRouter cost 0, Gemini/Groq free).

## Validator verdict (Qwen3.8-27B, Groq free)
Adversarial pass on the diff. Confirmed fixes 2,5,6+; challenged replay
mapping and oracle wiring. Response: multi-transaction replay proven by
direct test (2 txs, B stops both: vulnerable replay True, secure False);
oracle check made dynamic (owner/actor from the finding sequence, not
hardcoded stations); qlearning has no cross_station_stop_accepted emission
(grep clean). Validator output truncated at provider token cap — items
beyond #6 verified by test suite (94/94) + grep evidence above.
