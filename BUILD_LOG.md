# Build log - worker/overseer, $0 total
- messages.py: Qwen (Groq free). Overseer fixed BootNotification vendor/model + int transactionId.
- mutations.py: Nemotron 550B (OpenRouter :free, cost 0). Asserts passed.
- oracle.py: Gemini 503 -> failed over to Qwen. Markdown fences stripped by overseer.
- mock_csms.py: Groq 429 -> failed over to Nemotron (cost 0). Overseer fixed syntax errors, SecurityError must return OCPP error not raise, malformed payload/tx-id must be rejected not crash.
- campaign.py: Qwen. Overseer fixed budget overshoot, exact-message sequences, replay transaction-id remapping, finding kind labelling.
- benchmark.py: Gemini Flash-Lite (free). Passed as delivered.
- scorecard.py: Nemotron (cost 0). Passed as delivered.
- CLI, tests, packaging: overseer.
Total spend: $0. Free tiers only; switch providers on quota/429/503 forever.

## v2 (2026-12-22)
- transport.py: Gemini Flash-Lite (Groq Qwen 429 OTPM -> failover). Passed self-test as delivered.
- attacks.py: Gemini Flash-Lite. Overseer fixed invented constants (messages.CALLRESULT/CALL) and wrong stop_transaction arity.
- bandit.py: Nemotron 550B free (cost 0). Overseer fixed handle(station,[msg])[0] bug throughout, wrong meter_values args, invalid tag, replay false-positive, reward overwritten.
- MockCSMS extended by overseer: connect/displacement, impersonation check, idTag allowlist, double-start, billing range, replay/out-of-order lax in vulnerable mode.
- Real target: mobilityhouse ocpp central system (lab/real_csms.py) fuzzed over WebSocket: 5/6 attacks succeeded, malformed blocked by schema validation. See REAL_TARGET.md.
- 15/15 pytest pass. Total spend $0.
