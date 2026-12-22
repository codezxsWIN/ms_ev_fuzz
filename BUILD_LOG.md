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
