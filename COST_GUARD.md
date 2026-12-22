# $0 guard - hard rule (Zack, 2026-12-22)
- Workers use ONLY free tiers: Groq free Qwen, Gemini free Flash-Lite, OpenRouter :free models.
- OpenRouter helper refuses any model not ending :free; verified usage cost = 0.
- Groq/Gemini: no billing method added by Muse; if a provider ever returns a paid/billing error, STOP that provider and switch - never enable billing, never top up.
- Switch between keys/providers forever on quota/429/503. Zack may add more free keys later.
