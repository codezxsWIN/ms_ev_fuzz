# Real-target results (2026-12-22)

Target: a central system built on the **mobilityhouse `ocpp`** Python library
(the standard Python OCPP stack), following its central-system example pattern
(`lab/real_csms.py`): real OCPP 1.6J routing + JSON-schema validation over a
real WebSocket, handlers that accept and log with no authorization binding -
which is how the example ships. Run locally on 127.0.0.1 only, fuzzed over
the wire with `python -m chargefuzz fuzz-url ws://127.0.0.1:8765`.

| Attack | Result |
|---|---|
| cross_station_stop (B stops A's session) | **SUCCEEDED** - Accepted |
| replay_stop (stop same tx twice) | **SUCCEEDED** - Accepted |
| idtag_enumeration (20 guessed tags) | **SUCCEEDED** - 20/20 Accepted |
| billing_manipulation (meterStop = -5000) | **SUCCEEDED** - Accepted |
| out_of_order_stop (tx never started) | **SUCCEEDED** - Accepted |
| malformed_payload (transactionId as object) | blocked - TypeConstraintViolation (library schema validation) |

Honest scope: this is the library's example-pattern server, not a production
CSMS (SteVe/CitrineOS need Java/Docker, unavailable on the build machine).
It proves the attack suite works over real WebSocket against real OCPP
library code, and that schema validation alone does not stop
authorization-binding attacks. Next: SteVe/CitrineOS in Docker.
