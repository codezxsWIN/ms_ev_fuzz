# Authorization-binding benchmark

Question: can station B stop, bill, or corrupt station A's charging
session — and how fast can a targeted authorization-binding suite prove
it, compared with generic search strategies at equal step budget on a mock target?

## Scope

Headline suite (8 attacks): cross_station_stop, station_impersonation,
session_displacement, replay_stop, billing_manipulation,
idtag_enumeration, out_of_order_stop, double_start.
`malformed_payload` is parser fuzzing and is excluded from the headline
suite — that is EVSEFuzz/OCPPStorm territory. General fuzzing is owned
by EVSEFuzz (Argonne) and OCPPStorm (NDSS); this benchmark does not
claim to compete there. The honest claim is: in the published literature and public tooling
checked, no benchmark dedicated to this cross-station
authorization-binding bug class was found. Vendor-internal suites
and non-academic reports may cover it; that is not claimed otherwise.

## Methodology

- Targets: in-repo secure and vulnerable mock CSMS (OCPP 1.6J),
  localhost only. Mock numbers prove the suite works, not that it
  matters against production servers.
- Attack suite: each named attack run once per target; verdict is
  blocked or succeeded, with replayable proof messages.
- Search benchmark: budget 200 steps, 10 seeds, vulnerable target;
  metric is mean steps to first authorization-binding finding.
  Strategies: targeted auth-binding, random, mutation, UCB bandit,
  Q-learning. Secure target run as false-positive control.
- Prior real-target result (recorded earlier, not retested here):
  OCPP.Core V1.9.0 auth-off 4/6 attacks Accepted on the wire; auth-on
  unauthenticated 0/6; insider stop attacks Accepted on wire but
  ignored in the database; negative meter value persisted. No claim
  that station B closed station A's transaction in that target.

## Results (spike, 2026-12-23 IST, localhost only, existing code)

| Check | Result |
|---|---|
| Attack suite vs secure mock | 9/9 blocked |
| Attack suite vs vulnerable mock | 9/9 succeeded |
| Auth-binding steps to first bug | 3.0 ± 0.0 |
| Random steps to first bug | 10.1 ± 11.7 |
| Mutation steps to first bug | 9.5 ± 9.9 |
| UCB bandit steps to first bug | 14.7 ± 5.0 |
| Q-learning steps to first bug | 5.3 ± 4.5 |
| Secure target findings, all strategies | 0 |
| Test suite | 94/94 pass |

Reading honestly: targeted tests beat AI-guided search on steps-to-first-bug on this mock. Steps are an internal metric (one attack/search action), not wall-clock time, network latency, or production effort; strategies differ in what a step does, so this compares search efficiency on a vulnerable mock only, not real-world advantage.
That negative result for the AI strategies is reported, not hidden.

## Kill-switch

Scrap or re-angle if any of these hit:

1. The suite finds nothing on 2+ real local CSMS targets (SteVe,
   CitrineOS, OCPP.Core in a Docker lab) AND published work is found
   covering cross-station authorization binding explicitly.
2. The suite cannot beat a hand-written ~20-line script's coverage —
   then it is packaging, not a contribution.
3. Any result would require testing live or third-party chargers
   without written permission. Localhost / authorized lab only, always.

## Next step

Run the suite against real CSMS targets in a local Docker lab
(SteVe first), auth on/off, insider/outsider, and publish the
coverage matrix against EVSEFuzz/OCPPStorm published coverage —
including honest losses.
