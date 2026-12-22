# ChargeFuzz: Authorization-Binding Fuzzing for OCPP EV Charging Infrastructure

*Draft research write-up, 2026-12-22. All experiments were run against
software in a local lab (127.0.0.1 only). No live charger or third-party
network was tested.*

## Abstract

Electric-vehicle chargers talk to a central management system (CSMS) using
OCPP. The protocol's messages are well specified, but a recurring class of
2026 vulnerabilities is not malformed messages — it is *missing
authorization binding*: a CSMS accepts a StopTransaction, meter value, or
replayed message from a station that does not own the session it affects.
Schema validation does not catch this, because every individual message is
well-formed. We present ChargeFuzz, an open-source security fuzzer built
around that observation: a suite of named, replayable authorization-binding
attacks for OCPP 1.6J and 2.0.1, security-profile (TLS/basic-auth/mTLS)
checks including a downgrade probe, and three search strategies (random,
mutation, UCB bandit) plus a sequence-level Q-learning agent, all scored by
an invariant oracle. Against a secure reference mock every strategy produces
zero findings; against a deliberately vulnerable mock the targeted
auth-binding test finds the first violation in 3.0 steps, Q-learning in
5.3 ± 4.5, random in 10.1 ± 11.7 (10 seeds, budget 200). Against real code
run locally — a central system on the mobilityhouse `ocpp` library and the
production OCPP.Core V1.9.0 CSMS — authorization-binding attacks succeeded
over the wire (5/6 and 4/6 respectively) even where schema validation and
tag registration were correctly enforced. The result is a reproducible,
zero-cost lab methodology and benchmark for a bug class that compliance
regimes such as Singapore's SS 722 now explicitly care about.

## 1. Introduction

An EV charging session is a financial transaction: energy is delivered,
metered, and billed to an identity (idTag / idToken). OCPP 1.6J and 2.0.1
define how charge points boot, authorize, start and stop transactions, and
report meter values over WebSocket. Deployments range from a single
wallbox to city-scale networks, and the CSMS is typically internet-facing.

In 2026 the Open Charge Alliance summarised dozens of CVEs across CSMS
backends; the repeated pattern was accepting a charge point from its
identifier alone, unrestricted authorization attempts, a second connection
displacing a live session, and transactions not bound to the station that
started them (e.g. SteVe CVE-2026-28230, where a different charge point
could stop a transaction it did not own). Singapore elevated its charging
standard to SS 722 (effective 1 April 2026, with a transition period),
adding cybersecurity requirements for charging-station management systems.

ChargeFuzz asks a narrow, testable question: **can automated sequence
search find authorization-binding violations faster or more completely than
hand-written targeted tests, and do real CSMS implementations resist the
resulting attack suite?** We answer with a tool, a benchmark, and
real-target results, reporting negative results where they occur (the
learned strategies do not beat the targeted test on speed).

## 2. Threat model

Attacker: controls one or more charge-point connections to the CSMS
(compromised charger, rogue device with a guessed/leaked station id, or a
malicious operator of one station on a shared network). The attacker can
send any OCPP message sequence, replay captured frames, guess idTags, and
open duplicate connections. The attacker cannot break TLS where it is
correctly deployed, and has no CSMS admin access.

Assets: other users' sessions (stop/hijack), billing integrity (meter
values, meterStop), availability (session displacement), and identity
(impersonating a station or token).

Security invariants (the oracle):
1. A transaction may only be stopped/ended by the station (and EVSE) that
   started it.
2. A stopped transaction cannot be stopped again (no replay).
3. Only allowlisted idTags/idTokens may authorize and start.
4. Meter values are non-negative, sane, and non-decreasing within a
   transaction; meterStop ≥ meterStart.
5. One live connection per station identity; a second connection must not
   silently displace the first.
6. Messages must follow session state order (boot → authorize → start →
   meter → stop); out-of-order and double-start are rejected.
7. Malformed payloads are rejected, never crash the handler.
8. Where a security profile requires TLS/auth, plaintext or unauthenticated
   connections are refused (no downgrade).

Out of scope: physical attacks, power electronics, grid-side protocols,
and testing any system we do not run ourselves.

## 3. Related work

- **EVSEFuzz** and **OCPPStorm** fuzz OCPP implementations for crashes and
  protocol non-compliance; they are primarily robustness/compliance tools.
- **EmuOCPP** emulates charge points for testing CSMS behaviour.
- **CheckOCPP** checks conformance of OCPP messages/implementations.
- **EVPot** is a honeypot line of work, observing attacks rather than
  generating them.

ChargeFuzz differs in focus: the oracle is *authorization binding* across
stations and sessions (invariant violations in well-formed sequences), the
attacks are named and replayable as proof-of-concept sequences, strategies
are benchmarked against each other at equal budget with seed statistics,
and results are mapped to an SS 722-flavoured control scorecard. It is a
complement to, not a replacement for, conformance and crash fuzzing.

## 4. Method

### 4.1 Targets
- Mock CSMS (1.6J and 2.0.1) with `secure` and deliberately `vulnerable`
  modes implementing the invariants above; the vulnerable mode is lax
  exactly where real CVEs were.
- Real code, local only: (i) central system on the mobilityhouse `ocpp`
  Python library following its example pattern (real routing + JSON-schema
  validation, no authorization binding); (ii) OCPP.Core V1.9.0, a production
  C#/.NET CSMS with management UI and SQLite, run from its portable release
  with shipped defaults (schema validation on, charge-point authentication
  off, as shipped). SteVe and CitrineOS could not run on the build machine
  (no Docker/Java; CitrineOS additionally requires PostgreSQL + RabbitMQ;
  SteVe requires JDK 25 + Maven + MariaDB) — exact blockers are documented
  in `lab/PRODUCTION_TARGETS.md`, and `lab/docker-compose.yml` + `lab/LAB.md`
  provide the one-command route on a Docker machine.

### 4.2 Attack suite
Nine named 1.6J attacks (cross-station stop, impersonation, session
displacement, replay stop, idTag enumeration, billing manipulation,
out-of-order stop, double start, malformed payload) and six 2.0.1 attacks
(cross-station TransactionEvent Ended, idToken replay after Ended, seqNo
replay, impersonation boot, unauthorized-token transaction, negative
meter). Each returns a replayable message sequence; findings are
replay-verified against a fresh target, with transaction-id remapping.

### 4.3 Search strategies
Random template sampling; mutation of payloads/sequences; a targeted
auth-binding script; a UCB1 multi-armed bandit over action templates; and
a tabular Q-learning agent over (session-phase state, action) with
ε-greedy decay, reward +1 for a new (state, action, response-class)
transition, +10 for an invariant violation, −0.01 per step. Coverage is
reported as distinct actions and, for Q-learning, distinct transitions.

### 4.4 Security profiles
Profile 0 (plain ws), 1 (ws + HTTP basic auth, username = station id),
2 (wss + basic auth), 3 (wss + mutual TLS with CA-signed client certs),
self-signed/lab CA generation via openssl, and a downgrade probe: if a
target that requires TLS ≥ profile 2 answers plaintext ws (even with
401/403, proving a cleartext endpoint), that is a high-severity finding.
A localhost guard refuses non-local URLs in all client paths.

### 4.5 Reporting
Findings export as a self-contained HTML report (inline SVG benchmark
chart, PoC sequences, SS 722 control table), SARIF 2.1.0, and JSON.
The scorecard is a lab self-assessment aid, not official certification.

## 5. Results

### 5.1 Benchmark (mock targets, 10 seeds, budget 200 steps)
Full table with stdev in `BENCHMARK.md`. Vulnerable target, steps to first
bug: auth-binding 3.0 ± 0.0; Q-learning 5.3 ± 4.5; mutation 9.5 ± 9.9;
random 10.1 ± 11.7; UCB bandit 14.7 ± 5.0. Findings per run: bandit
133.9 ± 1.2, Q-learning 104.0 ± 9.6 (both farm repeat violations once
learned; the capped strategies stop at 5). Q-learning transition coverage
34.4 ± 4.6 on vulnerable vs 41.1 ± 5.6 on secure — exploitation narrows
exploration. **Every strategy: 0 findings on the secure target.**
Honest reading: learning helps versus random search on speed-to-first-bug
(Q-learning) and total exploitation (bandit), but neither beats a targeted
test written from the threat model. The value of search is coverage of
sequences nobody hand-wrote, not speed on a known bug.

### 5.2 Attack suite vs mocks
1.6J: 9/9 attacks blocked in secure mode, 9/9 succeed in vulnerable mode.
2.0.1: 6/6 blocked secure, 6/6 succeed vulnerable. TLS profiles: profile 1
rejects wrong/no credentials (401); profile 2 wss+auth round-trips and
plaintext to the TLS port fails; profile 3 mTLS accepts CA-signed client
certs and rejects absent ones; downgrade probe flags plaintext-accepting
configurations and stays silent on TLS-only ones.

### 5.3 Real targets (local, over WebSocket)
- mobilityhouse `ocpp` example-pattern CSMS: **5/6 attacks succeeded**
  (cross-station stop, replay, idTag enumeration 20/20, negative
  meterStop, out-of-order stop); malformed payload blocked by schema
  validation.
- OCPP.Core V1.9.0 (production CSMS, shipped defaults, seeded stations/tags):
  **4/6 Accepted on the wire** (cross-station stop, replay stop,
  out-of-order stop of a never-started transaction, negative meterStop).
  Blocked: idTag enumeration (0/20) and malformed payload.
  Follow-up with charge-point authentication enabled
  (`RequireChargePointAuthentication`, default off): unauthenticated
  attacker **0/6** (HTTP 401 at WebSocket upgrade, credentials bound to
  station identity); insider station with valid credentials still gets
  **4/6 Accepted on the wire**, but database inspection shows the stop
  attacks are ignored server-side (lookup scoped by chargepoint; handler
  always answers Accepted) — impact is false confirmation, plus one
  persisted effect (negative connector meter, LastMeter=-5.0). This
  wire-vs-DB nuance also applies to the auth-off run: "Accepted" does
  not prove the victim transaction was closed by the attacker.

## 6. Limitations

- Mock secure/vulnerable modes encode our reading of the invariants; the
  2.0.1 token-burning rule (token invalid after Ended) is stricter than
  real OCPP and was chosen to make replay testable.
- Benchmark findings counts are not perfectly comparable across strategies
  (caps, and Q-learning counts invalid-tag acceptance); steps-to-first-bug
  is the cleaner metric. One mock family, one budget, tabular Q-learning
  only — no claim of generality.
- Real-target coverage is two codebases; SteVe/CitrineOS/EVerest runs are
  prepared (Docker lab) but not yet executed. OCPP.Core was tested with
  shipped defaults; hardened configurations may differ.
- Profile 3 does not yet bind client-certificate CN to station id.
- SS 722 mapping is flavour-level, not a clause-by-clause compliance audit.

## 7. Future work

Run the Docker lab against SteVe, CitrineOS, and EVerest; re-run OCPP.Core
with charge-point authentication on; certificate-CN binding checks;
coverage-guided sequence mutation using transition coverage for all
strategies; OCPP 2.1 and ISO 15118-adjacent flows; responsible disclosure
of the OCPP.Core authorization-binding behaviour to its maintainers with
the replayable PoC; and a clause-level SS 722 control mapping.

## 8. Ethics and safety

All testing was against software we ran ourselves on localhost. The tool
enforces a localhost guard, ships a responsible-disclosure policy
(`SECURITY.md`), and is intended for lab evaluation of systems the operator
owns or is authorized to test. Findings against third-party code are
reported here at the level of attack class and outcome, with PoC sequences
that require a locally seeded target.

## References (selection)

- OCPP 1.6J and OCPP 2.0.1 specifications, Open Charge Alliance.
- SS 722, Singapore standard for EV charging (CSMS cybersecurity
  requirements, effective 1 April 2026 with transition).
- SteVe CVE-2026-28230 (cross-charge-point StopTransaction).
- EVSEFuzz; OCPPStorm; EmuOCPP; CheckOCPP; EVPot — prior OCPP testing tools.
- mobilityhouse `ocpp` Python library; OCPP.Core (dallmann-consulting)
  V1.9.0; CitrineOS; SteVe; EVerest.
