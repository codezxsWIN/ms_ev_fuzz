# SS 722 Cybersecurity Compliance Scorecard

> **Disclaimer**: This is a lab self-assessment aid, NOT official certification.

| ID | Control | Status | Evidence |
|----|---------|--------|----------|
| CF-01 | Cross-station transaction protection | PASS | No cross_station_stop findings in secure runs |
| CF-02 | Unknown transaction rejection | PASS | No unknown_tx_stop findings in secure runs |
| CF-03 | Secure target clean run | PASS | Zero findings across all secure runs |
| CF-04 | Protocol coverage | PASS | Maximum actions covered in a run: 10 |

## Plain-language Summary
### CF-01: Cross-station transaction protection
**Requirement**: Another charger must not stop your charging session
**Result**: PASS
**Evidence**: No cross_station_stop findings in secure runs

### CF-02: Unknown transaction rejection
**Requirement**: Made-up session ids must be rejected
**Result**: PASS
**Evidence**: No unknown_tx_stop findings in secure runs

### CF-03: Secure target clean run
**Requirement**: No findings against the hardened configuration
**Result**: PASS
**Evidence**: Zero findings across all secure runs

### CF-04: Protocol coverage
**Requirement**: Tester exercised at least 5 OCPP actions
**Result**: PASS
**Evidence**: Maximum actions covered in a run: 10
