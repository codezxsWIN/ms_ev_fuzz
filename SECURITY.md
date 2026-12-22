# Security policy

## What ChargeFuzz is — and is not

ChargeFuzz is a **lab security tester** for OCPP EV-charging software. It
ships a deliberately vulnerable mock server so attacks can be benchmarked
safely. It is **not** a tool for testing production infrastructure.

- **Never test live chargers or third-party charging networks** without
  explicit written permission from the operator. Unauthorized testing of
  charging infrastructure may be illegal and can disrupt real drivers.
- `fuzz-url` refuses non-localhost targets by design. Do not remove or
  bypass that guard; PRs that do will be rejected.
- Run Docker lab targets (see `lab/LAB.md`) bound to `127.0.0.1` only.
  Several lab stacks ship default credentials and unauthenticated ports;
  they are not safe to expose to a LAN, let alone the internet.

## Reporting a vulnerability found *with* ChargeFuzz

If ChargeFuzz finds a bug in real CSMS/charger software (SteVe, CitrineOS,
EVerest, a vendor product, …):

1. **Do not publish the PoC publicly first.**
2. Report privately to the affected project's security contact (their
   SECURITY.md / security@ address), including the replayable sequence
   from the ChargeFuzz report (`findings.json` / `findings.sarif`).
3. Give them a reasonable fix window (90 days is the common norm) before
   any public write-up, and coordinate the disclosure date with them.

## Reporting a vulnerability *in* ChargeFuzz

Open a private security advisory on the GitHub repository
(Security → Advisories → Report a vulnerability), or contact the
maintainer privately. Please include steps to reproduce. We aim to
acknowledge within a week.

In scope: anything that makes ChargeFuzz unsafe to run in a lab (e.g.
escaping the localhost guard, code execution from a malicious target
response, report HTML injection). Out of scope: the deliberately
vulnerable mock (`--vulnerable`) doing exactly what it says, and
findings against lab targets that are already publicly known.

## Supported versions

Only the latest release on `main` is supported.
