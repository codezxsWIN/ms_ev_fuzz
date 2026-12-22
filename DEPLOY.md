# Deploying ChargeFuzz

ChargeFuzz 1.0.0 is a lab-only OCPP 1.6J / 2.0.1 security fuzzer for EV
charging software (CSMS). It runs anywhere Python ≥ 3.10 runs, or in
Docker. Its only runtime dependency is `websockets>=12`. Cost: $0 —
no API keys, no paid services.

> ## ⚠️ Permission and legal warning — read first
>
> **Only test systems you own, or systems you have explicit written
> permission to test.** Unauthorized testing of charging infrastructure
> may be illegal where you are and can disrupt real drivers mid-charge.
> Never point ChargeFuzz at live chargers, a production CSMS, or any
> third-party charging network without that written authorization in
> hand — scope, dates, and target addresses included.
>
> Guardrails built in:
>
> - **Localhost by default.** `fuzz-url` accepts `ws://127.0.0.1…` /
>   `ws://localhost…` targets with no extra flags.
> - **Non-localhost needs an explicit statement of authorization:**
>   `--i-have-written-permission`. Passing it prints a loud warning
>   naming the target before anything is sent. It is not a formality —
>   it is you asserting, on the record, that you hold written
>   permission for that exact target. (This includes Docker Compose
>   service names like `ws://citrine:8081`: they are non-localhost
>   hostnames, so the flag is required even inside your own lab
>   network. That friction is deliberate.)
> - Lab stacks in `lab/docker-compose.yml` publish ports on
>   `127.0.0.1` only. Keep it that way: they ship default credentials
>   and unauthenticated OCPP endpoints.
>
> Found a bug in real software? Report it privately to the vendor /
> project first (see [SECURITY.md](SECURITY.md)), with the replayable
> sequence from the report — not a public post.

## Option 1 — pip install (wheel or GitHub)

From a built wheel (see "Building release artifacts" below):

```bash
python3 -m venv .venv
.venv/bin/pip install dist/chargefuzz-1.0.0-py3-none-any.whl
.venv/bin/chargefuzz --help
```

Straight from GitHub:

```bash
pip install git+https://github.com/codezxsWIN/ms_ev_fuzz.git
chargefuzz --help
```

From a local clone (editable, for development):

```bash
git clone https://github.com/codezxsWIN/ms_ev_fuzz.git
cd ms_ev_fuzz
python3 -m venv .venv
.venv/bin/pip install -e ".[test]"
.venv/bin/python -m pytest -q
```

Windows PowerShell equivalents: `.venv\Scripts\pip install …`,
`.venv\Scripts\chargefuzz --help`.

Sanity check with no target at all (built-in mocks):

```bash
chargefuzz attack                # secure mock: every attack blocked
chargefuzz attack --vulnerable   # vulnerable mock: attacks succeed
chargefuzz benchmark --out BENCHMARK.md
chargefuzz report --out report-out   # report.html + findings.sarif + findings.json
```

## Option 2 — Docker

```bash
docker build -t chargefuzz:1.0.0 .
docker run --rm chargefuzz:1.0.0 --help
docker run --rm chargefuzz:1.0.0 attack
docker run --rm chargefuzz:1.0.0 attack --vulnerable
```

Keep reports on the host by mounting a directory over `/work/report-out`
(the image runs as a non-root user; `/work` is its writable home):

```bash
docker run --rm -v "$PWD/report-out:/work/report-out" \
    chargefuzz:1.0.0 report --out report-out
# PowerShell: -v "${PWD}\report-out:/work/report-out"
```

Fuzzing a CSMS running on your host from inside the container: the
container's `127.0.0.1` is itself, not your host. Use the Compose lab
below (preferred), or address the host explicitly — which is a
non-localhost target and therefore needs the permission flag:

```bash
docker run --rm --add-host=host.docker.internal:host-gateway \
    chargefuzz:1.0.0 fuzz-url ws://host.docker.internal:8765 \
    --i-have-written-permission
```

> **Honest status:** the Dockerfile was written and reviewed carefully
> but **not build-tested on the authoring machine (no Docker there)**.
> Your first `docker build` is the real test. The image is
> `python:3.12-slim`, multi-stage (wheel built in stage 1, installed
> into a clean slim runtime), non-root user, `ENTRYPOINT ["chargefuzz"]`,
> healthcheck = `chargefuzz --help`.

## Option 3 — Windows PC lab (Docker Desktop + Compose)

This is the full lab: real production CSMS targets (SteVe, CitrineOS)
plus ChargeFuzz itself, all on your own machine. Target details,
credentials, and image-verification status are in
[lab/LAB.md](lab/LAB.md) — read its safety section first.

1. Install **Docker Desktop** (WSL2 backend) and start it; wait until
   it reports the engine is running.
2. Clone the repo and open PowerShell in it:

   ```powershell
   git clone https://github.com/codezxsWIN/ms_ev_fuzz.git
   cd ms_ev_fuzz\lab
   ```

3. Start **one** target profile (first boot can take minutes):

   ```powershell
   docker compose --profile citrine up -d     # or: steve / everest
   docker compose ps
   docker compose logs -f citrine
   ```

4. Run ChargeFuzz against it. The `fuzz` profile builds the image from
   the repo-root `Dockerfile`; the default command is
   `fuzz-url ws://citrine:8081 --i-have-written-permission`
   (compose-internal DNS name ⇒ non-localhost ⇒ flag required, even
   though this is your own authorized lab network):

   ```powershell
   docker compose --profile citrine --profile fuzz run --rm chargefuzz
   ```

   Other runs — override the command after the service name:

   ```powershell
   # SteVe target
   docker compose --profile steve --profile fuzz run --rm chargefuzz `
       fuzz-url ws://steve:8180/steve/websocket/CentralSystemService `
       --i-have-written-permission

   # Self-tests, no target needed
   docker compose --profile fuzz run --rm chargefuzz attack
   docker compose --profile fuzz run --rm chargefuzz attack --vulnerable

   # Report (lands in <repo>\report-out on the host)
   docker compose --profile fuzz run --rm chargefuzz report --out report-out
   ```

   Alternatively run ChargeFuzz natively against the localhost-published
   ports (no permission flag needed — these *are* localhost):

   ```powershell
   chargefuzz fuzz-url ws://127.0.0.1:8081
   chargefuzz fuzz-url ws://127.0.0.1:8180/steve/websocket/CentralSystemService
   ```

5. Stop the lab (`-v` also wipes the target databases):

   ```powershell
   docker compose --profile citrine down
   ```

Notes: SteVe may need charge boxes `STATION-A` / `STATION-B` and idTag
`TAG-A` registered in its manager UI first; CitrineOS stations may need
provisioning via its API. See [lab/LAB.md](lab/LAB.md). The lab images
were named/verified from upstream docs but **not pull-tested** on the
authoring machine.

## Example engagement workflow

1. **Permission.** Get written authorization naming the target, scope,
   and window. For your own lab, the target is yours — still write down
   what you're testing and why.
2. **Baseline.** Prove the tool behaves before trusting it on a target:

   ```bash
   chargefuzz attack                # expect: all blocked
   chargefuzz attack --vulnerable   # expect: attacks succeed
   ```

3. **Attack / fuzz the target** (localhost example; add
   `--i-have-written-permission` for any non-localhost target you are
   authorized to test):

   ```bash
   chargefuzz fuzz-url ws://127.0.0.1:8081
   chargefuzz campaign --strategy auth-binding --budget 200
   ```

4. **Report.** Generate the evidence pack:

   ```bash
   chargefuzz report --out report-out
   ```

   - `report-out/report.html` — human-readable report for the client /
     vendor / your own notes.
   - `report-out/findings.sarif` — SARIF 2.1.0 for CI / code-scanning
     ingestion (e.g. GitHub code scanning upload, or any SARIF viewer).
   - `report-out/findings.json` — machine-readable findings with
     replayable sequences.
5. **Gate CI on the exit code** (below) and archive the SARIF/JSON as
   build artifacts. Re-run after fixes; a clean run should exit `0`.
6. **Disclose responsibly** if the target isn't yours alone
   ([SECURITY.md](SECURITY.md)).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Clean — ran successfully, no findings (all attacks blocked). |
| `1` | Findings — at least one attack succeeded against the target. |
| `2` | Error — bad arguments, unreachable/refused target, or other failure; no verdict. |

Example CI gate:

```bash
chargefuzz fuzz-url ws://127.0.0.1:8081 --json > findings-run.json
code=$?
[ "$code" -eq 1 ] && echo "findings present" && exit 1
[ "$code" -eq 2 ] && echo "run errored, no verdict" && exit 2
```

(Note: `attack --vulnerable` and other deliberately-vulnerable-mock runs
demonstrate findings on purpose; treat their exit code accordingly in
scripts.)

## `--json` mode

Where supported, `--json` prints a single machine-readable JSON document
to stdout instead of the human table — parse that, not the table:

```bash
chargefuzz attack --json
chargefuzz fuzz-url ws://127.0.0.1:8081 --json
```

Human warnings (including the permission warning) go to stderr, so
stdout stays parseable. Check `chargefuzz <command> --help` for the
exact flags your build supports.

## Configuration file and environment variables

Settings resolve in this order: **CLI flag > environment variable >
config file > built-in default**.

| Env var | Purpose | Example |
|---|---|---|
| `CHARGEFUZZ_CONFIG` | Path to a config file to load | `CHARGEFUZZ_CONFIG=./chargefuzz.toml` |
| `CHARGEFUZZ_TIMEOUT` | Per-connect / per-OCPP-call timeout, seconds (default `5`) | `CHARGEFUZZ_TIMEOUT=10` |
| `CHARGEFUZZ_RETRIES` | Connect retries after the first attempt (default `2`) | `CHARGEFUZZ_RETRIES=0` |
| `CHARGEFUZZ_LOG_LEVEL` | Log verbosity (`DEBUG`/`INFO`/`WARNING`/`ERROR`/`CRITICAL`, default `INFO`) | `CHARGEFUZZ_LOG_LEVEL=DEBUG` |

```bash
CHARGEFUZZ_TIMEOUT=5 CHARGEFUZZ_LOG_LEVEL=DEBUG chargefuzz attack
```

The config file is TOML (Python 3.11+, via stdlib `tomllib`) or JSON,
chosen by extension. Keys are `timeout`, `retries`, `log_level`, flat or
nested under a `[chargefuzz]` table:

```toml
# chargefuzz.toml
timeout = 5.0
retries = 2
log_level = "INFO"
```

Point at it with `CHARGEFUZZ_CONFIG=./chargefuzz.toml` (or the CLI
config flag, if your build has one). An explicitly named config file
that is missing or unparseable is an error, never a silent fallback to
defaults; unknown keys are ignored.

In Docker/Compose, set the same variables with `-e` /
`environment:` (the Compose `chargefuzz` service already sets
`CHARGEFUZZ_LOG_LEVEL=INFO` and shows the others commented out).

> If a variable above has no effect in your build, check
> `chargefuzz --help` / the release notes for that build — config
> support landed alongside the 1.0.0 hardening pass, and flag/env
> names are the contract, not internal defaults.

## Building release artifacts

```bash
python3 -m venv .venv && .venv/bin/pip install build
.venv/bin/python -m build          # -> dist/*.whl and dist/*.tar.gz
```

Verify the wheel in a clean environment, outside the repo, before
shipping it:

```bash
python3 -m venv /tmp/cf-clean-venv
/tmp/cf-clean-venv/bin/pip install dist/chargefuzz-1.0.0-py3-none-any.whl
cd /tmp
/tmp/cf-clean-venv/bin/chargefuzz --help
/tmp/cf-clean-venv/bin/chargefuzz attack
/tmp/cf-clean-venv/bin/chargefuzz attack --vulnerable
```

## Troubleshooting

- **`chargefuzz: command not found`** — the venv isn't activated or its
  `bin`/`Scripts` isn't on `PATH`; call it by full path.
- **Refused non-localhost target** — working as designed. If (and only
  if) you hold written permission for that target, add
  `--i-have-written-permission`.
- **Connection refused in Compose** — target profile not up yet, or
  still booting; check `docker compose ps` and its logs. The
  `chargefuzz` service's `depends_on` is optional on purpose (so
  self-tests don't drag a CSMS up with them).
- **Report files owned by root / unwritable** — the container user is
  non-root; make sure the host directory you mount over
  `/work/report-out` is writable.
