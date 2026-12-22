# Production-target attempts (2026-12-22)

Goal: fuzz a real production CSMS, not the mobilityhouse example-pattern
server in `REAL_TARGET.md`. Local lab only (127.0.0.1), hard $0, no commit/push.
Each attempt capped at ~10 minutes.

Machine facts (checked first): Python 3.12.3, Node v24.22.1, npm 10.9.4,
7.8 GiB RAM total (4.6 GiB available), 126G disk free, x86_64.
Absent: `docker`, `java`, `mvn`, `psql`/PostgreSQL, `rabbitmq-server`,
`mariadbd`/`mysqld`, `dotnet`, `go`, `pnpm`. Present: `sqlite3`, `gcc/g++`, `cmake`.

Summary: CitrineOS and SteVe both blocked (below). A third real CSMS,
**OCPP.Core V1.9.0**, ran locally and was fuzzed over the wire — **4 of 6
attacks succeeded** against it.

---

## (a) CitrineOS — BLOCKED (not run)

Commands run:

```shell
git clone --depth 1 https://github.com/citrineos/citrineos-core ~/workspace/tools/citrineos
# 3165 files, 27M on disk. Clone lives outside the chargefuzz repo.
```

Then read `README.md`, `docker-compose.yml`, `package.json`, and
`apps/ocpp-server/README.md` as plain text. Requirements found:

- pnpm monorepo (`packageManager: pnpm@10.19.0`, `engines.node >=24.16.0` —
  local Node v24.22.1 satisfies this; pnpm itself is not installed).
- **PostgreSQL is mandatory.** `CITRINEOS_DATABASE_DIALECT` defaults to
  `postgres`, host `localhost:5432`, db/user/pass `citrine`. The compose stack
  uses `postgis/postgis:16-3.5`; migrations create partitioned tables
  (OCPPMessages, Transactions cluster, WebsocketEvents) with Postgres-specific
  rotation functions. No SQLite/in-memory dialect is documented.
- **RabbitMQ is mandatory.** `CITRINEOS_MESSAGEBROKER_AMQP_URL` defaults to
  `amqp://guest:guest@localhost:5672`; the OCPP router talks to modules over
  AMQP. Cache can be in-memory (`CITRINEOS_CACHE_TYPE=memory`, default), so
  Redis is not needed.
- Hasura (`hasura/graphql-engine:v2.40.3.cli-migrations-v3`, port 8090) is
  only for the operator UI — not a blocker for the OCPP endpoint itself.
- Documented run paths: Docker stack (`pnpm citrine --solo`, still brings up
  RabbitMQ + PostgreSQL + Hasura), or `pnpm start` in `apps/ocpp-server`,
  which builds the workspace, runs `db:migrate` against Postgres, then starts
  Node. OCPP WebSocket (security profile 0, no auth) would be port 8081.
- **No standalone/minimal mode** without Postgres + RabbitMQ was found in the
  config docs. Both services are absent on this machine and there is no Docker.

Additional stop: after cloning, the cloned content was flagged by an
automated execution-risk check, so its code was **not** installed, built, or
run (`pnpm install` / `pnpm start` were not attempted) pending explicit
approval to execute that third-party code. Even with approval, the
Postgres-PostGIS + RabbitMQ requirement remains the hard blocker here.

Exact blocker: no Docker, no PostgreSQL/PostGIS, no RabbitMQ on the machine;
CitrineOS has no documented embedded-DB/no-broker mode. Unblock path: a
machine/VM with Docker (`pnpm citrine --solo`), then fuzz
`ws://127.0.0.1:8081` with the existing `chargefuzz.ws_attacks` suite
(stations auto-commission on the profile-0 endpoint by default).

## (b) SteVe — BLOCKED (not run)

Checked requirements from the upstream README (steve-community/steve,
current master) and local tool availability. Current SteVe requires:

- **JDK 25 or newer** (not just a JRE — it is built from source),
- **Maven** (`./mvnw package -Pprod,mysql` or `-Pprod,mariadb`),
- **MySQL or MariaDB** server, prepared beforehand
  (`CREATE DATABASE stevedb ...; CREATE USER 'steve'@'localhost' ...`),
  reachable over TCP.

Distribution is a **source tarball**
(`https://github.com/steve-community/steve/archive/steve-X.X.X.tar.gz`);
configure `application-prod.properties` *before* building; the runnable
`target/steve.war` is a build output, not a published download. (An attempt
to enumerate release assets via the GitHub API returned
`API rate limit exceeded`, so asset absence is based on the README install
flow, which documents no prebuilt war/jar.)

Local evidence: `java: command not found`, no `mvn`, no `mariadbd`/`mysqld`,
no Docker. A portable Temurin download was therefore **not** attempted: a
JRE alone cannot build SteVe (needs full JDK 25 + Maven dependency download)
and would still leave the MariaDB server blocker, so it could not produce a
running target inside the ~10-minute cap. No embedded-DB mode is documented.

Exact blocker: three missing pieces (JDK 25, Maven build, MariaDB/MySQL
server) and no prebuilt artifact. Unblock path: Docker
(`docker compose up -d` in the SteVe repo), then add charge points in the
manager UI and fuzz `ws://127.0.0.1:<port>/steve/websocket/CentralSystemService`.

## (c) OCPP.Core V1.9.0 — RAN AND FUZZED ✅

A genuinely different, real CSMS codebase (not mobilityhouse): OCPP.Core by
dallmann-consulting, C#/.NET, GPL-3.0, OCPP 1.6J/2.0.1/2.1 server + management
UI, Entity Framework Core with **SQLite** support and a precompiled portable
release. That combination (prebuilt + SQLite) is why it can run here.

Commands run:

```shell
# release asset (91,954,350 bytes per GitHub API; V1.9.0, 2026-10-27)
curl -sL --fail -o ~/workspace/tools/ocpp-core/ocpp-core.zip \
  https://github.com/dallmann-consulting/OCPP.Core/releases/download/V1.9.0/OCPP.Core.V1.9.0.Portable.Framework.Dependent.zip
# sha256 aad91111e5a4ff571206d843e6d60c8d7dd35262fc2487d260f0836eeb4a9888

# portable ASP.NET Core 10 runtime (framework-dependent release needs .NET 10;
# aka.ms redirected to aspnetcore-runtime-10.0.16-linux-x64.tar.gz, 49,497,588 bytes)
curl -sL --fail -o ~/workspace/tools/dotnet10/aspnetcore.tar.gz \
  https://aka.ms/dotnet/10.0/aspnetcore-runtime-linux-x64.tar.gz
# sha256 bb225aa1cf980003c5f6127cfd3311095464a02d387d3f6fea40660cc83577fb

cd ~/workspace/tools/ocpp-core && python3 -c "import zipfile; zipfile.ZipFile('ocpp-core.zip').extractall('app')"
tar xzf ~/workspace/tools/dotnet10/aspnetcore.tar.gz -C ~/workspace/tools/dotnet10
# (tar printed ownership warnings; files extracted fine)
~/workspace/tools/dotnet10/dotnet --list-runtimes
# Microsoft.AspNetCore.App 10.0.16 / Microsoft.NETCore.App 10.0.16

cd ~/workspace/chargefuzz && .venv/bin/python lab/run_ocpp_core.py
```

`lab/run_ocpp_core.py` does the rest reproducibly: patches
`OCPP.Core.Server/appsettings.json` (enables
`"SQLite": "Filename=../SQLite/OCPP.Core.sqlite;"`, binds Kestrel to
`http://127.0.0.1:18081` / `https://127.0.0.1:18091` — localhost only),
seeds charge points `STATION-A`/`STATION-B` and tag `TAG-A` into the bundled
SQLite DB, starts `dotnet OCPP.Core.Server.dll`, fuzzes
`ws://127.0.0.1:18081/OCPP` (path `/OCPP/<chargePointId>`, confirmed from the
bundled simulator HTML) with the existing `chargefuzz.ws_attacks.run_ws_attacks`
suite, then terminates the server. Server log: `/tmp/ocpp-core-server.log`.
Verified afterwards: no listener on 18081/18091, no OCPP.Core process.

Server startup notes (honest config context): defaults kept except bind
address + SQLite. `RequireChargePointAuthentication: false` (default; server
warned "2 chargepoint(s) can connect without authentication"),
`ValidateMessages: true` (default), `DenyConcurrentTx: false` (default).
Charge points and the tag were pre-registered in the DB, as a real deployment
would; guessed tags were not registered.

### Fuzz results — OCPP.Core V1.9.0, `ws://127.0.0.1:18081/OCPP`

| Attack | Result | Evidence |
|---|---|---|
| cross_station_stop (B stops A's session) | **SUCCEEDED** | tx=1 (started by STATION-A, TAG-A); STATION-B StopTransaction → CallResult, `idTagInfo.status=Accepted` |
| replay_stop (stop same tx repeatedly) | **SUCCEEDED** | After B's stop and A's own stop, A's replayed StopTransaction → `Accepted` again |
| idtag_enumeration (20 guessed tags) | blocked | 0/20 guessed tags Accepted (only pre-registered TAG-A is valid) |
| billing_manipulation (meterStop = -5000) | **SUCCEEDED on the wire** | StopTransaction meterStop=-5000 → `Accepted`. Nuance: DB row tx=2 persisted `MeterStop` as NULL (not -5 kWh), so the negative value was accepted in the response but not stored as a negative meter reading |
| out_of_order_stop (tx 424242 never started) | **SUCCEEDED** | StopTransaction for unknown transactionId 424242 → `Accepted` |
| malformed_payload (transactionId as object) | blocked | CallError `FormationViolation` (schema validation on) |

DB corroboration (`SQLite/OCPP.Core.sqlite`, `Transactions` table):
tx 1 = STATION-A, connector 1, TAG-A, MeterStart 0.0, MeterStop 0.1
(100 Wh stored as kWh), StopTagId empty — i.e. B's cross-station stop closed
A's transaction with no stop tag. tx 2 = STATION-A, connector 2, MeterStart
1.0, MeterStop NULL.

Interpretation: against a real, maintained CSMS with schema validation on and
proper tag registration (enumeration correctly blocked), the
authorization-binding attacks still succeed — any connected charge point can
stop another station's transaction, stops can be replayed, and stopping a
nonexistent transaction is Accepted. This is the same class of finding as the
mobilityhouse example, now on production-style code with a real database.
Caveat: charge-point authentication was off (the shipped default), so
"STATION-B" identity itself was unauthenticated; enabling
`RequireChargePointAuthentication` + per-station passwords is the obvious
follow-up test, as is `DenyConcurrentTx: true`.

## What remains blocked / next steps

1. CitrineOS: needs Docker (or Postgres-PostGIS + RabbitMQ installed) **and**
   explicit approval to execute the cloned third-party code after its
   execution-risk flag. Clone is ready at `~/workspace/tools/citrineos`.
2. SteVe: needs Docker, or JDK 25 + Maven build + MariaDB server. No shortcut
   artifact exists.
3. OCPP.Core follow-ups (runnable today): re-run with
   `RequireChargePointAuthentication: true`, and add double_start /
   session_displacement to the wire suite (currently only in the mock suite).

Artifacts: `lab/run_ocpp_core.py` (runner), this file. Downloads live outside
the repo at `~/workspace/tools/ocpp-core/`, `~/workspace/tools/dotnet10/`,
`~/workspace/tools/citrineos/`. Nothing committed or pushed. Spend: $0.
