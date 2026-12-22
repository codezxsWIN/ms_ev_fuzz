# ChargeFuzz Docker lab (Windows / Docker Desktop)

Run real production CSMS software locally and point ChargeFuzz at it.
This is the roadmap step beyond the mock + `ocpp`-library target
(see ../REAL_TARGET.md).

## Safety — read first

- **Localhost only, always.** Every port in `docker-compose.yml` is bound
  to `127.0.0.1`. Do not change that: these stacks ship default
  credentials (e.g. SteVe manager `admin:1234` in the EVerest image,
  CitrineOS Postgres `citrine:citrine`) and unauthenticated OCPP ports.
  Exposing them to your LAN/internet would let anyone control the lab.
- **Never fuzz live chargers or third-party networks.** Only targets you
  run yourself, on your own machine. See ../SECURITY.md.
- Found a real bug? Responsible disclosure to the project first
  (../SECURITY.md), not a public post.

## Setup (one time)

1. Install Docker Desktop (WSL2 backend) and start it.
2. In PowerShell, from the repo root:

```powershell
cd lab
docker compose --profile steve up -d      # or: citrine / everest
docker compose ps                          # wait until containers are up
docker compose logs -f steve               # first boot can take minutes
```

Stop with `docker compose --profile steve down` (add `-v` to wipe the DB).

## Targets and ChargeFuzz commands

ChargeFuzz appends `/<station-id>` to the URL you give `fuzz-url`, and
refuses non-localhost URLs.

### SteVe — OCPP 1.6 CSMS

- Manager UI: http://127.0.0.1:8180/steve/manager (EVerest image login
  `admin:1234`; change it if you keep the lab around).
- Register charge boxes `STATION-A` and `STATION-B` in the manager first
  if SteVe rejects unknown charge box ids, and add an idTag `TAG-A`.
- Fuzz it:

```powershell
python -m chargefuzz fuzz-url ws://127.0.0.1:8180/steve/websocket/CentralSystemService
```

### CitrineOS — OCPP 1.6 / 2.0.1 / 2.1 CSMS

- HTTP API/docs: http://127.0.0.1:8080/docs
- Fuzz the unsecured WebSocket (security profile 0, speaks OCPP 1.6):

```powershell
python -m chargefuzz fuzz-url ws://127.0.0.1:8081
```

- Stations may need provisioning via the API/operator UI before
  BootNotification is accepted — check `/docs` if attacks error out.
- **Supported route if the minimal compose pair doesn't boot:** clone
  citrineos-core and use upstream's own stack, which pulls the published
  ghcr.io images plus Hasura/operator UI:

```powershell
git clone https://github.com/citrineos/citrineos-core
cd citrineos-core; pnpm install; pnpm citrine        # --solo = server only
```

### EVerest — charger simulator (client, not a fuzz target)

EVerest simulates a charging station; it connects *to* a CSMS. Use it to
watch a realistic charger talk to SteVe/CitrineOS, or point it at
ChargeFuzz's own mock to see what a real charger sends:

```powershell
python -m chargefuzz serve --port 8765 --vulnerable   # mock CSMS
# then set EVEREST_TARGET_URL=ws://host.docker.internal:8765/cp001
docker compose --profile everest up -d
```

Simulator UI (Node-RED): http://127.0.0.1:1880/ui/ when bundled.
The full supported demo is the EVerest/everest-demo repo (3 containers);
CitrineOS also wraps it: `pnpm citrine --everest` in citrineos-core.

### Sanity check without Docker

```powershell
python -m chargefuzz attack                 # secure mock: all blocked
python -m chargefuzz attack --vulnerable    # vulnerable mock: all succeed
python -m chargefuzz report --out report-out
python lab\real_csms.py                     # then fuzz-url ws://127.0.0.1:8765
```

## Image verification status (honest)

Checked against upstream docs on 2026-12-22; **none of these images were
pull-tested** on the build machine (no Docker there), so first boot on
your PC is the real test. Report back what actually starts.

| Image | Status |
|---|---|
| `ghcr.io/everest/everest-dev-environment/steve:docker-images-v0.1.0` + `mariadb:10.4.30` | Named in EVerest's (deprecated) Docker-setup docs, ports 8180/8443, login admin:1234. **Tag unverified** — may be stale. Upstream steve-community/steve publishes no official image; its repo compose builds from source (`docker compose up -d` in a steve clone, UI on localhost:8180) — that's the fallback. |
| `ghcr.io/citrineos/citrineos-server:latest` | Image name verified from CitrineOS docs/compose references; ports 8080/8081/8082 and Postgres `citrine:citrine` verified from their running guide. `latest` is a floating tag; **exact env/service requirements of the minimal pair unverified** — upstream `pnpm citrine` is the supported stack. |
| `ghcr.io/everest/everest-demo/manager:2025.6.1-dt-esdp` | Image name + this tag verified from CitrineOS "Testing with EVerest" docs (`EVEREST_IMAGE_TAG`, target `ws://host.docker.internal:8081/cp001`, UI :1880). **Standalone boot unverified** — upstream demo runs manager + Node-RED + MQTT together. Note: `:main` tag is an old 2023 build; don't use it. |
| `ghcr.io/everest/containers/mosquitto:docker-images-v0.1.0` | Named in current EVerest docs. Tag not pull-tested. |
| `postgis/postgis:16-3.4` | Standard PostGIS image; CitrineOS requires PostGIS-enabled Postgres. Exact version pairing unverified. |
