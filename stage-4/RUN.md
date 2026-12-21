# Exposure — Stage 4 Service & Dashboard

Zero-dependency Python 3.12 stdlib + SQLite (`WAL`, `synchronous=FULL`, `foreign_keys=ON`) HTTP backend and self-contained browser dashboard implementing the Exposure Stage 4 specification (plus continuing Stages 1–3):

- **4-ecosystem version engine & dependency graph** (`plain`, `wren`, `heron`, `crane`), release `requires`, and exposure `via` top-level reachability
- **Advisory amendments & withdrawals** (`POST /advisories/{id}/amendments`, `POST /advisories/{id}/withdrawal`, `amended_day`, `withdrawn_day`, `409 withdrawn`) with durable `(day, seq)` revision history
- **Late exploits (`since`)** (`POST /advisories/{id}/exploited` with optional `since` from `published_day` to `day`, `409 before_publication`)
- **Late scans & moment-ordered exposures** (`POST /deployments/{id}/scans` up to 14 days below the highest accepted `day`, `min_scan_day` upgrade floor, exact `(day, seq)` exposure interval replay, and dynamic Rule-5 `fix_by` using severity on the day read)
- **Bitemporal historical reads (`as_of` + `known`)** on `GET /exposures` and `GET /summary` (`known` from `max(as_of, min_known_day)` to highest accepted `day`), plus `as_of` on `GET /deployments/{id}` (`min_as_of_day` floor)
- **Accepted risk** (`POST /acceptances`, `accepted_until` on every exposure, `overdue=false` and `weight=0` while accepted without changing `open_exposures` or `exploited_open`)
- **Stage-4 acceptance-aware dependency planner** (`POST /plans` enforcing Rules 3 & 4, excluding exposures accepted on the plan's day from Rule 4, handling expiring acceptances, failed upgrades, shared slots, yanked releases, and freezes)
- **v4/v3/v2/v1 state transfer & upgrade floors** (`GET /_test/export` v4 with SHA-256 checksum; atomic `POST /_test/import` returning `204` for v4, v3, v2, and v1 snapshots with verbatim §12 idempotency replays, preserving `min_as_of_day` and setting `min_known_day = min_scan_day = imported_highest` on v3 imports, and setting all three floors to `imported_highest` on v2/v1 imports)
- **Self-contained operations dashboard** (`GET /dashboard`, zero external hosts, full Stage-2/3 `data-testid` contract plus Stage-4 `Known day` (`dashboard-known`) and `Accepted` (`exposure-{dep}/{adv}-accepted`) column)

No external packages and no outbound network calls at build or run time.

## Build and Run with Docker

From the `stage-4/` directory:

```sh
docker build -t exposure-stage4 . && docker run --rm --name exposure-stage4 -e PORT=8080 -p 8080:8080 exposure-stage4
```

To test zero outbound network access and crash-safe persistence across container restarts and `SIGKILL`:

```sh
docker build -t exposure-stage4 .
docker run -d --name exposure-stage4 --network none -e PORT=8080 exposure-stage4
# Or with host port mapping and persistent named container across kill/restart:
docker run -d --name exposure-stage4-local -e PORT=8080 -p 8080:8080 exposure-stage4
docker kill exposure-stage4-local && docker start exposure-stage4-local
```

State is persisted inside `/data/exposure.db` (honoring `DATA_DIR`), which survives container restarts and `SIGKILL`.

> **Environment note:** Neither a Docker daemon nor Chromium/Playwright is installed on the build VM used during development. Accordingly, `Dockerfile` and `.dockerignore` were verified structurally while clean container-layout execution (`COPY exposure` into a fresh `/app/exposure` directory, `python3 -S -m exposure` with `HOST`/`PORT`/`DATA_DIR`, `SIGKILL` persistence, and `unshare -rn` network isolation) was verified live, and the embedded JavaScript of `GET /dashboard` was executed live via Node.js (`DOM` + `fetch`) against the running `stage-4/` HTTP server.

## Direct Run (Python 3.12 stdlib, no external dependencies)

From the `stage-4/` directory:

```sh
HOST=0.0.0.0 PORT=8080 DATA_DIR=./data python3 -m exposure
```

## Configuration (Environment Variables)

| Variable | Default | Description |
|---|---|---|
| `HOST` | `0.0.0.0` | Interface address to bind |
| `PORT` | `8080` | TCP port to listen on (honors `-e PORT=<port>`) |
| `DATA_DIR` | `./data` (`/data` in Docker) | Directory for crash-safe SQLite database (`exposure.db`) |

## Health Check & Operations Dashboard

```sh
curl -fsS http://127.0.0.1:8080/health
# -> {"status":"ok"}
```

Open the self-contained operations dashboard (unauthenticated, zero external host requests) in a browser:

```text
http://127.0.0.1:8080/dashboard
```

Enter the ops token to view live fleet summary and open exposures (including `Via` top-level packages and `Accepted` windows), filter by ecosystem, supply an optional `As of day` to inspect past end-of-day fleet state, or combine `As of day` with `Known day` to inspect bitemporal knowledge.

## Verification Checks

Run all 4 clean-state Stage 4 verification suites from the repository root (with zero outbound network via `unshare -rn` and stdlib-only isolation via `python3 -S`):

```sh
PYTHONDONTWRITEBYTECODE=1 unshare -rn sh -c 'ip link set lo up && \
  python3 -S stage-4/checks/check_s4_1.py && \
  python3 -S stage-4/checks/check_s4_2.py && \
  python3 -S stage-4/checks/check_s4_3.py && \
  python3 -S stage-4/checks/check_s4_4.py'
```

Or directly from `stage-4/`:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -S checks/check_s4_1.py && \
PYTHONDONTWRITEBYTECODE=1 python3 -S checks/check_s4_2.py && \
PYTHONDONTWRITEBYTECODE=1 python3 -S checks/check_s4_3.py && \
PYTHONDONTWRITEBYTECODE=1 python3 -S checks/check_s4_4.py
```
