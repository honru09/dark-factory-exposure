# Exposure — Stage 3 Service & Dashboard

Zero-dependency Python 3.12 stdlib + SQLite (`WAL`, `synchronous=FULL`, `foreign_keys=ON`) HTTP backend and self-contained browser dashboard implementing the Exposure Stage 3 specification:

- **4-ecosystem version engine** (`plain`, `wren`, `heron`, `crane`) with exact canonical equivalence and range matching
- **Release `requires` & exposure `via`** top-level reachability per deployment/ecosystem
- **End-of-day historical views (`as_of`)** across `GET /deployments/{id}`, `GET /exposures`, and `GET /summary`, with persistent `min_as_of_day` floor enforcement after upgrades
- **Dependency-aware coordinated `POST /plans`** enforcing exact Rules 3 & 4 (shared slots, yanked releases, freezes, simultaneous deployment upgrades, exact arbitrary-precision integer scoring)
- **v3/v2/v1 state transfer** (`GET /_test/export` v3, atomic `POST /_test/import` accepting Stage-3 v3, Stage-2 v2, and Stage-1 v1 exports with verbatim §12 replays)
- **Self-contained operations dashboard** (`GET /dashboard`, zero external hosts, full Stage-2 `data-testid` contract plus Stage-3 `via` display and optional `as_of` day selector)

No external packages and no outbound network calls at build or run time.

## Build and Run with Docker

From the `stage-3/` directory:

```sh
docker build -t exposure-stage3 . && docker run --rm --name exposure-stage3 -e PORT=8080 -p 8080:8080 exposure-stage3
```

To test zero outbound network access and crash-safe persistence across container restarts and `SIGKILL`:

```sh
docker build -t exposure-stage3 .
docker run -d --name exposure-stage3 --network none -e PORT=8080 exposure-stage3
# Or with host port mapping and persistent named container across kill/restart:
docker run -d --name exposure-stage3-local -e PORT=8080 -p 8080:8080 exposure-stage3
docker kill exposure-stage3-local && docker start exposure-stage3-local
```

State is persisted inside `/data/exposure.db` (honoring `DATA_DIR`), which survives container restarts and `SIGKILL`.

> **Environment note:** Neither Docker nor Chromium/Playwright is installed on the build VM used during development. Accordingly, `Dockerfile` and `.dockerignore` were verified structurally while clean container-layout execution (`COPY exposure` into a fresh `/app` directory, `python3 -S -m exposure` with `HOST`/`PORT`/`DATA_DIR`, `SIGKILL` persistence, and `unshare -rn` network isolation) was verified live, and the embedded JavaScript of `GET /dashboard` was executed live via Node.js (`DOM` + `fetch`) against the running `stage-3/` HTTP server.

## Direct Run (Python 3.12 stdlib, no external dependencies)

From the `stage-3/` directory:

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

Enter the ops token to view live fleet summary and open exposures (including `Via` top-level packages), filter by ecosystem, or supply an optional `As of day` to inspect past end-of-day fleet state.

## Verification Checks

Run all 8 clean-state Stage 3 & Stage 2 regression verification suites from `stage-3/`:

```sh
python3 checks/check_s3_1.py && python3 checks/check_s3_2.py && python3 checks/check_s3_3.py && python3 checks/check_s3_4.py && \
python3 checks/check_s2_1.py && python3 checks/check_s2_2.py && python3 checks/check_s2_3.py && python3 checks/check_s2_4.py
```

Or with zero outbound network (`unshare -rn`) and stdlib-only isolation (`python3 -S`):

```sh
unshare -rn bash -c 'ip link set lo up && set -e && for s in check_s3_1.py check_s3_2.py check_s3_3.py check_s3_4.py check_s2_1.py check_s2_2.py check_s2_3.py check_s2_4.py; do python3 -S "checks/$s"; done'
```
