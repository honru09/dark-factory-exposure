# Exposure — Stage 3 Service & Dashboard

Zero-dependency Python 3.12 stdlib + SQLite (`WAL`, `synchronous=FULL`, `foreign_keys=ON`) HTTP backend and self-contained browser dashboard implementing the Exposure Stage 3 specification (4-ecosystem version engine, shared-slot/freeze-aware/yank-aware patch planner, Stage-1 upgrade compatibility, and operations dashboard). No external packages and no outbound network calls at build or run time.

## Build and Run with Docker

From the `stage-3/` directory:

```sh
docker build -t exposure-stage3 . && docker run --rm --name exposure-stage3 -e PORT=8080 -p 8080:8080 exposure-stage3
```

To test runtime restart persistence (including abrupt kills) and zero outbound network access:

```sh
docker build -t exposure-stage3 .
docker run -d --name exposure-stage3 --network none -e PORT=8080 exposure-stage3
# Or with host port mapping and persistent named container across restart/kill:
docker run -d --name exposure-stage3-local -e PORT=8080 -p 8080:8080 exposure-stage3
docker kill exposure-stage3-local && docker start exposure-stage3-local
```

State is persisted inside `/data/exposure.db` (honoring `DATA_DIR`), which survives container restarts and `SIGKILL`.

> **Environment note:** Neither Docker nor Chromium/Playwright is installed on the build VM used during development. Accordingly, `Dockerfile` and `.dockerignore` were verified structurally while clean container-layout execution (`COPY exposure` into a fresh `/app` directory, `python3 -S -m exposure` with `HOST`/`PORT`/`DATA_DIR`, and `unshare -rn` network isolation) was verified live, and the embedded JavaScript of `GET /dashboard` was executed live via Node.js (`DOM` + `fetch`) against the running `stage-3/` HTTP server.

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

## Verification Checks

Run the full clean-state Stage 3 verification suite from `stage-3/`:

```sh
python3 checks/check_s2_1.py && python3 checks/check_s2_2.py && python3 checks/check_s2_3.py && python3 checks/check_s2_4.py && python3 checks/check_s3_1.py
```

Or with zero outbound network (`unshare -rn`) and stdlib-only isolation (`python3 -S`):

```sh
unshare -rn bash -c 'ip link set lo up && python3 -S checks/check_s2_1.py && python3 -S checks/check_s2_2.py && python3 -S checks/check_s2_3.py && python3 -S checks/check_s2_4.py'
```
