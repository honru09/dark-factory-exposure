# Exposure — Stage 1 Service

Zero-dependency Python 3.12 stdlib + SQLite (`WAL`, `synchronous=FULL`) HTTP backend implementing the Exposure Stage 1 specification. No external packages and no outbound network calls at build or run time.

## Build and Run with Docker

From the `stage-1/` directory:

```sh
docker build -t exposure-stage1 . && docker run --rm --name exposure-stage1 -e PORT=8080 -p 8080:8080 exposure-stage1
```

To test runtime restart persistence (including abrupt kills) and zero outbound network access:

```sh
docker build -t exposure-stage1 .
docker run -d --name exposure-stage1 --network none -e PORT=8080 exposure-stage1
# Or with host port mapping and persistent named container across restart/kill:
docker run -d --name exposure-stage1-local -e PORT=8080 -p 8080:8080 exposure-stage1
docker kill exposure-stage1-local && docker start exposure-stage1-local
```

State is persisted inside `/data/exposure.db` (honoring `DATA_DIR`), which survives container restarts and `SIGKILL`.

> **Environment note:** Docker is not installed on the build VM used during development, so `Dockerfile` and `.dockerignore` were verified structurally while clean container-layout execution (`COPY exposure` into a fresh `/app` directory, `python3 -S -m exposure` with `HOST`/`PORT`/`DATA_DIR`, and `unshare -rn` network isolation) was verified live.

## Direct Run (Python 3.12 stdlib, no external dependencies)

From the `stage-1/` directory:

```sh
HOST=0.0.0.0 PORT=8080 DATA_DIR=./data python3 -m exposure
```

## Configuration (Environment Variables)

| Variable | Default | Description |
|---|---|---|
| `HOST` | `0.0.0.0` | Interface address to bind |
| `PORT` | `8080` | TCP port to listen on (honors `-e PORT=<port>`) |
| `DATA_DIR` | `./data` (`/data` in Docker) | Directory for crash-safe SQLite database (`exposure.db`) |

## Health Check

```sh
curl -fsS http://127.0.0.1:8080/health
# -> {"status":"ok"}
```

## Verification Checks

Run the full clean-state Stage 1 verification suite from `stage-1/`:

```sh
python3 checks/check_s1_1.py && python3 checks/check_s1_2.py && python3 checks/check_s1_3.py && python3 checks/check_s1_4.py
```

Or with zero outbound network (`unshare -rn`) and stdlib-only isolation (`python3 -S`):

```sh
unshare -rn bash -c 'ip link set lo up && python3 -S checks/check_s1_1.py && python3 -S checks/check_s1_2.py && python3 -S checks/check_s1_3.py && python3 -S checks/check_s1_4.py'
```
