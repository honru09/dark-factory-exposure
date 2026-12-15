# Exposure — Planner stage list (draft, to be posted in BAND room unchanged)

Job: Exposure backend — track a fleet of machines, which software runs on
them, which security advisories hit that software, and what to patch today.
Four stages per official reveal: engine / persistence / real-time scale /
production reliability. Exact spec text to be pasted into the room from the
official specs repo before Builder starts; this list is sequencing only.

## Stage 1 — Engine (core matching)
- Input: fleet inventory (machine -> installed software+versions),
  advisory feed (affected software, version ranges, severity).
- Output: service that computes per-machine exposure and a ranked
  "patch today" list; deterministic, explainable matching (version-range
  semantics stated explicitly).
- Check: seeded fixtures -> expected exposure set + ranking, runnable
  command, clean container, no outbound network.

## Stage 2 — Persistence
- Input: Stage 1 engine.
- Output: durable store for inventory/advisories/exposure state;
  restart-safe, idempotent re-ingest (same input twice = same state),
  migration/boot from empty.
- Check: ingest -> restart -> query returns identical results;
  duplicate ingest does not duplicate exposure rows.

## Stage 3 — Real-time scale
- Input: Stage 2 service.
- Output: incremental updates (new advisory / changed machine) without
  full recompute; concurrent ingest+query safety; stated scale target
  with a load fixture proving it.
- Check: concurrent writers/readers fixture, no lost updates, latency
  bound on the patch-today query at fixture scale.

## Stage 4 — Production reliability
- Input: Stage 3 service.
- Output: health/readiness, structured errors, malformed-input handling,
  graceful shutdown, config via env, clean-container build+run docs.
- Check: Checker end-to-end from fresh clone, no network: build, boot,
  seed, query, restart, query; malformed input rejected without crash.

## Not doing
- Frontend/UI beyond API responses (brief is a backend).
- Live external advisory fetching at runtime (no outbound network rule);
  feeds arrive as input data.
