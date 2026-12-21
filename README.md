# Dark Factory — Exposure

A three-seat coding-agent factory (Planner / Builder / Checker) in Band
Desktop building the Exposure backend: fleet software inventory, security
advisory matching, and a ranked patch-today list. Each stage folder is a
complete, standalone service (Dockerfile, RUN.md, source) that builds and
serves from a clean container with no outbound network.

## How to read this repository
- `FACTORY.md` — the factory: seats, design choices, costs, failure handling
- `mandates/` — generic seat mandates (no task detail), one per seat
- `room.json` — the submitted room, downloaded unchanged from Band
- `usage.json` — harness-generated token usage (0 Claude Code/Codex
  sessions: the Antigravity seats are reported in `FACTORY.md`, as they do
  not appear in harness usage)
- `stage-1/` … `stage-4/` — one complete service per completed stage;
  each stage carries the previous one forward and widens it
- `PROGRESS.md` — operator run log (dispatches, quota pauses, ledgers)
- `STAGES.md` — initial stage sequencing draft

## Status
All four stages complete and Checker-passed (Stage 3 ledger
2026-12-21 09:18 JST; Stage 4 final verdict 2026-12-21 18:15 JST,
S4.4 `08918eb`). See `PROGRESS.md` for the stage ledgers and commit
hashes.

## Video
https://youtu.be/uX4JCHewJyw (v3, 2:42, public; clean render of the real
Band room log with seat handoffs and Checker verdicts, narrated in the
operator's own cloned voice, colloquial English. v2 is superseded: its
room frames came from a page-print export with overlapping text.)

Submitted to the event hub as team "Three-Seat Exposure Band" (all six
steps complete; confirmation: "Submitted. You can still change it until
the window closes.").
