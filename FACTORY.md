# FACTORY.md

## What this factory is
A three-seat coding-agent band in Band Desktop that takes one written job
brief, plans it into verifiable stages, builds it stage by stage, and
independently checks each stage before the next begins. The mandates are
generic: they describe roles and handoffs, never the current job. Point the
same three mandates at a different brief and the factory runs the same way.

## Seats
| Seat | Mandate | Owns | Hands to |
|---|---|---|---|
| Planner | mandates/planner.md | decomposition, sequencing, stage ledger | Builder |
| Builder | mandates/builder.md | implementation of one stage at a time | Checker |
| Checker | mandates/checker.md | independent verification, evidence | Planner |

All three seats run the same harness (Google Antigravity, via Band
Desktop's ACP runtime) so any seat can be re-pointed at another model pool
without changing the factory. The mandates name the harness, model and
effort each seat runs; the only human inputs during the submitted run were
one dispatch message per stage plus infrastructure notes when quota pools
or the local daemon died (no steering, no debugging hints, no code).

## How a job runs
1. The stage brief is dispatched into the room unchanged, with the spec
   path, the result repository path, and the deliverable shape.
2. Planner posts acceptance criteria, constraints, and the sub-stage list,
   then hands one sub-stage at a time to Builder.
3. Builder implements, runs its own check, commits in small described
   steps, and hands Checker the commit, the run instructions and the exact
   proving command.
4. Checker re-runs everything from clean state, offline, following only
   Builder's written instructions, and reports pass/fail with verbatim
   evidence. Failures loop back to Builder with the failing evidence
   attached; two failed rounds on the same sub-stage trigger a re-plan,
   not a third identical retry.
5. Planner posts the final stage ledger when Checker passes. Only then is
   the next stage dispatched.

## Design choices and what they cost
- **One stage in flight.** Slower than parallel seats, but every handoff
  carries the whole task and the ledger is unambiguous about what passed.
- **Checker never fixes.** Verification stays independent; a defect is
  only closed by Builder's fix plus a check that would have caught it.
- **Evidence over claims.** A pass without the command and observed output
  does not count, which makes the room log itself the audit trail.
- **Generic mandates, specific dispatch.** The mandates contain no track
  vocabulary; everything job-specific lives in the dispatch message and
  the spec file it points at.
- **Small commits under `stage-N/` only.** Infrastructure files (daemon
  log, mandates, progress log) are committed separately by the operator,
  so seat-authored code is distinguishable in history.

## How the factory catches and recovers from bad work
- Stage 1, S1.2: Checker failed Builder's first version on exact integer
  coercion semantics; Builder fixed the root cause and Checker re-passed.
- Stage 1, S1.3: Checker failed an HTTP/1.1 keep-alive bug (unread body
  on error responses); fixed and re-passed. Both reworks are in the room
  log and the commit history.
- Stage 4, S4.1: Checker failed a wrong `via` on historical reads after a
  late scan; Builder fixed it with a regression check and re-passed.
- Stage 4, S4.3: Checker found pre-history `opened_day` being dropped
  after a version upgrade plus late scan (5x risk drift); Builder
  preserved it, added two-hop upgrade regression tests, and re-passed.
- Quota exhaustion: when a model pool ran dry mid-stage, seats were
  switched to another pool (see below) and nudged to resume from the
  uncommitted working tree, which was preserved, never discarded.
- Daemon/relay death: the local Band daemon and its CONNECT relay died
  several times from service restarts; each time they were restored and
  seats reconnected before work resumed. One queued message could not be
  re-delivered after a restart, so a single infrastructure nudge asked
  Checker to continue its recheck — no stage job change.

## Models, time and spend
Seats ran Google Antigravity (ACP) throughout. Because Antigravity is not
Claude Code or Codex, seat usage does not appear in `usage.json`; it is
reported here instead, per the participant guide. `usage.json` was still
generated with `python -m harness usage` on 2026-12-21 (harness check
passed: gates 1, 2 and the mandate part of gate 4) and records 0 Claude
Code/Codex sessions and no models, which is the expected result for
Antigravity seats.

- Main model: `gemini-4-neon-high` (Stages 1-2 and the Stage 3 resume).
- Brief quota-driven switches during Stage 3: `claude-sonnet-5-5`,
  then `gemini-4-carbon`, then `gemini-4-hydrogen`, each stopped when its
  pool was exhausted; work resumed on `gemini-4-neon-high` after the
  weekly quota reset on 2026-12-21.
- Spend: seats ran on a flat-rate subscription's quota pools, not
  per-token billing, so there is no per-token invoice to report. The
  binding cost was quota: the Gemini weekly pool and the Claude weekly
  pool were both exhausted mid-Stage-3, pausing the run from
  2026-12-18 03:51 JST until the 2026-12-21 07:40 JST reset.
- Measured stage time (dispatch to Planner ledger, room log):
  Stage 1 about 71 minutes (2026-12-17 20:02-21:13 JST, two reworks);
  Stage 2 about 43 minutes (21:16-21:59 JST, zero rework);
  Stage 3 dispatched 22:01 JST, S3.1 passed before the quota pause,
  resumed 2026-12-21 07:49 JST and completed 09:18 JST (S3.2-S3.4 in
  about 89 minutes of seat time after the resume). Stage 4 was
  dispatched 2026-12-21 09:18 JST, built through S4.4 by 14:13 JST
  across two 5-hour quota pauses (09:25-12:50 and 14:14-17:51 JST),
  and Checker-passed at 18:15 JST. Seat-active time for Stage 4 was
  roughly 2 hours 40 minutes excluding quota pauses and one egress
  outage. Note delivery time as read from the room log includes
  quota pauses.

## Guardrails
- No human steering during the run; assumptions are stated in-room.
- Reproducible from a clean container with no outbound network.
- No secrets in the repository; configuration via environment variables.
- Small described commits; every stage check is a runnable command.

## This run
- Job: Exposure backend, four stages (engine / persistence / real-time
  scale / production reliability), one `stage-N/` folder per stage.
- Stages passed: all four stages complete and Checker-passed
  (Stage 3 ledger 2026-12-21 09:18 JST; Stage 4 S4.1 `671ae05`,
  S4.2 `dc4e9b9`, S4.3 `a95213b`, S4.4 `08918eb`, final verdict
  2026-12-21 18:15 JST, 0 blocking defects). Docker/Chromium were not
  available on the operator VM, so Dockerfiles were structurally
  verified plus clean container-layout boots; a real `docker build`
  was not run locally.
- Room export: `room.json` at the repository root, downloaded from the
  Band console after the run (refreshed at the end).
- Video: https://youtu.be/uX4JCHewJyw (v3, 2:42, public); clean render
  of the real Band room log with seat handoffs and Checker verdicts,
  narrated in the operator's own cloned voice, colloquial English.
  v2 is superseded: its room frames came from a page-print export with
  overlapping text.
- Submitted to the event hub as team "Three-Seat Exposure Band" (all six
  steps complete; confirmation: "Submitted. You can still change it until
  the window closes.").
