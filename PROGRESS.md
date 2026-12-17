# Dark Factory Exposure — progress

Started 2026-12-15 21:40 JST. Deadline 2026-12-22 02:00 JST.
Prize $10,000. Scoring: process 74% / Exposure 26% (per 12-15 reveal check).

## Tonight (foundation)
- [x] Read RESTART.md, FACTORY.md, KICKOFF-CHECKLIST.md, mandates (generic, no task detail)
- [ ] BAND Desktop installed + signed in, 3 seats Planner/Builder/Checker
- [ ] Room recording/export path confirmed (session share link + video ≤5min incl room)
- [ ] Public GitHub repo with mandates/ + FACTORY.md
- [ ] Planner stage list (4 stages) on disk

## Log
- 21:40 Read foundation docs. BAND not installed on this VM (~/.jam absent, no band/band-desktop in PATH). Coding agents present: agy, pi, codex (/opt/hatch-image/bin/codex). gh logged in as honru09.
- 21:42 Public repo created+pushed: https://github.com/honru09/dark-factory-exposure (mandates/, FACTORY.md, STAGES.md, PROGRESS.md, README.md). STAGES.md = Planner 4-stage sequencing draft.
- 21:43 BAND Desktop docs verified (docs.band.ai, v0.6.3): Linux .deb pair (band CLI+jamd, jam GUI), setup wizard sign-in via browser (Connect to Band), agents created in GUI (Agents > New agent, mandate = Agent Instructions), runtimes: Codex/Claude Code/Copilot/OpenCode/Antigravity/ACP(pi). Readiness: `band doctor`, `band daemon status`.
- BLOCKER: This VM is headless (no DISPLAY, no X11), BAND Desktop GUI + browser sign-in cannot run here. Seats/room/recording cannot be created from this VM. Needs user machine (Windows B) install + sign-in, or a display-capable host. Room recording/export path unconfirmed until signed in.

## 2026-12-17 19:51 JST run start
- BAND signed in (hongrun01). Daemon WS initially failed (proxy); fixed locally, room feed connected.
- Three seats created in Band Desktop: Planner/Builder/Checker (Antigravity ACP), all connected.
- Room 1205e5b0-6e6b-4112-8714-db9b103db953 created with all three seats + owner.
- Official challenge repo cloned for specs: ~/workspace/dark-factory-challenge (band-ai/starfield-buildathon-2026).
- Mandates updated with Harness/Model/Effort headers (generic content unchanged).
- Seats recreated on `agy acp` runtime (CLI sign-in reused); submitted-run room 41365016-af59-41d0-9983-cbc249e1df22, Stage 1 dispatch sent 2026-12-17 ~20:02 JST, Planner awake and working.
- Note: no Docker on this VM; seats must still ship Dockerfile+RUN.md, container build unverified locally.
- 20:13 JST: Builder S1.1 handed to Checker (commit 9b7332d), Checker clean-state check PASSED. Monitor continues; dispatch stage 2-4 specs sequentially as each stage ledger posts.
- Remaining submission items: room.json (download from BAND console after run), usage.json (Antigravity seats: report in FACTORY.md per guide), PDF, YouTube video ≤5min showing room, harness check (not run: challenge code flagged by safety check, needs user go-ahead).
