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
