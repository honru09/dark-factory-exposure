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
- 20:20-20:45 JST: S1.1 passed (9b7332d). S1.2 built (8f59d42), Checker FAIL (exact fix_by int64 coercion), Builder fixed a90c098, Checker PASS. S1.3 built (08e3448, planner quarter loss 78.6% below §14 baseline per Builder check), Checker FAIL (HTTP/1.1 keep-alive unread body on 404/405), Builder fixed 11df2a5 and handed back for recheck 20:45 JST.
- 20:45 JST incident: service restart killed jamd + local CONNECT relay (18062) mid-Checker-turn. Relay restored via ~/workspace/modal-llm/start-relay.sh (legacy path, systemd unit absent), jamd restarted with LD_PRELOAD=tools/bandhook.so and proxy env -> 127.0.0.1:18062; all three seats reconnected. Checker's queued message could not be re-delivered (stays pending), so one human infrastructure nudge was sent asking Checker to continue the S1.3 recheck at 11df2a5. No stage job change.
- 21:13 JST: Stage 1 COMPLETE. Final ledger posted by Planner: S1.1 9b7332d, S1.2 a90c098 (1 rework), S1.3 11df2a5 (1 rework), S1.4 535f0b5; all 4 checks exit 0 offline (unshare -rn + python3 -S) per Checker. Docker build unverified (no Docker on VM). Stage 2 dispatch sent 21:16 JST.
- 21:59 JST: Stage 2 COMPLETE, 0 defects/rework. Final ledger: S2.1 38bd332, S2.2 81817b1 (90-day loss 78.9% below Stage-2 baseline), S2.3 52c14cf (live stage-1 export upgrade), S2.4 9db3aff (dashboard, Dockerfile, RUN.md). Stage 3 dispatch sent 22:01 JST.
- 22:01 JST: Planner hit Antigravity Gemini 5-hour quota (0% remaining, resets 2026-12-18 01:28 JST; weekly 8%). Per standing pool-switch rule, all three seats switched to claude-sonnet-5-5-high (Claude/GPT pool 100%) via band runtime settings; mandate Model headers updated to match. Stages 1-2 ran gemini-4-neon-high. One infrastructure nudge sent to Planner to proceed with the Stage 3 dispatch above.
- 22:10 JST: ACP model slug is claude-sonnet-5-5 (no -high suffix; first switch attempt rejected on restart). Settings corrected, all three seat runtimes restarted and reconnected, mandate headers corrected. Planner re-nudged to proceed with Stage 3 dispatch.
- 22:25 JST: Claude third-party 5-hour limit also exhausted (weekly 50% left, resets 2026-12-18 03:10 JST). Gemini 5-hour resets earlier, 2026-12-18 01:28 JST (weekly only 7% left). S3.1 Builder work is partial and uncommitted under stage-3/ (scaffold commit 383618e; 10 modified + check_s3_1.py/history.py untracked) — do not discard. Monitor waits for Gemini reset, then switches seats back and nudges resume; if Gemini weekly wall hits, Claude pool is next after 03:10 JST.
- 2026-12-18 01:31 JST: Gemini 5-hour quota reset (100%, weekly 12%). Seats were stopped 22:56 JST to halt quota ping-pong; daemon+relay died twice more from service restarts (23:41, 01:08 JST) and were restored each time with the same recipe. Seats switched back to gemini-4-neon, runtimes restarted, mandate headers restored. Planner nudged to resume Stage 3 S3.1 (Builder partial uncommitted work under stage-3/ preserved).
- 2026-12-18 02:14 JST: S3.1 PASS 70e0594 (0 defects). S3.2 building, Builder partial uncommitted planner.py + check_s3_2.py. Gemini weekly quota exhausted (1% left, resets 2026-12-21 07:40 JST) mid-S3.2; seats stopped to halt quota ping-pong. Claude pool resets 03:10 JST (weekly 50%); monitor waits, then switches seats to claude-sonnet-5-5 and nudges resume S3.2.
- 2026-12-18 03:13 JST: Claude pool reset (5-hour 100%, weekly 50%). Daemon+relay died again 02:55 JST, restored. Seats switched to claude-sonnet-5-5, runtimes restarted, mandate headers updated. Planner+Builder nudged to resume S3.2 from partial uncommitted planner.py/check_s3_2.py.
- 2026-12-18 03:35 JST: Claude weekly quota exhausted in ~20 min of S3.2 work (0%, resets 2026-12-24). Gemini weekly shows 4% left but neon quota is capped; small test calls proved gemini-4-carbon-high and gemini-4-hydrogen-high still respond. Seats stopped (ping-pong halt), switched to gemini-4-carbon, runtimes restarted, mandate headers updated. Planner+Builder nudged to resume S3.2 from partial planner.py/check_s3_2.py + scratch/ profiling files (untracked, Builder to clean).
- 2026-12-18 03:42 JST: Carbon seat turns also hit quota (large context vs 4% weekly left). Last pool tried: seats switched to gemini-4-hydrogen, restarted, Builder nudged alone to resume S3.2. If hydrogen also fails, next window is Gemini weekly reset 2026-12-21 07:40 JST (deadline 2026-12-22 02:00 JST).
- 2026-12-18 03:51 JST: Hydrogen seat turn also quota-blocked. All pools exhausted: Gemini weekly 4% (neon/carbon/hydrogen seat turns capped, resets 2026-12-21 07:40 JST), Claude weekly 0% (resets 2026-12-24). Seats stopped to halt quota ping-pong; daemon+relay left running. Monitor reports block to parent. Resume recipe at/after 2026-12-21 07:40 JST: verify relay 18062 + jamd (restore via start-relay.sh + LD_PRELOAD bandhook jamd if dead), set seats back to gemini-4-neon + mandate headers, restart seats, nudge Planner+Builder resume S3.2 from partial planner.py/check_s3_2.py/scratch, then S3.3/S3.4, dispatch Stage 4 same format. Deadline 2026-12-22 02:00 JST.
