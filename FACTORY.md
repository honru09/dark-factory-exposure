# FACTORY.md (skeleton — fill the bracketed parts after kick-off)

## What this factory is
A three-seat coding-agent band that takes one written job brief, plans it
into verifiable stages, builds it stage by stage, and independently checks
each stage before the next begins. The mandates are generic: they describe
roles and handoffs, never the current job.

## Seats
| Seat | Mandate | Owns | Hands to |
|---|---|---|---|
| Planner | mandates/planner.md | decomposition, sequencing, stage ledger | Builder |
| Builder | mandates/builder.md | implementation of one stage at a time | Checker |
| Checker | mandates/checker.md | independent verification, evidence | Planner |

## How a job runs
1. The brief is pasted into the room unchanged. [link/quote after kick-off]
2. Planner posts acceptance criteria, constraints, and the stage list.
3. Builder implements one stage; Checker re-runs it from clean state.
4. Failures loop back with verbatim evidence; two failed rounds trigger a
   re-plan, not a third identical retry.
5. Final end-to-end pass by the Checker; Planner posts the stage ledger.

## Guardrails
- No human steering during the run; assumptions are stated in-room.
- Reproducible from a clean container with no outbound network.
- No secrets in the repository; configuration via environment variables.
- Small described commits; every stage check is a runnable command.

## This run
- Job: [one line after reveal]
- Stages passed: [x/y, filled at the end]
- Room export: [path in repo]
- Video: [link, includes room recording]
