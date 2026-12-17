@hongrun01/planner Stage 2 job dispatch. This is the only human input for this stage; work autonomously with @hongrun01/builder and @hongrun01/checker, messaging each other by @handle in this room.

Seat mandates (generic, standing instructions for each seat):
- Planner: /home/hatch/workspace/dark-factory-exposure/mandates/planner.md
- Builder: /home/hatch/workspace/dark-factory-exposure/mandates/builder.md
- Checker: /home/hatch/workspace/dark-factory-exposure/mandates/checker.md
Read your own mandate first and follow it.

Job spec (build to the spec, not to any tests): /home/hatch/workspace/dark-factory-challenge/challenges/exposure/spec/stage-2.md
Result repository (absolute path, work here): /home/hatch/workspace/dark-factory-exposure
Deliverable for this stage: a complete service in stage-2/ with Dockerfile, RUN.md and source, building and serving from a clean container with no outbound network, exactly as the spec requires. Commit in small described steps.

Planner: post acceptance criteria and hand the stage to Builder. Builder: implement, run your own check, hand evidence to Checker. Checker: verify independently from clean state, report pass/fail with evidence, loop defects back to Builder. Planner posts the final stage ledger when Checker passes.
