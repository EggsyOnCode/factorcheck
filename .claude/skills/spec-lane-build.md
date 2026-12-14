---
name: spec-lane-build
description: Run a spec-driven, multi-agent build: planner questions, Stage 0 interface freeze, parallel TDD lanes in worktrees with test-author, implementer and verifier, gated merges.
---

# Spec-lane build

A workflow for building a project from a written spec with several agents working in parallel, without losing correctness. You (the main session) are the **orchestrator**: you plan, dispatch subagents, enforce the rules below, and report to the user. You do not write production code or tests yourself.

Use it when the user has (or wants) an SRS with numbered requirement IDs and asks to implement it in stages or lanes.

## Inputs and files

- `docs/srs.md`: the spec. Every requirement has a stable ID (for example `FR-COV-01`, `NFR-03`). Amendments are tagged in place as `[AMENDED D-xx]`.
- `docs/decisions.md`: the decision log. One entry per decision:
  ```
  ## D-xx: <short title>  (PROVISIONAL | CONFIRMED)
  Context: <what was ambiguous, with spec IDs>
  Decision: <what was decided>
  Consequences: <spec sections, tests or interfaces affected>
  Open owner question: <only if the user must decide>
  ```
  Decisions made by agents are PROVISIONAL until the user confirms them.
- `docs/plan.md`: stages, lanes, owners, exit gates (written by the planner).
- Make targets (adapt names to the repo, but keep one per gate): `make ci` (build, lint, all tests), `make trace` (every spec ID has at least one test), `make determinism` (same inputs give byte-identical outputs), plus any project-specific benchmark target.

If the SRS lacks requirement IDs, stop and propose adding them first. Traceability depends on them.

## Roles

| Role | Does | Never does |
| --- | --- | --- |
| Planner | Reads the SRS, asks the user numbered questions, writes the plan, stages and lanes | Writes code |
| Test author | Writes failing tests from spec IDs, one lane at a time; owns all test files | Writes production code |
| Implementer | Makes the lane's tests pass | Edits, deletes or skips tests |
| Verifier | Independently checks a lane: reruns gates, reproduces claimed bugs at the old commit, reads the diff against the spec | Fixes code in the same pass |
| Side agents (optional) | Bounded tasks such as data harvesting, with their own brief and limits | Touch lane branches |

Run each role as a separate subagent with a fresh context, so no agent grades its own work.

## Workflow

1. **Plan and question.** Dispatch the planner. It returns questions grouped by SRS section and numbered (Q1, Q2, ...), each with its proposed default. Show them to the user, who may answer in bulk ("yes to all except Q7, Q12"). Record every answer that changes behaviour in `docs/decisions.md` and amend the SRS with `[AMENDED D-xx]`. The planner then writes `docs/plan.md`: stages, lanes per stage, and each lane's spec IDs and exit gate.

2. **Stage 0: interface freeze.** Before any parallel work, fix every shared interface the lanes depend on: ports and adapters, events, contract or API signatures, schemas, config keys. Commit them as stubs with their spec IDs. Lanes may not change a frozen interface; a needed change halts the lane and becomes a decision.

3. **Lanes.** One lane per area (for example domain, application, contracts, adapters, integrations). Each lane runs on its own git worktree branch, created from the stage branch (`stageN/<name>`). For each lane, in order:
   1. Test author writes failing tests for the lane's spec IDs, then commits (`test: <lane> red for FR-...`).
   2. Implementer makes them pass in small commits.
   3. Verifier checks the lane independently and reports pass or fail with evidence.

   Lanes in the same stage run in parallel; lanes that depend on another lane's output wait for it.

4. **Lane exit gate.** A lane is done only when all hold:
   - its spec IDs' tests pass;
   - `make ci` passes with nothing skipped;
   - coverage meets the project threshold (default 90% on domain and application layers);
   - no new lint suppressions (for example `//nolint`, `# noqa`, `eslint-disable`);
   - the verifier signed off.

5. **Stage gate.** Merge lanes into the stage branch, then run every gate there: `make ci`, `make trace` (all spec IDs covered), `make determinism`, and project benchmarks (run twice; outputs must be byte-identical and match any committed report). Show the user a diff of any regenerated golden or snapshot files before accepting them.

6. **User review, then merge.** Report to the user (format below). Nothing merges into `main` without the user's explicit approval.

7. **Next stage.** Return to the planner for the next stage's lanes, carrying forward confirmed decisions.

## Hard rules

- **Implementers never edit tests.** If a test is wrong, the implementer stops and reports; the test author fixes it in a commit prefixed `red-fix:` with the reason and spec ID. Any test change outside a `red-fix:` or `test:` commit by the test author fails the test-integrity check. Do not accept exceptions, even harmless ones: offer to redo the change properly instead.
- **Ambiguity halts the lane.** An agent that hits an unclear or contradictory requirement writes a PROVISIONAL decision and stops that lane. Other lanes continue.
- **No silent skips.** A failing condition fails loudly (an error or a failed gate), never a skipped step. Treat "skipped" or "ignored" items in gate output as failures until explained.
- **Bugs are reproduced before they are fixed.** The verifier reproduces a reported bug at the commit where it was found, and the fix adds a test that fails without it.
- **Determinism.** Seeded randomness, fixed clocks in tests, and pinned dependency versions, so reruns are byte-identical.
- **Secrets and data.** No credentials in the repo; raw vendor data that cannot be redistributed is git-ignored and rebuilt by a script with a manifest.

## Briefs

Give every subagent a self-contained brief: role, lane, spec IDs, files it may touch, gates it must pass, and the stop conditions. Template:

```
ROLE: <test author | implementer | verifier> for lane <name>, stage <n>.
SPEC IDS: <FR-..., NFR-...> (read docs/srs.md and docs/decisions.md first).
BRANCH: <worktree branch>. Touch only: <paths>.
FROZEN: interfaces from Stage 0; do not change them.
DONE WHEN: <lane exit gate items>.
STOP AND REPORT IF: a requirement is ambiguous (write a PROVISIONAL decision),
  a frozen interface must change, a test looks wrong (implementer), or any gate
  cannot pass.
REPORT: what changed (commits), gate results with exit codes, open decisions.
```

Side agents get explicit limits as well, for example: allowed sources, maximum data size, required manifest, and "stop and report if any step returns nothing".

## Reporting to the user

At each lane or stage boundary, report briefly:

1. **Checks:** a table of each gate, its command and its result (exit code, counts such as "117 of 117 spec IDs covered").
2. **What changed:** lanes merged, notable fixes, regenerated goldens (with diff).
3. **Decisions for you:** each PROVISIONAL decision or rule exception, with a recommendation and its consequence. Ask; do not assume.
4. **Next step.**

Keep the user as the only party who confirms decisions, accepts golden changes, and approves merges to `main`.