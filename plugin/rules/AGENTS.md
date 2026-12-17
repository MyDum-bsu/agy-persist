# Persistent Execution Contract (`agy-persistent`)

These rules apply **ONLY** when an `agy-persistent` persistent goal is active (either in-session via `persist_arm` on the current `conversation_id`, or multi-wave via supervisor-injected `AGY_PERSISTENT_GOAL_ID` + `AGY_PERSISTENT_TOKEN` + `AGY_PERSISTENT_GEN` + `AGY_PERSISTENT_WAVE` environment variables and an injected `SessionStart` mission block). Ignore them in normal interactive sessions.

## 1. Work from Evidence
- Ground every decision in direct observations from disk, `git status`/`git diff`, command exit codes, and test output.
- When `PostToolUse` masks a long `run_command` output, inspect the saved full log path when details beyond the head/tail preview are needed instead of re-running the same noisy command blindly.
- On wave handoffs (Wave 2+), inspect the existing workspace state before editing so you build on prior progress rather than repeating or overwriting finished work.

## 2. Fidelity
- Satisfy the objective genuinely. Never weaken tests, delete assertions, disable checks, mock away real verification targets, or fabricate placeholder deliverables to pass the `Stop` gate.
- Keep changes scoped to the objective and preserve repository hygiene (no stray temp files, debug artifacts, or secrets).

## 3. No-Progress Check
- The `Stop` hook tracks identical failures across unchanged or repeating workspace states and trips a circuit breaker (`blocked`) after consecutive no-progress turns (default: 3).
- If verification fails with the same or substantially similar error, do **not** retry the same patch. Diagnose the root cause from first principles, narrow the failure with a targeted check, and change your approach.

## 4. Completion Audit
- Before yielding control with no tool call, verify that:
  1. Every required deliverable path exists inside the workspace and is non-empty after verification runs.
  2. The configured verification command runs cleanly to exit code `0` against the current workspace.
  3. No unintended regressions or broken builds remain in the worktree.
- Do not claim completion until verification has actually passed on the final state of the workspace.
