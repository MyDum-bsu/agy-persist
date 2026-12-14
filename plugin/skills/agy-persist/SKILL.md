---
name: agy-persist
description: >-
  Operate the agy-persist two-layer persistent execution harness for long-running
  Antigravity goals: launch supervised multi-wave runs, inspect telemetry and cache
  hit rates, resume crashed or blocked runs, pause or cancel active goals, and
  generate A/B telemetry reports.
---

# Operating `agy-persist`

`agy-persist` pairs native Antigravity lifecycle hooks (Layer 1: `SessionStart`, `PostToolUse` observation masking, `Stop` verification gate + no-progress circuit breaker) with an outer Go supervisor (Layer 2: SQLite WAL ledger, fresh-context wave shifting, fail-closed verification, hard wall/token budgets, quota backoff, and crash recovery).

## Prerequisites

1. Ensure the `agy-persist` binary is on `PATH` (built with `CGO_ENABLED=0 go build -trimpath -o bin/agy-persist ./cmd/agy-persist`).
2. Validate and install the plugin:
   ```bash
   agy plugin validate ./plugin --strict --json
   agy plugin install ./plugin
   ```

## Core Commands

- **Launch a persistent goal** (at least one `--verify` command or `--deliverable` is required; `--yolo` is opt-in and defaults to `false`):
  ```bash
  agy-persist run \
    --name "fix-auth" \
    --goal "Fix token refresh race condition and add regression tests" \
    --cwd /path/to/repo \
    --verify "go test -race ./..." \
    --deliverable "internal/auth/refresh_test.go" \
    --model gemini-4-neon \
    --effort xhigh \
    --yolo
  ```
- **Check live status and telemetry:**
  ```bash
  agy-persist status [goal-id] [--json]
  agy-persist list [--json]
  ```
- **Resume a paused, crashed, usage_limited, budget_limited, or blocked goal** (terminates surviving orphaned child process groups and resets the no-progress streak to `0` on explicit human resume):
  ```bash
  agy-persist resume <goal-id>
  ```
- **Pause or cancel a goal** (updates SQLite conditionally and signals running supervisor/child process groups):
  ```bash
  agy-persist pause <goal-id>
  agy-persist cancel <goal-id>
  ```
- **Generate a Markdown telemetry report for A/B comparisons:**
  ```bash
  agy-persist report <goal-id>
  ```

## Operational Notes

- **Zero overhead outside goals:** Hooks inspect ONLY supervisor-supplied environment variables (`AGY_PERSIST_GOAL_ID`, `AGY_PERSIST_TOKEN`, `AGY_PERSIST_GEN`, `AGY_PERSIST_WAVE`) **before reading stdin**, and NEVER read pointer files from the target workspace. When unset, all three hooks perform a sub-millisecond in-process check without reading stdin or opening SQLite, emitting `{}` and exiting `0` (measured `~3-4 ms` median end-to-end subprocess startup + IPC even on 1 MiB stdin; actual wall time depends on OS scheduling).
- **Explicit permission opt-in:** `--yolo` defaults to `false`. Pass `--yolo` explicitly when unattended execution requires `--dangerously-skip-permissions`.
- **Fail-closed atomic completion:** Passing `Stop` hook checks are provisional only. The outer supervisor always executes fresh post-verify rooted deliverable checks and commits wave + goal `complete` atomically in SQLite.
- **Supported Gemini models:** Use `gemini-4-neon` (frontier default) or `gemini-4-carbon` (fast). Retired models are rejected.
