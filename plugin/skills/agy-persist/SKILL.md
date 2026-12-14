---
name: agy-persist
description: >-
  Operate the agy-persist two-layer persistent execution harness for long-running
  Antigravity goals: launch supervised multi-wave runs, inspect telemetry and cache
  hit rates, resume crashed or blocked runs, pause or cancel active goals, and
  generate A/B telemetry reports.
---

# Operating `agy-persist`

`agy-persist` pairs native Antigravity lifecycle hooks (Layer 1: `SessionStart`, `PostToolUse` observation masking, `Stop` verification gate + no-progress circuit breaker) with an outer Go supervisor (Layer 2: SQLite WAL ledger, fresh-context wave shifting, fail-closed verification, quota backoff, and crash recovery).

## Prerequisites

1. Ensure the `agy-persist` binary is on `PATH` (built with `CGO_ENABLED=0 go build -trimpath -o bin/agy-persist ./cmd/agy-persist`).
2. Validate and install the plugin:
   ```bash
   agy plugin validate ./plugin --strict --json
   agy plugin install ./plugin
   ```

## Core Commands

- **Launch a persistent goal:**
  ```bash
  agy-persist run \
    --name "fix-auth" \
    --goal "Fix token refresh race condition and add regression tests" \
    --cwd /path/to/repo \
    --verify "go test -race ./..." \
    --deliverable "internal/auth/refresh_test.go" \
    --model gemini-4-neon \
    --effort xhigh
  ```
- **Check live status and telemetry:**
  ```bash
  agy-persist status [goal-id] [--json]
  agy-persist list [--json]
  ```
- **Resume a paused, crashed, usage-limited, or blocked goal** (resets the no-progress streak to `0` on explicit human resume):
  ```bash
  agy-persist resume <goal-id>
  ```
- **Pause or cancel a goal:**
  ```bash
  agy-persist pause <goal-id>
  agy-persist cancel <goal-id>
  ```
- **Generate a Markdown telemetry report for A/B comparisons:**
  ```bash
  agy-persist report <goal-id>
  ```

## Operational Notes

- **Zero overhead outside goals:** When `AGY_PERSIST_GOAL_ID` is unset and `<cwd>/.agy-persist/active.json` does not exist, all three hooks exit `0` with `{}` in under 5 ms without opening SQLite.
- **Fail-closed completion:** Even if the `Stop` hook fails open or times out, the outer supervisor runs the verification command and deliverable checks itself after every wave before marking a goal `complete`.
- **Supported Gemini models:** Use `gemini-4-neon` (frontier default) or `gemini-4-carbon` (fast). Retired models are rejected.
