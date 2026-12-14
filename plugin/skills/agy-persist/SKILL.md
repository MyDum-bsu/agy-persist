---
name: agy-persist
description: >-
  Run long-running Antigravity tasks in persistent mode with agy-persist: activate
  whenever the user asks to "run in persistent mode", "enable agy-persist", "loop
  until tests pass", "keep going until verification succeeds", "check persistent
  goal status", or "pause/resume/cancel a persistent run". Controls the two-layer
  persistent execution harness via native MCP tools (persist_start, persist_status,
  persist_list, persist_resume, persist_pause, persist_cancel) or CLI.
---

# Operating `agy-persist` (v0.2.0)

`agy-persist` pairs native Antigravity lifecycle hooks + MCP tools (Layer 1: `SessionStart`, `PostToolUse` observation masking, `Stop` verification gate + no-progress circuit breaker, and `agy-persist mcp`) with a cross-platform outer Go supervisor (Layer 2: SQLite WAL ledger, fresh-context wave shifting, fail-closed outer verification, hard wall/token budgets, quota backoff, and crash/orphan recovery across Linux, macOS, and Windows).

## Prefer Native MCP Tools First

When the `agy-persist` plugin is installed, **always prefer the native MCP tools** over shelling out manually:

| MCP Tool | Purpose |
| :--- | :--- |
| `persist_start` | Launch a detached multi-wave supervisor goal (`goal` + at least one of `verify` or `deliverables`; `yolo` defaults to `false`). Returns `goal_id`, `status`, `pid`, `log_path`. |
| `persist_status` | Inspect live goal telemetry (`status`, wave count, tokens, `cache_hit_pct`, `masked_bytes_saved`, `last_verify_summary`, `last_error_tail`, recent events). |
| `persist_list` | List recent persistent goals recorded in the ledger. |
| `persist_resume` | Resume a `paused`, crashed (`active`), `usage_limited`, `budget_limited`, or `blocked` goal in a detached supervisor (reaps orphans and resets no-progress streak to `0`). |
| `persist_pause` | Safely pause an `active` or `usage_limited` goal and signal its verified running processes. |
| `persist_cancel` | Cancel a non-complete goal and signal its verified running processes. |

### Interactive Launch Checklist

Before calling `persist_start`:
1. **Confirm the verification gate:** infer the concrete test/build command for the workspace (e.g., `go test -race ./...`, `pytest`, `npm test`, `cargo test`) or required non-empty `deliverables`, and confirm with the user if ambiguous. Never launch a gateless run.
2. **Confirm unattended permissions (`yolo`):** `yolo` defaults to `false` (fail-closed). Ask or confirm with the user before setting `yolo: true` (which forwards `--dangerously-skip-permissions` to child `agy` waves).
3. **Report `goal_id` and `log_path` clearly** after `persist_start` / `persist_resume` succeeds so the user can check progress anytime via `persist_status`.
4. **NEVER nest persistent goals:** if `AGY_PERSIST_GOAL_ID` is already active (i.e., you are currently executing inside an `agy-persist` wave), **never** call `persist_start` or `persist_resume`—the server fails closed to prevent recursive supervisors.

## CLI Fallback & Reporting

The same capabilities are available via CLI when operating outside MCP or generating Markdown A/B reports:

```bash
# Start a supervised goal (pass --yolo explicitly only when unattended execution is desired)
agy-persist run \
  --name "fix-auth" \
  --goal "Fix token refresh race condition and add regression tests" \
  --cwd /path/to/repo \
  --verify "go test -race ./..." \
  --deliverable "internal/auth/refresh_test.go" \
  --model gemini-4-neon \
  --effort xhigh \
  --yolo

# Inspect status, list goals, and emit Markdown A/B report
agy-persist status [goal-id] [--json]
agy-persist list [--json]
agy-persist report <goal-id>

# Lifecycle control and crash recovery
agy-persist pause <goal-id>
agy-persist resume <goal-id> [--max-waves 15] [--wall-budget 6h]
agy-persist cancel <goal-id>

# Run stdio MCP server (configured automatically in plugin/mcp_config.json)
agy-persist mcp
```

## Operational Invariants

- **Zero overhead outside goals:** Hooks inspect ONLY supervisor-supplied environment variables (`AGY_PERSIST_GOAL_ID`, `AGY_PERSIST_TOKEN`, `AGY_PERSIST_GEN`, `AGY_PERSIST_WAVE`) **before reading stdin**, and NEVER read pointer files from the target workspace.
- **Fail-closed atomic completion:** Passing `Stop` hook checks are provisional only. The outer supervisor always executes fresh post-verify rooted deliverable checks and commits wave + goal `complete` atomically in SQLite.
- **Supported Gemini models:** Use `gemini-4-neon` (frontier default) or `gemini-4-carbon` (fast). Retired models are rejected.
