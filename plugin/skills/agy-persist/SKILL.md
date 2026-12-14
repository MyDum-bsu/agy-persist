---
name: agy-persist
description: >-
  Run long-running Antigravity tasks in persistent mode with agy-persist: activate
  whenever the user asks to "run in persistent mode", "enable agy-persist", "loop
  until tests pass", "keep going until verification succeeds", "arm persistent mode",
  "disarm persistent mode", "check persistent goal status", or "pause/resume/cancel
  a persistent run". Controls the two-layer persistent execution harness via native
  MCP tools (persist_arm, persist_disarm, persist_start, persist_status, persist_list,
  persist_resume, persist_pause, persist_cancel) or CLI.
---

# Operating `agy-persist` (v0.2.0)

`agy-persist` supports **two persistent modes** sharing a private SQLite WAL ledger outside the target workspace:

1. **In-Session Mode (`persist_arm` / `persist_disarm`) — Default inside an open chat:** stay directly inside the user's live, visible Antigravity TUI/chat while `agy-persist` hooks enforce mechanical `--verify` gates, required deliverables, 3-turn no-progress circuit breaking, and `PostToolUse` observation masking on THAT exact `conversation_id`, automatically committing `complete` and disarming when verification passes.
2. **Detached Multi-Wave Mode (`persist_start` / `persist_resume`):** spawn a detached cross-platform outer Go supervisor that runs fresh-context waves (`Wave 1`, `Wave 2`, ...), cache-friendly prefix handoffs, hard wall/token budgets, HTTP 429 quota backoff, fail-closed outer verification, and OS-verified orphan recovery across Linux, macOS, and Windows.

## Choosing the Right Mode (Default to `persist_arm` in Live Chat)

- **Default to `persist_arm`** whenever the user asks to enable persistent mode, loop until tests pass, or enforce a verification gate **inside the current interactive chat**:
  - Pass your current **`Conversation ID`** (from `<user_information>`) as `conversation_id`, plus `goal`, `cwd`, and at least one of `verify` or `deliverables`.
  - Use `persist_disarm` (with `conversation_id` or `goal_id`, optional `pause: true`) to stop in-session mode early.
- **Use `persist_start`** when the user explicitly wants **detached background execution**, overnight/multi-hour runs, hard wall/token budgets, quota resting, or **multi-wave fresh-context rotation** across separate context windows.

## Prefer Native MCP Tools First

When the `agy-persist` plugin is installed, **always prefer the 8 native MCP tools** over shelling out manually:

| MCP Tool | Purpose |
| :--- | :--- |
| `persist_arm` | **Default for open chat.** Arm in-session persistent mode on your current `conversation_id` (`goal` + `verify` and/or `deliverables`). Enforces `Stop` verification, 3-turn circuit breaker, and `PostToolUse` masking; commits `complete` + auto-disarms on pass. |
| `persist_disarm` | Remove the private armed registry entry and cancel (or pause with `pause: true`) an in-session goal by `conversation_id` or `goal_id`. |
| `persist_start` | Launch a detached multi-wave supervisor goal (`goal` + `verify` and/or `deliverables`; `yolo` defaults to `false`). Returns `goal_id`, `status`, `pid`, `log_path`. |
| `persist_status` | Inspect live goal telemetry (`status`, wave count, tokens, `cache_hit_pct`, `masked_bytes_saved`, `last_verify_summary`, `last_error_tail`, recent events). |
| `persist_list` | List recent persistent goals recorded in the ledger. |
| `persist_resume` | Resume a `paused`, crashed (`active`), `usage_limited`, `budget_limited`, or `blocked` goal in a detached supervisor (reaps orphans and resets no-progress streak to `0`). |
| `persist_pause` | Safely pause an `active` or `usage_limited` goal and signal its verified running processes. |
| `persist_cancel` | Cancel a non-complete goal and signal its verified running processes. |

### Interactive Launch Checklist

Before calling `persist_arm` or `persist_start`:
1. **Confirm the verification gate:** infer the concrete test/build command for the workspace (e.g., `go test -race ./...`, `pytest`, `npm test`, `cargo test`) or required non-empty `deliverables`, and confirm with the user if ambiguous. Never launch or arm a gateless run.
2. **Pass the exact `conversation_id` for `persist_arm`:** read `Conversation ID` from `<user_information>` so hooks bind strictly to this chat without affecting any other open conversation.
3. **Confirm unattended permissions (`yolo`) for `persist_start`:** `yolo` defaults to `false` (fail-closed). Ask or confirm with the user before setting `yolo: true` (which forwards `--dangerously-skip-permissions` to child `agy` waves).
4. **Report `goal_id` clearly** (and `log_path` for `persist_start`/`persist_resume`) so the user can check progress anytime via `persist_status`.
5. **NEVER nest persistent goals:** if `AGY_PERSIST_GOAL_ID` is already active (i.e., you are currently executing inside a supervised `agy-persist` wave), **never** call `persist_arm`, `persist_start`, or `persist_resume`—the server fails closed to prevent recursive supervisors.

## CLI Fallback & Reporting

The same capabilities are available via CLI when operating outside MCP, monitoring live terminal progress, or generating Markdown A/B reports:

```bash
# Start a supervised goal with live terminal progress (+ OSC 7501 on TTY; pass --quiet to silence)
agy-persist run \
  --name "fix-auth" \
  --goal "Fix token refresh race condition and add regression tests" \
  --cwd /path/to/repo \
  --verify "go test -race ./..." \
  --deliverable "internal/auth/refresh_test.go" \
  --model gemini-4-neon \
  --effort xhigh \
  --yolo

# Inspect status, list goals, and emit Markdown A/B report (works from $HOME too)
agy-persist status [goal-id] [--json]
agy-persist list [--json]
agy-persist report <goal-id>

# Lifecycle control and crash recovery
agy-persist pause <goal-id>
agy-persist resume <goal-id> [--max-waves 15] [--wall-budget 6h] [--quiet]
agy-persist cancel <goal-id>

# Run stdio MCP server (configured automatically in plugin/mcp_config.json)
agy-persist mcp
```

## Operational Invariants

- **Zero overhead outside goals:** When `AGY_PERSIST_GOAL_ID` is unset and `<stateDir>/armed/` is missing or empty, all hooks emit `{}` and exit `0` **without reading stdin or opening SQLite**, and NEVER read pointer/config files from `cwd`.
- **Fail-closed completion:** In multi-wave supervisor mode, passing `Stop` hook checks are provisional only and the outer supervisor runs fresh post-verify checks before atomic completion. In `persist_arm` in-session mode, passing `Stop` verification + deliverables atomically commits `complete` and removes the armed registry entry.
- **Supported Gemini models:** Use `gemini-4-neon` (frontier default) or `gemini-4-carbon` (fast). Retired models are rejected.
