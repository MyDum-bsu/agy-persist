# `agy-persist`

Two-layer persistent execution harness and native Antigravity plugin for `agy v1.5.30` (`Gemini 4 Neon` / `Gemini 4 Carbon`), written in pure Go (`CGO_ENABLED=0`, SQLite WAL via `modernc.org/sqlite`).

## Architecture

1. **Layer 1 — Native Antigravity Plugin (`plugin/`):**
   - `SessionStart`: injects the active goal mission, required deliverables, and verification contract (`{"injectSteps":[{"systemMessage":{"systemMessage":"..."}}]}`).
   - `PostToolUse` (`run_command`): Observation Masking — writes oversized outputs (`> --mask-bytes`, default `6144`) to `<stateDir>/tool-logs/<goalId>-step-<stepIdx>-<toolId>.log` (`0600`) and replaces the inline result with the first 20 + last 35 lines plus the log path, tracking `masked_tool_outputs` and `masked_bytes_saved`.
   - `Stop`: mechanical verification gate on `NO_TOOL_CALL` + `fullyIdle: true`, with git/non-git workspace fingerprinting, unchanged-worktree failure caching, a 3-turn identical-failure circuit breaker (`blocked`), and wave-rotation handoff after `--max-continuations-per-wave` (default `5`).
   - **Zero-overhead no-op invariant:** when `AGY_PERSIST_GOAL_ID` is unset and `<cwd>/.agy-persist/active.json` does not exist, all hooks return `{}` in `<5ms` without opening SQLite or spawning subprocesses.

2. **Layer 2 — Outer Go Supervisor (`cmd/agy-persist` + `internal/`):**
   - **SQLite WAL ledger (`internal/store`):** tracks `goals`, `waves`, and `events` with strict `0700`/`0600` permissions and atomic token/cache aggregation.
   - **Cache-friendly Wave Shifting (`internal/supervisor/prompt.go`):** every wave reuses an identical static prompt prefix (maximizing prompt-cache hits) while starting a fresh context window with a concise git + verify-failure handoff tail.
   - **Fail-closed outer verification (`internal/verify`):** runs deliverable checks and `verify_cmd` itself (with process-group kill on timeout) after every wave — even if the `Stop` hook failed open or timed out.
   - **Quota resting (`usage_limited`) & Crash recovery:** detects 429/quota errors and rests with 0 tokens burned; pauses cleanly on `SIGINT`/`SIGTERM`; recovers orphaned `active` waves after `SIGKILL`/reboot via `agy-persist resume <goal-id>` (resetting the blocked streak to `0` on explicit human resume).

## Build & Validate

```bash
CGO_ENABLED=0 go build -trimpath -o bin/agy-persist ./cmd/agy-persist
go vet ./...
go test -race -count=1 ./...
agy plugin validate ./plugin --strict --json
```

## Quick Usage

```bash
agy-persist run \
  --name "feature-x" \
  --goal "Implement feature X and ensure all unit tests pass" \
  --cwd /path/to/repo \
  --verify "go test -race ./..." \
  --deliverable "internal/feature/x_test.go" \
  --model gemini-4-neon \
  --effort xhigh

agy-persist status [goal-id] [--json]
agy-persist list [--json]
agy-persist resume <goal-id>
agy-persist pause <goal-id>
agy-persist cancel <goal-id>
agy-persist report <goal-id>
```
