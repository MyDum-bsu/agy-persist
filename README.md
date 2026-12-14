# `agy-persist`

Two-layer persistent execution harness and native Antigravity plugin for `agy v1.5.30` (`Gemini 4 Neon` / `Gemini 4 Carbon`), written in pure Go (`CGO_ENABLED=0`, SQLite WAL via `modernc.org/sqlite`).

## Architecture

1. **Layer 1 — Native Antigravity Plugin (`plugin/`):**
   - **Zero-overhead authenticated dispatch:** hooks NEVER read or trust files inside the target workspace checkout. All three hooks inspect `AGY_PERSIST_GOAL_ID`, `AGY_PERSIST_TOKEN`, `AGY_PERSIST_GEN`, and `AGY_PERSIST_WAVE` **before reading stdin**; when unset, they perform a sub-millisecond in-process check without reading stdin, opening SQLite, or spawning subprocesses, emitting `{}` and exiting `0` (measured `~3-4 ms` median end-to-end subprocess startup + IPC even when offered 1 MiB on stdin; wall latency depends on OS scheduling). When active, hooks require an absolute private `0600` SQLite ledger outside `cwd` and verify `run_token` + `run_gen` + `wave` + `cwd` before taking any action.
   - `SessionStart`: injects the active goal mission, required deliverables, and verification contract (`{"injectSteps":[{"systemMessage":{"systemMessage":"..."}}]}`).
   - `PostToolUse` (`run_command`): Observation Masking — writes oversized outputs (`> --mask-bytes`, default `6144`) to unique exclusive `0600` files (`O_CREATE|O_EXCL|O_WRONLY|O_NOFOLLOW`) inside `<stateDir>/tool-logs/` (`0700`) and replaces the inline result with the first 20 + last 35 lines plus the log path, tracking `masked_tool_outputs` and `masked_bytes_saved`.
   - `Stop`: mechanical verification gate on `NO_TOOL_CALL` + `fullyIdle: true`, with NUL-safe binary-aware git/non-git workspace fingerprinting, unchanged-worktree failure caching, exit-code-aware error hashing, atomic continuation reservation and `executionNum` deduplication, a 3-turn identical-failure circuit breaker (`blocked`), `USER_CANCELED` atomic cancellation, and wave-rotation handoff after `--max-continuations-per-wave` (default `5`). Passing checks in `Stop` are recorded **provisionally** only; terminal completion is committed solely by the outer supervisor.

2. **Layer 2 — Outer Go Supervisor (`cmd/agy-persist` + `internal/`):**
   - **SQLite WAL ledger (`internal/store`):** pre-created `0600` DB with `PRAGMA busy_timeout=5000` before WAL, `BEGIN IMMEDIATE` write transactions with bounded retries, generation fencing (`run_gen` + 32-byte cryptographic `run_token`), and exclusive per-workspace `flock` under private `0700` `~/.local/state/agy-persist/locks/`.
   - **Cache-friendly Wave Shifting (`internal/supervisor/prompt.go`):** every wave reuses an identical static prompt prefix while starting a fresh context window with a concise git + verify-failure handoff tail. Prompt cache hit percentage is computed consistently as `100 * cache_read / (input + cache_read)`.
   - **Fail-closed outer verification (`internal/verify`):** requires at least one explicit verification gate (`--verify` or `--deliverable`), validates deliverables strictly inside `cwd` via `os.OpenRoot` **after** `verify_cmd` finishes (with process-group kill on timeout), and commits wave + goal `complete` atomically in one SQLite transaction.
   - **Hard budgets, quota resting & crash recovery:** enforces hard wall-clock budgets (across child runtime, backoff, and outer verify) and live mid-wave token budgets (`budget_limited`), rests on bounded HTTP 429 / provider quota errors with 0 tokens burned, signals active process groups on `pause`/`cancel`, and terminates surviving orphaned child process groups before resuming crashed goals via `agy-persist resume <goal-id>`.
   - **Explicit permission bypass opt-in:** `--yolo` defaults to **`false`**; pass `--yolo` explicitly to forward `--dangerously-skip-permissions` to `agy`.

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
  --effort xhigh \
  --yolo

agy-persist status [goal-id] [--json]
agy-persist list [--json]
agy-persist resume <goal-id>
agy-persist pause <goal-id>
agy-persist cancel <goal-id>
agy-persist report <goal-id>
```
