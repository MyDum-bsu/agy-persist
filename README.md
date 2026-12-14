# `agy-persist`

A two-layer persistent execution harness and native Antigravity plugin for long-running, mechanically verified goals on `agy v1.5.30` (`gemini-4-neon` / `gemini-4-carbon`), written in pure Go (`CGO_ENABLED=0`, SQLite WAL via `modernc.org/sqlite`).

## Overview & Why Two Layers

Running an autonomous coding agent over multi-hour or multi-iteration objectives breaks down in predictable ways when solved with only one layer:

- **Hooks alone hit context rot and cannot survive process faults:** a single-session `Stop` hook accumulates noisy command logs and failed attempts inside one growing context window, cannot rest with zero tokens burned during HTTP 429/quota windows, cannot enforce live token or wall-clock budgets across retries, and leaves orphaned worker trees behind if killed.
- **An outer wrapper alone is blind inside turns:** a process loop that only inspects conversation exits cannot compress oversized `run_command` outputs before they bloat subsequent turns, and cannot intercept premature `NO_TOOL_CALL` stops in-session without paying full wave startup overhead.

`agy-persist` splits responsibility across two tightly fenced layers sharing a private SQLite WAL ledger outside the target workspace:

1. **Layer 1 — Native Antigravity Plugin (`plugin/`):** lifecycle hooks (`SessionStart`, `PostToolUse`, `Stop`) plus persistent-execution rules and operational skill. Handles inline observation masking, premature-stop verification, unchanged-worktree failure caching, and identical-failure circuit breaking inside each wave—with zero disk or SQLite overhead when no supervised goal is active.
2. **Layer 2 — Outer Go Supervisor (`cmd/agy-persist` + `internal/`):** owns the SQLite WAL ledger, per-workspace exclusive `flock`, generation/token fencing, cache-friendly fresh-context wave shifting, live `stream-json` token accounting, hard wall/token budgets, quota backoff, fail-closed post-wave verification, atomic completion commits, and Linux `/proc`-verified orphan reaping on `pause`, `cancel`, and `resume`.

---

## Architecture & State Machine

```text
                       ┌───────────────────────────────────────────────┐
                       │  Layer 2: Outer Go Supervisor (agy-persist)   │
                       │  • Per-workspace flock (0700 stateDir/locks)  │
                       │  • Private SQLite WAL ledger (0600, outside   │
                       │    cwd, schema v5, BEGIN IMMEDIATE retries)   │
                       │  • Monotonic run_gen + 32-byte run_token      │
                       │  • Live stream-json token & wall budget fence │
                       │  • Fail-closed outer verify + atomic complete │
                       └──────────────┬─────────────────▲──────────────┘
                                      │ spawns PGID     │ stream-json + exit
                     env auth tuple:  │ (Setpgid: true) │
                     GOAL_ID, TOKEN,  ▼                 │
                     GEN, WAVE   ┌──────────────────────┴──────────────┐
                                 │  agy -p <static prefix + handoff>   │
                                 │  --output-format stream-json        │
                                 └──────────────┬──────────────────────┘
                                                │ lifecycle hooks
                                                ▼
                       ┌───────────────────────────────────────────────┐
                       │  Layer 1: Native Antigravity Plugin (plugin/) │
                       │  • Env-only fast path before stdin (~3–4 ms)  │
                       │  • SessionStart: inject mission contract      │
                       │  • PostToolUse(run_command): 0600 log masking │
                       │  • Stop: deduped verify gate, FP cache,       │
                       │    circuit breaker, wave rotation, provisional│
                       │    pass only (never commits goal complete)    │
                       └───────────────────────────────────────────────┘
```

### SQLite WAL Ledger & Generation Fencing (`internal/store`)

- **Transactional integrity:** database files are pre-created `0600`, configured with `PRAGMA busy_timeout=5000` before `journal_mode=WAL`, `PRAGMA foreign_keys=ON`, and Linux Open File Description locks (`sqlite.OFDLocking(true)`). Write transitions run in `BEGIN IMMEDIATE` transactions with bounded retries.
- **Workspace exclusivity:** `run` and `resume` acquire an exclusive per-workspace `flock` under private `0700` `<stateDir>/locks/` before modifying active state or spawning workers.
- **Fenced `run_gen` and `run_token`:** each supervisor run increments a monotonic `run_gen` and binds a 32-byte random cryptographic `run_token` (compared in constant time via `crypto/subtle.ConstantTimeCompare` and omitted from CLI JSON via `json:"-"`). Hooks verify `(goal_id, run_token, run_gen, wave_num, cwd, status=active)` before performing any side effect; stale deliveries fail closed with `ErrStaleGeneration`.

### Goal & Wave State Machine

- **Goal statuses:** `active`, `complete`, `blocked`, `paused`, `canceled`, `usage_limited`, `budget_limited`, `failed`.
- **Wave statuses:** `active`, `completed`, `rotated`, `usage_limited`, `budget_limited`, `interrupted`, `failed`.

| Trigger / Condition | Transition | Mechanism |
| :--- | :--- | :--- |
| Premature `NO_TOOL_CALL` + failing check (`< --max-continuations-per-wave`) | Wave stays `active` | `Stop` returns `decision: "continue"` with failure tail & streak count |
| Failing continuations reach `--max-continuations-per-wave` (default `5`) | Wave `rotated` -> next fresh wave | Supervisor builds Wave `N+1` with identical static prefix + concise git/verify handoff |
| Identical normalized error hash repeats `--max-no-progress` times (default `3`) | Goal `active` -> `blocked` | Circuit breaker trips inside `Stop` or outer verify |
| `Stop` verification passes | Provisional wave flag only | `Stop` emits `{}` and **never** marks goal `complete`; outer supervisor always runs fresh `verify.Run` and commits wave + goal `complete` atomically in one transaction |
| Provider HTTP 429 / quota limit (`IsQuotaError`) | Goal `active` -> `usage_limited` -> `active` | Rests `base * min(waits, 4)` with 0 tokens burned (bounded by wall deadline and `--max-quota-waits`); stops as `usage_limited` if exhausted |
| Wall deadline or effective token limit exceeded | Goal `active` -> `budget_limited` | Enforced before wave start, mid-wave from `stream-json`, across backoff, and inside completion `BEGIN IMMEDIATE` |
| `SIGINT`/`SIGTERM` or `agy-persist pause` | Goal -> `paused` | Conditionally updates SQLite and signals verified process groups |
| `USER_CANCELED` (hook or stream) or `agy-persist cancel` | Goal -> `canceled` | Checked before `fullyIdle`, outer verify, and interrupt pause; cancellation takes precedence |
| Unlaunchable `agy` binary | Wave `failed`, Goal `failed` | Fails immediately without running outer verify |
| `agy-persist resume <goal-id>` | `paused`/`active` (crashed)/`usage_limited`/`budget_limited`/`blocked` -> `active` | Acquires workspace lock, reaps verified orphaned PGIDs, resets `no_progress_streak` to `0`, starts next fenced `run_gen` |

### Cache-Friendly Wave Shifting (`internal/supervisor/prompt.go`)

Every wave emits a **byte-for-byte identical static prefix** (operating rules, `cwd`, goal metadata, objective, sorted deliverables, verification command) followed by a compact dynamic handoff tail (recent waves, `git status --short`, `git log`, `git diff --stat`, and exact failing verification tail). Wave 2+ starts with a clean context window without prior chat clutter while preserving prompt-prefix cache reuse. Prompt cache hit percentage is computed consistently as:

```text
cache_hit_pct = 100 * cache_read_tokens / (input_tokens + cache_read_tokens)
```

### Lifecycle Hooks (`internal/hooks`)

- **Zero-overhead inactive fast path:** all three hooks check ONLY `AGY_PERSIST_GOAL_ID`, `AGY_PERSIST_TOKEN`, `AGY_PERSIST_GEN`, and `AGY_PERSIST_WAVE` **before reading stdin**. Hooks never read pointer or config files from `cwd`. When unset, they emit `{}` and exit `0` without reading stdin, opening SQLite, or spawning subprocesses (measured `~3–4 ms` median end-to-end subprocess startup + IPC even when offered 1 MiB on stdin; wall latency depends on OS scheduling).
- **`SessionStart`:** injects the active goal mission, required deliverables, and verification contract via `{"injectSteps":[{"systemMessage":{"systemMessage":"..."}}]}`.
- **`PostToolUse` (`run_command`):** Observation Masking when output exceeds `--mask-bytes` (default `6144`; `0` disables). Writes full output to an exclusive `0600` file (`O_CREATE|O_EXCL|O_WRONLY|O_NOFOLLOW`) inside `0700` `<stateDir>/tool-logs/`, replaces the inline payload with the first 20 + last 35 lines plus the log path (with UTF-8-safe byte fallback for wide/single-line outputs), and records `masked_tool_outputs` and `masked_bytes_saved`.
- **`Stop`:** enforces mechanical verification on `NO_TOOL_CALL` + `fullyIdle: true`, with NUL-safe binary-aware git/non-git workspace + deliverable fingerprinting, unchanged-worktree failure caching, exit-code-aware normalized error hashing, replay-safe execution deduplication, `USER_CANCELED` handling (checked even when `fullyIdle: false`), a 3-turn identical-failure circuit breaker, and wave rotation handoff.

---

## Threat Model & Hardening

`agy-persist` assumes the target workspace repository and commands executed inside it may be untrusted or buggy, and enforces the following boundaries on Linux:

1. **Private `0600` ledger outside `cwd`:** default ledger resolves under `$XDG_STATE_HOME/agy-persist/ledger.db` (or `$HOME/.local/state/agy-persist/ledger.db`). Missing directories are created `0700` without `chmod`ing existing ancestors. Relative DB paths, symlinks, non-regular files, wrong UID ownership, group/world-accessible modes (`> 0600`), unsafe `-wal`/`-shm`/`-journal` sidecars, and any ledger residing inside the invocation directory or a recorded goal `cwd` are rejected fail-closed.
2. **WAL-safe read-only preflight (`InspectExistingDBWorkspacesReadOnly`):** before opening an existing ledger for CLI reads, writes, or schema migrations, `agy-persist` verifies recorded goal workspaces with zero filesystem side effects in the source directory. When no `-wal`/`-journal` sidecars are present, it reads via `mode=ro&immutable=1` + `PRAGMA query_only=ON` and re-verifies file stats and the 100-byte SQLite header afterward; when active WAL/journal frames exist (or concurrent mutation is detected), it copies DB and sidecars with `O_NOFOLLOW` into a private `0700` temp directory, verifies SHA-256 digests and metadata stability before/after copy, and fails closed with `ErrStorageIO` on retry exhaustion rather than inspecting a torn snapshot.
3. **Rooted `os.OpenRoot` symlink-safe deliverables (`internal/verify`):** deliverable paths are rejected up front if empty, whitespace-padded, NUL-containing, absolute, or containing `..` segments. Both recursive deliverable fingerprinting and post-`verify_cmd` existence/non-empty validation execute strictly through `os.OpenRoot(cwd)`, tracking `(dev, ino)` directory cycles and rejecting symlinks that escape `cwd`.
4. **PGID ownership verification & orphan reaping (`internal/store/proc.go`):** child `agy` and `verify_cmd` processes run in dedicated process groups (`Setpgid: true`) with `(PID, PGID, Linux /proc/<pid>/stat starttime ticks)` persisted in SQLite. Before signaling on `pause`, `cancel`, or `resume`, `InspectProcessGroup` verifies both `start_ticks` and `pgrp` against `/proc/<pid>/stat` and refuses to signal unresolved, recycled, or leaderless live groups (`ErrUnresolvedProcessOwnership`). Termination escalates `SIGTERM -> grace -> SIGKILL` on `-pgid` and requires confirmed `ESRCH` before succeeding.
5. **Atomic wall-clock & token budget fencing:** one absolute wall deadline (`wall_budget_sec - wall_used_sec`) governs wave prompt git snapshots, child runtime (`--print-timeout`), quota backoff sleep, outer verification, and atomic completion (`CommitWaveAndGoalCompleteContext` re-checks `wallDeadline` inside `BEGIN IMMEDIATE` after acquiring the write lock). Token budgets enforce cumulative `effective_tokens = max(total_tokens, input + output + thinking)` both across waves and live mid-wave from `stream-json`.
6. **Replay-safe `Stop` deduplication:** `HandleStop` reserves `(goal_id, wave_num, run_gen, execution_num)` in `stop_executions` (with owner PID, `start_ticks`, and hard `deadline_at`) **before** invoking `verify_cmd`. Duplicate hook deliveries never re-run verification side effects; concurrent waiters replay the committed decision or reclaim the slot only if the owner process is confirmed dead via `ESRCH` or mismatched `start_ticks`.
7. **Explicit `--yolo` opt-in:** `--yolo` defaults to `false`; `--dangerously-skip-permissions` is forwarded to `agy` only when explicitly specified. Resuming legacy `yolo=true` records lacking explicit consent fails closed until `--yolo` or `--yolo=false` is supplied.

---

## Measured Telemetry (Single-Task Live A/B & Fault Injection)

> **Scope note:** The figures below come from a **single-task live benchmark and fault-injection suite** executed against `agy v1.5.30` and are reported as measured observations for that workload—not universal claims across arbitrary repositories or models.

### Head-to-Head A/B vs Native `/goal`

Task: Go WAL implementation task (`Gemini 4 Neon`, effort `high`).

| Metric | `agy-persist` | Native `/goal` | Measured Delta |
| :--- | ---: | ---: | :--- |
| Wall time | `104.7s` | `120.0s` | Faster (`104.7s` vs `120.0s`) |
| Thinking tokens | — | baseline | `-18.4%` |
| `cache_read` tokens | — | baseline | `-14.2%` |
| `PostToolUse` Observation Masking | `6.8 KB` saved | `0` | Oversized command output offloaded to `0600` log |

### Fault-Injection Verification

| Scenario | Observed Result |
| :--- | :--- |
| False-done `Stop` interception | Premature `NO_TOOL_CALL` intercepted by `Stop` verification gate and routed back to fix failing check |
| 3-turn identical-failure circuit breaker | Tripped deterministically to `blocked` in `31.7s` |
| Live `SIGKILL` + `agy-persist resume` crash recovery | Orphaned active wave recovered and goal completed cleanly in `57.2s` |

---

## Installation

### Prerequisites

- **Linux** (uses `/proc/<pid>/stat` process identity checks and Linux OFD locking)
- **Go 1.26+**
- **Antigravity CLI** (`agy v1.5.30`)

### 1. Build from Source

```bash
CGO_ENABLED=0 go build -trimpath -o bin/agy-persist ./cmd/agy-persist
```

Place `agy-persist` on `PATH` (for example, symlink or install `bin/agy-persist` into `~/.local/bin/agy-persist`) so Antigravity hook commands (`agy-persist hook ...`) resolve cleanly.

### 2. Validate & Install the Antigravity Plugin

```bash
agy plugin validate ./plugin --strict --json
agy plugin install ./plugin
```

### 3. Run Verification Suite

```bash
go vet ./...
go test -race -count=1 ./...
```

---

## CLI Reference

### Subcommands

| Command | Description |
| :--- | :--- |
| `agy-persist run [flags]` | Create a new persistent goal and execute the supervisor wave loop |
| `agy-persist status [goal-id] [--cwd ...] [--db ...] [--json]` | Display goal telemetry, token/cache breakdown, and verification state |
| `agy-persist list [--limit N] [--db ...] [--json]` | List recent goals from the ledger |
| `agy-persist resume <goal-id> [override flags]` | Reap orphans, reset no-progress streak, and resume a paused, crashed, `usage_limited`, `budget_limited`, or `blocked` goal |
| `agy-persist pause <goal-id> [--db ...] [--json]` | Transition an active/`usage_limited` goal to `paused` and signal verified process groups |
| `agy-persist cancel <goal-id> [--db ...] [--json]` | Cancel a non-complete goal and signal verified process groups |
| `agy-persist report <goal-id> [--db ...]` | Emit a Markdown telemetry report (summary, per-wave table, recent events) |
| `agy-persist hook <session-start\|post-tool-use\|stop>` | Antigravity lifecycle hook entrypoint (invoked via `plugin/hooks.json`) |
| `agy-persist version` | Print version, commit, and Go runtime build info |

### Key `run` Flags

At least one explicit verification gate (`--verify` or `--deliverable`) is required.

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--goal` / `--goal-file` | *(required)* | Objective text inline or loaded from a file |
| `--verify` | `""` | Shell verification command (must exit `0`) |
| `--deliverable` | *(repeatable)* | Required non-empty path relative to `--cwd` (validated via `os.OpenRoot`) |
| `--cwd` | current dir | Target workspace directory |
| `--name` | `""` | Optional short human-readable goal name |
| `--model` | `gemini-4-neon` | Antigravity model (`gemini-4-neon` or `gemini-4-carbon`; retired models rejected) |
| `--effort` | `xhigh` | Reasoning effort (empty omits `--effort`) |
| `--max-waves` | `10` | Maximum fresh-context waves |
| `--max-continuations-per-wave` | `5` | Maximum `Stop`-hook continuations before rotating wave |
| `--max-no-progress` | `3` | Consecutive identical failures before tripping `blocked` circuit breaker |
| `--verify-timeout` | `120s` | Per-check verification timeout (whole seconds) |
| `--wave-timeout` | `20m` | Per-wave `--print-timeout` cap (whole seconds) |
| `--wall-budget` | `4h` | Hard cumulative wall-clock budget across all waves (`0` = unlimited, whole seconds) |
| `--token-budget` | `0` | Hard cumulative effective token cap (`0` = unlimited) |
| `--mask-bytes` | `6144` | `PostToolUse` observation masking threshold in bytes (`0` = disabled) |
| `--quota-backoff` | `5m` | Base backoff duration when resting on 429/quota limits |
| `--max-quota-waits` | `6` | Maximum quota rest cycles before stopping as `usage_limited` |
| `--db` | `$XDG_STATE_HOME/agy-persist/ledger.db` | Explicit absolute path to private SQLite WAL ledger (outside `cwd`) |
| `--agy-bin` | `agy` | Path to `agy` binary |
| `--use-native-goal` | `false` | Prefix wave prompts with `/goal` |
| `--yolo` | `false` | Explicitly opt in to forwarding `--dangerously-skip-permissions` to `agy` |
| `--json` | `false` | Emit final goal status as JSON |

### Usage Examples

```bash
# Start a supervised goal (pass --yolo explicitly if unattended tool execution is required)
agy-persist run \
  --name "feature-x" \
  --goal "Implement feature X and ensure all unit tests pass" \
  --cwd /path/to/repo \
  --verify "go test -race ./..." \
  --deliverable "internal/feature/x_test.go" \
  --model gemini-4-neon \
  --effort xhigh \
  --yolo

# Inspect status, list goals, and emit a Markdown telemetry report
agy-persist status [goal-id] [--json]
agy-persist list [--json]
agy-persist report <goal-id>

# Lifecycle control and crash recovery
agy-persist pause <goal-id>
agy-persist resume <goal-id> [--max-waves 15] [--wall-budget 6h]
agy-persist cancel <goal-id>
```

### Exit Codes (`run` / `resume`)

| Exit Code | Meaning |
| ---: | :--- |
| `0` | Goal reached `complete` (outer verification passed and committed atomically) |
| `1` | CLI usage, validation, storage, or supervisor runtime error |
| `2` | Goal ended in `blocked`, `failed`, `canceled`, or `budget_limited` |
| `3` | Goal ended in `usage_limited` after exhausting `--max-quota-waits` |
| `130` | Goal paused (`paused`, e.g. via `SIGINT`/`SIGTERM` or `pause`) |

### Environment Variables

- `AGY_PERSIST_DB`: optional absolute path override for the SQLite WAL ledger (must reside outside `cwd`).
- `XDG_STATE_HOME`: optional absolute base directory for `<stateDir>` (`$XDG_STATE_HOME/agy-persist`, defaults to `$HOME/.local/state/agy-persist`).
- `AGY_PERSIST_GOAL_ID`, `AGY_PERSIST_TOKEN`, `AGY_PERSIST_GEN`, `AGY_PERSIST_WAVE`: injected automatically by the supervisor into each child wave to authenticate Layer 1 hooks.

---

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](./LICENSE) for the full license text.
