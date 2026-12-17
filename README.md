# Antigravity Persistent (`agy-persistent`)

[![CI](https://github.com/amidrent/agy-persistent/actions/workflows/ci.yml/badge.svg)](https://github.com/amidrent/agy-persistent/actions/workflows/ci.yml)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-blue)
![Go](https://img.shields.io/badge/Go-1.26%2B%20(CGO__ENABLED%3D0)-00ADD8)
![License](https://img.shields.io/badge/license-Apache--2.0-green)

`agy-persistent` v0.3.0 is a Go binary and native Antigravity plugin for tasks with a testable finish line. Keep working in the current chat, or run a supervisor that starts fresh conversations in waves. **A model saying “done” is not a pass.** Every goal needs a verification command, a required artifact, or both.

| Mode | Start | Who can mark the goal `complete`? |
| :--- | :--- | :--- |
| `in_session` | `persist_arm` in the current chat | The authenticated `Stop` hook, after a passing check. It then disarms the chat. No background worker, automatic wave rotation or supervisor budgets. |
| `supervised` | `agy-persistent run` in the foreground or `persist_start` detached | The supervisor, after a clean `agy` result, a **fresh** outer check and a budget check at commit. A hook pass is provisional. |

## Install and upgrade

Install the Antigravity CLI (`agy`) and put `agy-persistent` on the `PATH` used by Antigravity. The installers fetch the latest **published release**, check SHA-256 for the binary and plugin bundle, and install the binary first. A published release may be older than this checkout.

**Linux and macOS** (amd64 or arm64):

```sh
curl -fsSL https://raw.githubusercontent.com/amidrent/agy-persistent/main/install.sh | sh
```

**Windows** (amd64, PowerShell):

```powershell
irm https://raw.githubusercontent.com/amidrent/agy-persistent/main/install.ps1 | iex
```

To pin a published tag, use `--version v0.3.0` or `-Version v0.3.0` with the downloaded script. Both installers accept `AGY_PERSISTENT_VERSION` and `AGY_PERSISTENT_BIN_DIR` (legacy fallbacks: `AGY_PERSIST_VERSION` and `AGY_PERSIST_BIN_DIR`). To build this checkout instead, run `sh install.sh --from-source` or `./install.ps1 -FromSource` with Go 1.26+ and no version override.

The installers also provide `agy-persist` as a compatibility alias: a relative symlink on Linux/macOS, or a copy of `agy-persistent.exe` on Windows. Check `agy-persistent version` and restart Antigravity so it loads the matching plugin and MCP server.

### Upgrading from `agy-persist` v0.2 to `agy-persistent` v0.3

1. Pause work, disarm live chats and stop old supervisors and MCP servers. Back up your state. Upgrade every binary that uses the ledger, including the one on the hooks' `PATH`.
2. **State does not move automatically.** On Linux/macOS, move `~/.local/state/agy-persist` to `~/.local/state/agy-persistent` while stopped, including SQLite WAL sidecars, only if the destination does not exist. The same directory rename applies under `XDG_STATE_HOME` or `%LOCALAPPDATA%`. Never merge two state directories. Alternatively, keep the ledger in place and pass `--db /absolute/path/to/ledger.db` or set `AGY_PERSISTENT_DB` for both the CLI and Antigravity. Locks and new bindings still use the new state directory.
3. **Uninstall the old `agy-persist` plugin** before manually installing `agy-persistent`. The installers remove the old bundle from `~/.gemini/config/plugins` before installing the new one. Do not load both sets of hooks and MCP servers. The eight `persist_*` tool names have not changed.

### Upgrading a v5 ledger to v6

- Before migrating a file-backed v5 database, `agy-persistent` automatically creates a private, WAL-consistent `<dbPath>.v5.bak` via `VACUUM INTO`. A backup error stops migration; an existing backup is not overwritten. Protect it like the ledger.
- The atomic v6 migration installs SQLite write-guard triggers. Pre-v0.3 binaries lack `agy_v6_writer_ok()` and cannot insert, update or delete ledger rows. Reinstalling an old binary does **not** downgrade the database. A newer-than-supported schema is refused.
- An active v5 goal with a wall budget but no verifiable lease becomes `budget_limited`. Review it before resuming. Ambiguous legacy ownership becomes `unknown`: only after confirming it was supervised, use `agy-persistent resume <goal-id> --reconcile-mode=supervised` or `persist_resume` with `reconcile_mode: "supervised"`. This is **not** permission to bypass prompts; legacy permission settings can require separate `--yolo=false` or explicit consent.

## Define what must pass

For example, run a supervised goal from a Go workspace:

```sh
agy-persistent run --goal "Fix the refresh race and add a regression test" \
  --verify "go vet ./..." \
  --verify "go test -race ./..." \
  --deliverable internal/auth/refresh_test.go \
  --verify-timeout 4m --wall-budget 1h
```

For a live chat, pass arguments like these to `persist_arm`, using the actual conversation ID and workspace:

```json
{
  "conversation_id": "<current-conversation-id>",
  "cwd": ".",
  "goal": "Fix the refresh race and add a regression test",
  "verify_cmds": ["go vet ./...", "go test -race ./..."],
  "deliverables": ["internal/auth/refresh_test.go"],
  "verify_timeout": "150s"
}
```

1. **Admission.** Repeat `--verify` and `--deliverable` on the CLI. On MCP, use either `verify` (one string) or `verify_cmds` (an ordered array), never both. `deliverables` alone is valid. Blank commands, null gates and an empty command list without deliverables are invalid. Raw JSON-RPC validation rejects duplicate keys at any depth and unknown or incorrectly cased tool arguments (such as `Verify` or `deliverable`) with `-32602` before dispatch.
2. **Commands.** Each runs in its own shell in `cwd`, in the supplied order, under one shared deadline. The first failure stops the plan. New attempts rerun the checks; there is no negative-result cache. Choose commands safe to repeat.
3. **Required artifacts.** After all commands pass, the verifier audits every declared path relative to `cwd` using `os.OpenRoot`. Each must be a nonempty regular file or a directory containing one. A good file does not excuse a bad sibling: the audit checks all descendants, rejects escapes, cycles, dangling links, special files, unreadable trees and zero-byte-only directories, and fails closed above 100,000 entries. Valid, non-cyclic links within the workspace are allowed. Use tests to verify content; presence alone does not establish correctness.
4. **Progress evidence.** Separate pre/post workspace fingerprints are bounded (4 MiB of Git output, 10 MiB per hashed file, 20,000 entries). A cap, nested repository or non-timeout probe error can make progress unknown without invalidating a successful artifact audit. A fingerprint can never replace that audit.

## Operate from Antigravity

The plugin runs `agy-persistent mcp` over stdio and registers eight tools:

| Tool | Use |
| :--- | :--- |
| `persist_arm` | Bind the current `conversation_id` to a new goal or rearm its paused `goal_id`. |
| `persist_disarm` | Stop an armed chat by `conversation_id` or `goal_id`. Set `pause: true` to allow rearm; otherwise it cancels. |
| `persist_start` | Launch a detached supervised goal. Returns `goal_id`, `intent_id`, `status`, `pid` and `log_path`. |
| `persist_status` | Inspect mode, status, checks, counters, waves, receipts and recent events. Active chats include a `reassert_hint`. |
| `persist_list` | Find recent goals in the ledger. |
| `persist_resume` | Recover a supervised goal in a detached supervisor, optionally overriding wave or budget limits. |
| `persist_pause` | Pause by goal ID. For an armed chat this removes the binding, not the interactive `agy` process. |
| `persist_cancel` | Cancel by goal ID and stop owned work. A canceled goal cannot be resumed. |

### Live chat: Stop, pause and rearm

`SessionStart` supplies the mission. A normal, fully idle `Stop` checks the plan and can request a continuation on failure. Repeated failures can block the goal (default: three); exhausting the chat continuation allowance (default: 15) pauses and disarms it. Provider errors can block the goal or leave it `usage_limited`.

`persist_arm` rejects `verify_timeout` above **150s** (default `120s`). Time starts at hook entry, not at each command. The operation allows cleanup within a 165s envelope under the host's 180s `Stop` timeout. For a supervised plan **over 150s**, the hook defers to the outer verifier instead of running a partial check.

To **rearm** a paused chat, call `persist_arm` with `{"conversation_id":"<same-chat>","goal_id":"<paused-goal>"}`. This creates a new generation and binding without changing the objective or gates. Do not use `persist_resume` for `in_session` goals.

`USER_CANCELED` is handled even before the chat is idle. A provably stale delivery is ignored; a current one cancels the goal. Immediately after rearm, if there is no current Stop or readable transcript to establish ownership and the delivery cannot be proved stale, the hook **pauses and disarms** with `ambiguous_cancel_after_rearm`. Check the user's intent before rearming again. Cancellation and safe pause revoke pending checks and stop owned verifiers, not the chat.

### Supervised waves and recovery

- A workspace lock and durable claim coordinate writers across ledgers using the same state directory. Admission moves from `starting` to `active` for a specific intent and generation. Detached `starting_timeout` means activation is **unconfirmed**: check `persist_status` before retrying. Do not nest a new persistent run inside a wave.
- An unlaunchable binary, nonzero exit, timeout, missing or malformed terminal result, provider error or cancellation cannot be turned into success by passing artifacts. With a token budget, insufficient usage evidence also blocks completion. Quota waits consume wall time.
- Hook retries for the same delivery share a reservation. A newer delivery supersedes the previous one; a stale verifier cannot settle it. An outer failure matching the same turn need not count twice, but a new assistant turn counts as a new attempt even during rotation. Unknown progress has a separate bounded streak.
- A single active wall lease covers wave setup through outer verification; active backoff also uses a lease. Sync, close and crash recovery advance one watermark (`max(recorded, base + elapsed)`) without double-charging. Cleanly paused time does not count. Recovery charges elapsed time up to the lease deadline; a reboot, missing boot identity or clock rollback during recovery charges the full lease and stops as `budget_limited`.
- An immutable `WaveReceipt` records the first observed execution outcome, artifact verdict and usage evidence for a goal, generation and wave. Missing counters are not measured zeroes. A `HandoffSnapshot` is trusted only at the exact ledger head: goal, mode, generation, wave, attempt, latest applicable event, contract digest and disposition. Stale handoffs are rebuilt from the ledger and workspace. The next wave gets a fixed policy prefix and a sanitized `DATA_ONLY` tail, not the previous transcript.

## Security boundary

**Verification is not a sandbox.** Configured commands run as the current OS user via `sh -c` on Linux/macOS or `%COMSPEC% /D /S /C` on Windows. They can read files, use available network access and change state outside the workspace. Review commands and repository scripts first. Use a separate restricted account or isolated environment for untrusted work. `--yolo` affects `agy` permission prompts, not verifier privileges.

- Verifier shells and Git probes strip both `AGY_PERSISTENT_*` and legacy `AGY_PERSIST_*` case-insensitively and filter known provider/cloud credential variables while retaining the build environment. The supervisor injects `AGY_PERSISTENT_GOAL_ID`, `AGY_PERSISTENT_TOKEN`, `AGY_PERSISTENT_GEN`, `AGY_PERSISTENT_WAVE` and `AGY_PERSISTENT_DB` into the `agy` child for hook authentication. Either `AGY_PERSISTENT_GOAL_ID` or legacy `AGY_PERSIST_GOAL_ID` blocks nested `persist_arm`, `persist_start` and `persist_resume`. Filtering does not hide every secret, credential file or agent socket.
- Verifier output is sanitized **before** the 1 MiB capture limit. Streaming redaction tracks recognized secret assignments and private-key blocks across chunks. CLI/MCP summaries, reports and missions use sanitized views, not the executable command list. Redaction is best effort; never embed secrets in objectives, command lines or artifacts. The private ledger stores executable commands.
- `PostToolUse` masks oversized `run_command` results with a bounded UTF-8 preview and, when available, a private spill log (default `<stateDir>/tool-logs`, quota 50 MiB / 200 files). Logs are sanitized by default. `AGY_PERSISTENT_SPILL_RAW=1` explicitly enables **unredacted spill files**; previews remain sanitized. Small or unmasked results pass through unchanged.
- Verifiers are registered before release and tracked by process identity in a Unix process group or a unique Windows Job Object. Cancellation serializes against release. Unconfirmed cleanup prevents another verifier launch. This is lifecycle control, not isolation from hostile code.

State defaults to `$HOME/.local/state/agy-persistent` on Linux/macOS and `%LOCALAPPDATA%\agy-persistent` on Windows. An absolute `XDG_STATE_HOME` selects `<XDG_STATE_HOME>/agy-persistent`. Keep the private SQLite WAL ledger (`<stateDir>/ledger.db`, overridden by `--db` or `AGY_PERSISTENT_DB`) and state outside the workspace. Use absolute ledger paths. Private files use Unix owner/mode checks or Windows owner/DACL checks.

If `AGY_PERSISTENT_DB` or `AGY_PERSISTENT_SPILL_RAW` is unset or empty, its legacy counterpart (`AGY_PERSIST_DB` or `AGY_PERSIST_SPILL_RAW`) is used. Set `AGY_PERSISTENT_SPILL_RAW=0` to override a legacy raw-log opt-in.

## CLI reference

Positional arity is strict. Flags may follow a goal ID, e.g. `agy-persistent status <goal-id> --json`. Surplus arguments are rejected before work begins.

| Command | Positional arguments | Purpose |
| :--- | :---: | :--- |
| `agy-persistent run [flags]` | 0 | Create and run a supervised goal. |
| `agy-persistent resume <goal-id> [flags]` | 1 | Recover paused, crashed, blocked or limited supervised work. |
| `agy-persistent status [goal-id] [--cwd ...] [--json]` | 0–1 | Inspect a goal or look up the latest one. |
| `agy-persistent list [--limit N] [--json]` | 0 | List recent goals. |
| `agy-persistent pause <goal-id> [--json]` | 1 | Pause owned work. |
| `agy-persistent cancel <goal-id> [--json]` | 1 | Cancel owned work. |
| `agy-persistent report <goal-id>` | 1 | Print a Markdown summary, waves and events. |
| `agy-persistent hook <session-start\|post-tool-use\|stop>` | 1 | Handle a plugin lifecycle event. |
| `agy-persistent mcp [--db ...]` | 0 | Serve JSON-RPC over stdio. |
| `agy-persistent version` | 0 | Print version and build information. |

### `run` flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--goal` / `--goal-file` | required | Objective text or file. |
| `--verify` | repeatable | Ordered shell command; each must exit `0`. |
| `--deliverable` | repeatable | Required file or directory relative to `--cwd`. |
| `--cwd` | current directory | Target workspace. |
| `--name` / `--goal-id` | unnamed / generated | Display name and optional ID (1–128 ASCII letters, digits, `-`, `_`). |
| `--model` / `--effort` | `gemini-4-neon` / `xhigh` | Requested model and effort; empty effort omits it. |
| `--max-waves` | `10` | Maximum work waves. |
| `--max-continuations-per-wave` | `5` | Hook continuations before requesting rotation. |
| `--max-no-progress` | `3` | Identical failures before blocking. |
| `--verify-timeout` | `120s` | Shared plan timeout, in whole seconds. |
| `--wave-timeout` | `20m` | Per-wave `agy --print-timeout` cap. |
| `--wall-budget` | `4h` | Cumulative active wall time; `0` disables the limit. |
| `--token-budget` | `0` | Cumulative effective token limit; `0` disables it. |
| `--mask-bytes` | `6144` | Observation preview limit; `0` disables masking. |
| `--quota-backoff` / `--max-quota-waits` | `5m` / `6` | Base quota delay and maximum waits. |
| `--db` / `--agy-bin` | default ledger / `agy` | Ledger and Antigravity executable. |
| `--use-native-goal` | `false` | Prefix wave prompts with `/goal`. |
| `--yolo` | `false` | Explicitly forward `--dangerously-skip-permissions` to `agy`. |
| `--json` / `--quiet` | `false` | Send final JSON to stdout with progress on stderr, or suppress progress. |

`run` and `resume` stream progress by default. On an interactive terminal they also emit OSC 7501 status updates unless `--json` or `--quiet` is set. They exit `0` for committed completion, `1` for usage/validation/storage/runtime errors, `2` for other unsuccessful outcomes, `3` for `usage_limited`, and `130` for `paused`.

## Build and verify from source

From a checkout of [github.com/amidrent/agy-persistent](https://github.com/amidrent/agy-persistent) with Go 1.26+ and `agy` installed:

```sh
CGO_ENABLED=0 go build -trimpath -o bin/agy-persistent ./cmd/agy-persistent
export PATH="$PWD/bin:$PATH"
agy-persistent version
agy plugin validate ./plugin --strict --json
# Optional after putting the binary on your persistent PATH:
# agy plugin install ./plugin

go vet ./...
go test -race -count=1 ./...
# Linux: run the 13 targeted mutation checks in an isolated source copy.
go run ./scripts/verify-mutants.go
```

The mutation check requires all 13 baseline tests to run and pass without skips. Each overlay must compile and make its exact test fail at the expected assertion. A build error is not a kill.

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](./LICENSE).
