//go:build unix

package supervisor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"agy-persistent/internal/store"
)

func writeFakeAgy(t *testing.T, scriptBody string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "fake-agy")
	full := "#!/bin/sh\nset -eu\n" + scriptBody + "\n"
	if err := os.WriteFile(bin, []byte(full), 0o755); err != nil {
		t.Fatalf("write fake agy: %v", err)
	}
	return bin
}

func TestMultiWaveRecoveryAndExactTokenAggregation(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

	fakeAgy := writeFakeAgy(t, `
wave="${AGY_PERSISTENT_WAVE:-1}"
# Verify trusted env vars are injected and NO .agy-persistent/active.json exists in cwd.
[ -n "${AGY_PERSISTENT_GOAL_ID:-}" ]
[ -n "${AGY_PERSISTENT_TOKEN:-}" ]
[ -n "${AGY_PERSISTENT_GEN:-}" ]
[ ! -e ".agy-persistent/active.json" ]

if [ "$wave" = "1" ]; then
  echo 'partial' > work.txt
  printf '%s\n' '{"event":"init","conversation_id":"conv-w1","init":{"model":"gemini-4-neon","cwd":"."}}'
  printf '%s\n' '{"event":"step_update","step_update":{"conversation_id":"conv-w1","step_index":1,"state":"DONE","step_type":"agent_response","duration_seconds":1.2,"usage":{"input_tokens":500,"output_tokens":100,"thinking_tokens":50,"cache_read_tokens":200,"total_tokens":650}}}'
  printf '%s\n' '{"event":"result","result":{"conversation_id":"conv-w1","status":"SUCCESS","response":"hit max invocations","duration_seconds":2.5,"num_turns":4,"finished_reason":"MAX_INVOCATIONS","usage":{"input_tokens":1000,"output_tokens":200,"thinking_tokens":100,"cache_read_tokens":700,"total_tokens":1300}}}'
  exit 0
fi
echo 'PASS' > work.txt
echo 'deliverable content' > result.md
printf '%s\n' '{"event":"init","conversation_id":"conv-w2","init":{"model":"gemini-4-neon","cwd":"."}}'
printf '%s\n' '{"event":"result","result":{"conversation_id":"conv-w2","status":"SUCCESS","response":"all done","duration_seconds":1.8,"num_turns":2,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":2000,"output_tokens":300,"thinking_tokens":150,"cache_read_tokens":1700,"total_tokens":2450}}}'
`)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Name:         "multi-wave",
		Objective:    "produce PASS and result.md",
		Cwd:          cwd,
		VerifyCmd:    "grep -qx PASS work.txt",
		Deliverables: []string{"result.md"},
		Model:        "gemini-4-neon",
		Effort:       "xhigh",
		AgyBin:       fakeAgy,
		MaxWaves:     5,
		Yolo:         false,
	})
	if err != nil {
		t.Fatal(err)
	}

	sup := New(st, nil)
	finalGoal, err := sup.RunGoal(context.Background(), g.ID)
	if err != nil {
		t.Fatalf("RunGoal: %v", err)
	}
	if finalGoal.Status != store.StatusComplete || finalGoal.CompletedAt == "" {
		t.Fatalf("expected status complete with completed_at, got %+v", finalGoal)
	}
	if finalGoal.CurrentWave != 2 {
		t.Fatalf("expected 2 waves, got %d", finalGoal.CurrentWave)
	}
	if finalGoal.InputTokens != 3000 || finalGoal.OutputTokens != 500 || finalGoal.ThinkingTokens != 250 || finalGoal.CacheReadTokens != 2400 || finalGoal.TotalTokens != 3750 {
		t.Fatalf("unexpected token aggregation: %+v", finalGoal)
	}
	// P2 #1 consistent formula: 2400 / (3000 + 2400) = 44.44%
	if math.Abs(finalGoal.CacheHitPct-44.4444) > 0.05 {
		t.Fatalf("expected ~44.44%% cache hit pct, got %.2f", finalGoal.CacheHitPct)
	}
	waves, err := st.ListWaves(g.ID)
	if err != nil || len(waves) != 2 {
		t.Fatalf("expected 2 waves, got %d (err=%v)", len(waves), err)
	}
	if waves[0].HandoffReason != "MAX_INVOCATIONS" || waves[0].ConversationID != "conv-w1" || waves[0].VerifyPassed {
		t.Fatalf("unexpected wave 1 metadata: %+v", waves[0])
	}
	if !waves[1].VerifyPassed || waves[1].ConversationID != "conv-w2" {
		t.Fatalf("unexpected wave 2 metadata: %+v", waves[1])
	}
	// Zero .agy-persistent files written to workspace!
	if _, err := os.Stat(filepath.Join(cwd, ".agy-persistent")); !os.IsNotExist(err) {
		t.Fatalf("expected NO .agy-persistent directory created inside workspace")
	}
}

func TestFailClosedOuterVerificationWithoutStopHook(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

	fakeAgy := writeFakeAgy(t, `
wave="${AGY_PERSISTENT_WAVE:-1}"
if [ "$wave" = "1" ]; then
  echo 'broken' > status.txt
  printf '%s\n' '{"event":"result","result":{"conversation_id":"c1","status":"SUCCESS","response":"I am done!","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":100,"output_tokens":20,"total_tokens":120}}}'
  exit 0
fi
echo 'ok' > status.txt
printf '%s\n' '{"event":"result","result":{"conversation_id":"c2","status":"SUCCESS","response":"Actually fixed now","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":150,"output_tokens":30,"total_tokens":180}}}'
`)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective: "make status.txt ok",
		Cwd:       cwd,
		VerifyCmd: "grep -qx ok status.txt",
		AgyBin:    fakeAgy,
		MaxWaves:  4,
	})
	if err != nil {
		t.Fatal(err)
	}

	sup := New(st, nil)
	finalGoal, err := sup.RunGoal(context.Background(), g.ID)
	if err != nil {
		t.Fatalf("RunGoal: %v", err)
	}
	if finalGoal.Status != store.StatusComplete || finalGoal.CurrentWave != 2 {
		t.Fatalf("expected fail-closed wave 2 completion, got status=%s wave=%d", finalGoal.Status, finalGoal.CurrentWave)
	}
	if finalGoal.TotalTokens != 300 {
		t.Fatalf("expected 300 total tokens, got %d", finalGoal.TotalTokens)
	}
}

func TestUsageLimitedBackoffZeroTokensAndRecovery(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

	fakeAgy := writeFakeAgy(t, `
wave="${AGY_PERSISTENT_WAVE:-1}"
if [ "$wave" = "1" ]; then
  printf '%s\n' '{"event":"result","result":{"conversation_id":"c-429","status":"ERROR","error":"HTTP 429 RESOURCE_EXHAUSTED: quota exceeded","num_turns":0,"usage":{"input_tokens":0,"output_tokens":0,"total_tokens":0}}}'
  exit 1
fi
echo 'ready' > done.txt
printf '%s\n' '{"event":"result","result":{"conversation_id":"c-ok","status":"SUCCESS","response":"completed","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":400,"output_tokens":50,"cache_read_tokens":300,"total_tokens":450}}}'
`)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective:      "survive 429",
		Cwd:            cwd,
		VerifyCmd:      "test -s done.txt",
		Deliverables:   []string{"done.txt"},
		AgyBin:         fakeAgy,
		MaxWaves:       3,
		QuotaBackoffMS: 50,
		MaxQuotaWaits:  3,
	})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	sup := New(st, nil)
	finalGoal, err := sup.RunGoal(context.Background(), g.ID)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("RunGoal: %v", err)
	}
	if finalGoal.Status != store.StatusComplete {
		t.Fatalf("expected complete after quota recovery, got %s", finalGoal.Status)
	}
	if finalGoal.QuotaWaits != 1 {
		t.Fatalf("expected 1 quota wait, got %d", finalGoal.QuotaWaits)
	}
	if elapsed < 45*time.Millisecond {
		t.Fatalf("expected at least 50ms backoff sleep, elapsed=%s", elapsed)
	}
	waves, _ := st.ListWaves(g.ID)
	if len(waves) != 2 || waves[0].Status != store.WaveUsageLimited || waves[0].TotalTokens != 0 {
		t.Fatalf("expected wave 1 usage_limited with 0 tokens, got %+v", waves)
	}
	if waves[1].Status != store.WaveCompleted || !waves[1].VerifyPassed {
		t.Fatalf("expected wave 2 completed & verified, got %+v", waves[1])
	}
}

func TestP1ResumeTerminatesSurvivingOrphanChildGroupBeforeNextWave(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

	fakeAgy := writeFakeAgy(t, `
wave="${AGY_PERSISTENT_WAVE:-1}"
echo "wave-$wave" > artifact.txt
printf '%s\n' '{"event":"result","result":{"conversation_id":"conv-resumed","status":"SUCCESS","response":"recovered","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":500,"output_tokens":100,"cache_read_tokens":400,"total_tokens":600}}}'
`)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective:    "recover after SIGKILL with live orphan",
		Cwd:          cwd,
		VerifyCmd:    "grep -qx wave-2 artifact.txt",
		Deliverables: []string{"artifact.txt"},
		AgyBin:       fakeAgy,
		MaxWaves:     4,
	})
	if err != nil {
		t.Fatal(err)
	}
	gen1, _, err := st.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}
	w1, err := st.StartWave(g.ID, gen1)
	if err != nil {
		t.Fatal(err)
	}

	// Spawn a real detached orphan child process group (simulating surviving agy after supervisor SIGKILL).
	orphanCmd := exec.Command("sh", "-c", "sleep 30 & wait")
	orphanCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := orphanCmd.Start(); err != nil {
		t.Fatalf("start orphan: %v", err)
	}
	orphanPID := orphanCmd.Process.Pid
	orphanDone := make(chan error, 1)
	go func() { orphanDone <- orphanCmd.Wait() }()
	defer func() {
		_ = syscall.Kill(-orphanPID, syscall.SIGKILL)
	}()

	if err := st.SetWaveProcess(g.ID, w1.WaveNum, gen1, orphanPID, orphanPID, store.ProcessStartTicks(orphanPID)); err != nil {
		t.Fatal(err)
	}
	_ = st.UpdateWaveUsage(g.ID, w1.WaveNum, gen1, store.TokenUsage{
		InputTokens:  200,
		OutputTokens: 40,
		TotalTokens:  240,
	}, 1, 1.0)

	// ResumeGoal must terminate the surviving orphan child group BEFORE launching Wave 2!
	sup := New(st, nil)
	finalGoal, recovered, err := sup.ResumeGoal(context.Background(), g.ID, store.ResumeOverrides{})
	if err != nil {
		t.Fatalf("ResumeGoal: %v", err)
	}
	if recovered != 1 || finalGoal.Status != store.StatusComplete {
		t.Fatalf("expected 1 recovered wave & complete, got recovered=%d status=%s", recovered, finalGoal.Status)
	}

	// Verify orphan exited cleanly (reaped) and process group is gone!
	select {
	case <-orphanDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected orphaned child process group %d to be terminated on resume", orphanPID)
	}
	if store.ProcessGroupAlive(orphanPID) {
		t.Fatalf("orphaned process group %d is still alive after resume!", orphanPID)
	}

	if finalGoal.TotalTokens != 840 {
		t.Fatalf("expected preserved wave 1 (240) + wave 2 (600) = 840 tokens, got %d", finalGoal.TotalTokens)
	}
	waves, _ := st.ListWaves(g.ID)
	if len(waves) != 2 || waves[0].Status != store.WaveInterrupted || waves[1].Status != store.WaveCompleted {
		t.Fatalf("unexpected waves after recovery: %+v", waves)
	}
}

func TestP1ConcurrentSupervisorsWorkspaceFlockRejected(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

	readyFile := filepath.Join(cwd, "sup1.ready")
	fakeAgy := writeFakeAgy(t, fmt.Sprintf(`
touch %q
sleep 20
`, readyFile))

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g1, err := st.CreateGoal(store.CreateGoalParams{
		Objective: "sup 1",
		Cwd:       cwd,
		VerifyCmd: "false",
		AgyBin:    fakeAgy,
	})
	if err != nil {
		t.Fatal(err)
	}
	g2, err := st.CreateGoal(store.CreateGoalParams{
		Objective: "sup 2 same cwd",
		Cwd:       cwd,
		VerifyCmd: "false",
		AgyBin:    fakeAgy,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()
	sup1Done := make(chan error, 1)
	go func() {
		_, err := New(st, nil).RunGoal(ctx1, g1.ID)
		sup1Done <- err
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(readyFile); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Second supervisor targeting the same workspace MUST fail immediately with ErrWorkspaceLocked!
	_, err = New(st, nil).RunGoal(context.Background(), g2.ID)
	if !errors.Is(err, store.ErrWorkspaceLocked) {
		t.Fatalf("expected ErrWorkspaceLocked for concurrent supervisor on same cwd, got %v", err)
	}
	// Resume on the locked workspace must also be rejected!
	_, _, err = New(st, nil).ResumeGoal(context.Background(), g1.ID, store.ResumeOverrides{})
	if !errors.Is(err, store.ErrWorkspaceLocked) {
		t.Fatalf("expected ErrWorkspaceLocked for concurrent resume, got %v", err)
	}

	cancel1()
	<-sup1Done
}

func TestP1PauseAndCancelDuringQuotaBackoffNeverReactivate(t *testing.T) {
	for _, action := range []string{"pause", "cancel"} {
		t.Run(action, func(t *testing.T) {
			t.Setenv("XDG_STATE_HOME", t.TempDir())
			cwd := t.TempDir()
			dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

			waveLog := filepath.Join(t.TempDir(), "waves.log")
			fakeAgy := writeFakeAgy(t, fmt.Sprintf(`
echo "wave-${AGY_PERSISTENT_WAVE}" >> %q
printf '%%s\n' '{"event":"result","result":{"conversation_id":"c-429","status":"ERROR","error":"HTTP 429 RESOURCE_EXHAUSTED","num_turns":0}}'
exit 1
`, waveLog))

			st, err := store.Open(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()

			g, err := st.CreateGoal(store.CreateGoalParams{
				Objective:      "respect " + action + " during backoff",
				Cwd:            cwd,
				VerifyCmd:      "false",
				AgyBin:         fakeAgy,
				MaxWaves:       5,
				QuotaBackoffMS: 300,
				MaxQuotaWaits:  5,
			})
			if err != nil {
				t.Fatal(err)
			}

			done := make(chan *store.Goal, 1)
			go func() {
				finalGoal, _ := New(st, nil).RunGoal(context.Background(), g.ID)
				done <- finalGoal
			}()

			// Wait until goal enters usage_limited, then pause or cancel via SQLite.
			deadline := time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				cur, err := st.GetGoal(g.ID)
				if err == nil && cur.Status == store.StatusUsageLimited {
					break
				}
				time.Sleep(15 * time.Millisecond)
			}

			if action == "pause" {
				if _, err := st.PauseGoal(g.ID); err != nil {
					t.Fatalf("PauseGoal during backoff: %v", err)
				}
			} else {
				if _, err := st.CancelGoal(g.ID); err != nil {
					t.Fatalf("CancelGoal during backoff: %v", err)
				}
			}

			finalGoal := <-done
			wantStatus := store.StatusPaused
			if action == "cancel" {
				wantStatus = store.StatusCanceled
			}
			if finalGoal == nil || finalGoal.Status != wantStatus {
				t.Fatalf("expected final status %s after %s during backoff, got %+v", wantStatus, action, finalGoal)
			}
			wavesRaw, _ := os.ReadFile(waveLog)
			if lines := strings.Split(strings.TrimSpace(string(wavesRaw)), "\n"); len(lines) != 1 {
				t.Fatalf("expected NO second wave launched after %s during backoff, got waves: %v", action, lines)
			}
		})
	}
}

func TestP1LiveTokenBudgetKillsWaveMidStream(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

	fakeAgy := writeFakeAgy(t, `
printf '%s\n' '{"event":"init","conversation_id":"conv-tok","init":{"model":"gemini-4-neon","cwd":"."}}'
printf '%s\n' '{"event":"step_update","step_update":{"conversation_id":"conv-tok","step_index":1,"state":"DONE","step_type":"agent_response","duration_seconds":0.2,"usage":{"input_tokens":500,"output_tokens":150,"total_tokens":650}}}'
sleep 30
`)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective:   "enforce hard live token budget",
		Cwd:         cwd,
		VerifyCmd:   "true",
		AgyBin:      fakeAgy,
		TokenBudget: 500,
		MaxWaves:    3,
	})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	finalGoal, err := New(st, nil).RunGoal(context.Background(), g.ID)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("RunGoal: %v", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("expected live token budget kill promptly, took %s", elapsed)
	}
	if finalGoal.Status != store.StatusBudgetLimited {
		t.Fatalf("expected status budget_limited, got %s", finalGoal.Status)
	}
	waves, _ := st.ListWaves(g.ID)
	if len(waves) != 1 || waves[0].Status != store.WaveBudgetLimited {
		t.Fatalf("expected 1 budget_limited wave, got %+v", waves)
	}
}

func TestP1HardWallBudgetCapsWaveTimeout(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

	fakeAgy := writeFakeAgy(t, `
sleep 30
`)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective:      "enforce hard wall budget",
		Cwd:            cwd,
		VerifyCmd:      "true",
		AgyBin:         fakeAgy,
		WaveTimeoutSec: 60, // Much larger than wall budget!
		WallBudgetSec:  1,
		MaxWaves:       3,
	})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	finalGoal, err := New(st, nil).RunGoal(context.Background(), g.ID)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("RunGoal: %v", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("expected wave capped by 1s wall budget, took %s", elapsed)
	}
	if finalGoal.Status != store.StatusBudgetLimited {
		t.Fatalf("expected status budget_limited, got %s", finalGoal.Status)
	}
}

func TestSignalPauseCleansUpProcess(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

	readyFile := filepath.Join(cwd, "started.flag")
	fakeAgy := writeFakeAgy(t, fmt.Sprintf(`
touch %q
sleep 30
`, readyFile))

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective: "pause cleanly",
		Cwd:       cwd,
		VerifyCmd: "false",
		AgyBin:    fakeAgy,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(readyFile); err == nil {
				cancel()
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
	}()

	sup := New(st, nil)
	finalGoal, err := sup.RunGoal(ctx, g.ID)
	if err != nil {
		t.Fatalf("RunGoal: %v", err)
	}
	if finalGoal.Status != store.StatusPaused {
		t.Fatalf("expected paused after cancel, got %s", finalGoal.Status)
	}
}

func TestR2StreamUserCanceledNeverBecomesCompleteEvenWithPassingVerify(t *testing.T) {
	for _, reason := range []string{"USER_CANCELED", "user_canceled"} {
		t.Run(reason, func(t *testing.T) {
			t.Setenv("XDG_STATE_HOME", t.TempDir())
			cwd := t.TempDir()
			dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")
			verifyMarker := filepath.Join(t.TempDir(), "verify.ran")

			fakeAgy := writeFakeAgy(t, fmt.Sprintf(`
printf '%%s\n' '{"event":"result","result":{"conversation_id":"conv-uc","status":"ERROR","error":"user canceled","num_turns":1,"finished_reason":%q}}'
`, reason))

			st, err := store.Open(dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()

			g, err := st.CreateGoal(store.CreateGoalParams{
				Objective: "user cancel must never complete",
				Cwd:       cwd,
				VerifyCmd: fmt.Sprintf("touch %q", verifyMarker),
				AgyBin:    fakeAgy,
				MaxWaves:  3,
			})
			if err != nil {
				t.Fatal(err)
			}

			finalGoal, err := New(st, nil).RunGoal(context.Background(), g.ID)
			if err != nil {
				t.Fatalf("RunGoal: %v", err)
			}
			if finalGoal.Status != store.StatusCanceled {
				t.Fatalf("expected canceled (never complete!) on finished_reason=%q, got %q", reason, finalGoal.Status)
			}
			if _, err := os.Stat(verifyMarker); !os.IsNotExist(err) {
				t.Fatalf("outer verify_cmd MUST NOT run after stream USER_CANCELED!")
			}
			waves, _ := st.ListWaves(g.ID)
			if len(waves) != 1 || waves[0].Status != store.WaveInterrupted || waves[0].VerifyPassed {
				t.Fatalf("expected single interrupted wave with verify_passed=false, got %+v", waves)
			}
		})
	}
}

func TestR2ResumeTerminatesOrphanedOuterVerifyProcessGroup(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

	fakeAgy := writeFakeAgy(t, `
echo "ok" > done.txt
printf '%s\n' '{"event":"result","result":{"conversation_id":"conv-after-verify-kill","status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":100,"output_tokens":20,"total_tokens":120}}}'
`)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective:    "cleanup orphaned verify group on resume",
		Cwd:          cwd,
		VerifyCmd:    "grep -qx ok done.txt",
		Deliverables: []string{"done.txt"},
		AgyBin:       fakeAgy,
	})
	if err != nil {
		t.Fatal(err)
	}
	gen1, _, err := st.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}
	w1, err := st.StartWave(g.ID, gen1)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an orphaned outer verify_cmd group left alive after supervisor SIGKILL
	// (including a SIGTERM-ignoring descendant whose leader exits on SIGTERM!).
	descPIDFile := filepath.Join(t.TempDir(), "verify_desc.pid")
	vCmd := exec.Command("sh", "-c", fmt.Sprintf(`
		(trap '' TERM; echo $$ > %q; sleep 30) &
		trap 'exit 0' TERM
		sleep 30 &
		wait
	`, descPIDFile))
	vCmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := vCmd.Start(); err != nil {
		t.Fatal(err)
	}
	vPID := vCmd.Process.Pid
	vDone := make(chan error, 1)
	go func() { vDone <- vCmd.Wait() }()
	defer func() { _ = syscall.Kill(-vPID, syscall.SIGKILL) }()

	var descPID int
	for dl := time.Now().Add(3 * time.Second); time.Now().Before(dl); time.Sleep(15 * time.Millisecond) {
		if b, err := os.ReadFile(descPIDFile); err == nil {
			if _, err := fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &descPID); err == nil && descPID > 1 {
				break
			}
		}
	}
	if descPID <= 1 {
		t.Fatalf("verify descendant did not start")
	}

	if err := st.SetWaveVerifyProcess(g.ID, w1.WaveNum, gen1, vPID, vPID, store.ProcessStartTicks(vPID)); err != nil {
		t.Fatal(err)
	}

	finalGoal, recovered, err := New(st, nil).ResumeGoal(context.Background(), g.ID, store.ResumeOverrides{})
	if err != nil {
		t.Fatalf("ResumeGoal: %v", err)
	}
	if recovered != 1 || finalGoal.Status != store.StatusComplete {
		t.Fatalf("expected 1 recovered wave and complete, got recovered=%d status=%s", recovered, finalGoal.Status)
	}
	<-vDone
	if store.ProcessGroupAlive(vPID) {
		t.Fatalf("orphaned outer verify process group %d survived resume!", vPID)
	}
	if err := syscall.Kill(descPID, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("orphaned outer verify descendant %d survived resume (err=%v)!", descPID, err)
	}
}

func TestR2SingleWallDeadlinePreventsLateCompleteWithDelayedGitProbe(t *testing.T) {
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not found")
	}
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

	if out, err := exec.Command(realGit, "-C", cwd, "init").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}

	// Slow git probe (0.55s) + passing verify_cmd (0.6s) with wall_budget_sec=1 MUST NOT commit complete!
	fakeBin := t.TempDir()
	slowGit := filepath.Join(fakeBin, "git")
	if err := os.WriteFile(slowGit, []byte("#!/bin/sh\nsleep 0.55\nexec "+realGit+" \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	fakeAgy := writeFakeAgy(t, `
printf '%s\n' '{"event":"result","result":{"conversation_id":"conv-wall","status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}}'
`)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective:      "strict single wall deadline",
		Cwd:            cwd,
		VerifyCmd:      "sleep 0.6",
		AgyBin:         fakeAgy,
		WallBudgetSec:  1,
		WaveTimeoutSec: 30,
		MaxWaves:       3,
	})
	if err != nil {
		t.Fatal(err)
	}

	finalGoal, err := New(st, nil).RunGoal(context.Background(), g.ID)
	if err != nil {
		t.Fatalf("RunGoal: %v", err)
	}
	if finalGoal.Status != store.StatusBudgetLimited {
		t.Fatalf("expected budget_limited when wall_budget_sec=1 exceeded across git probe + verify, got %q (wall=%.3fs)",
			finalGoal.Status, finalGoal.WallSeconds)
	}
}

func TestR2CumulativeEffectiveTokenBudgetAcrossWavesAndMixedPartialSteps(t *testing.T) {
	t.Run("two_waves_zero_output_no_total", func(t *testing.T) {
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		cwd := t.TempDir()
		dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

		// Two waves reporting 70 input tokens each and NO total_tokens. FL-5
		// requires observed zero output (input alone now blocks on wave 1).
		fakeAgy := writeFakeAgy(t, `
wave="${AGY_PERSISTENT_WAVE:-1}"
if [ "$wave" = "1" ]; then
  printf '%s\n' '{"event":"result","result":{"conversation_id":"c-w1","status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":70,"output_tokens":0}}}'
  exit 0
fi
echo "PASS" > done.txt
printf '%s\n' '{"event":"result","result":{"conversation_id":"c-w2","status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":70,"output_tokens":0}}}'
`)

		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		g, err := st.CreateGoal(store.CreateGoalParams{
			Objective:   "enforce effective token budget across waves",
			Cwd:         cwd,
			VerifyCmd:   "grep -qx PASS done.txt",
			AgyBin:      fakeAgy,
			TokenBudget: 100,
			MaxWaves:    4,
		})
		if err != nil {
			t.Fatal(err)
		}

		finalGoal, err := New(st, nil).RunGoal(context.Background(), g.ID)
		if err != nil {
			t.Fatalf("RunGoal: %v", err)
		}
		if finalGoal.Status != store.StatusBudgetLimited {
			t.Fatalf("expected budget_limited on 70+70=140 >= 100 effective tokens, got %q", finalGoal.Status)
		}
		if finalGoal.InputTokens != 140 || finalGoal.TotalTokens != 0 || finalGoal.EffectiveTokens != 140 {
			t.Fatalf("expected input=140 total=0 (preserved!) effective=140, got input=%d total=%d effective=%d",
				finalGoal.InputTokens, finalGoal.TotalTokens, finalGoal.EffectiveTokens)
		}
	})

	t.Run("mixed_partial_steps_single_wave", func(t *testing.T) {
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		cwd := t.TempDir()
		dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

		// Step 1 reports input=70 (no total); Step 2 reports total=50 (no input); result has empty usage.
		// Effective tokens = 70 + 50 = 120 >= 100 -> budget_limited, while reported total_tokens=50 preserved!
		fakeAgy := writeFakeAgy(t, `
printf '%s\n' '{"event":"step_update","step_update":{"conversation_id":"c-mix","step_index":1,"usage":{"input_tokens":70}}}'
printf '%s\n' '{"event":"step_update","step_update":{"conversation_id":"c-mix","step_index":2,"usage":{"total_tokens":50}}}'
printf '%s\n' '{"event":"result","result":{"conversation_id":"c-mix","status":"SUCCESS","num_turns":2,"finished_reason":"NO_TOOL_CALL"}}'
`)

		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		g, err := st.CreateGoal(store.CreateGoalParams{
			Objective:   "mixed partial steps token budget",
			Cwd:         cwd,
			VerifyCmd:   "true",
			AgyBin:      fakeAgy,
			TokenBudget: 100,
			MaxWaves:    3,
		})
		if err != nil {
			t.Fatal(err)
		}

		finalGoal, err := New(st, nil).RunGoal(context.Background(), g.ID)
		if err != nil {
			t.Fatalf("RunGoal: %v", err)
		}
		if finalGoal.Status != store.StatusBudgetLimited {
			t.Fatalf("expected budget_limited for mixed partial steps (70+50=120 >= 100), got %q", finalGoal.Status)
		}
		if finalGoal.TotalTokens != 50 || finalGoal.EffectiveTokens != 120 {
			t.Fatalf("expected reported total=50 and effective=120, got total=%d effective=%d",
				finalGoal.TotalTokens, finalGoal.EffectiveTokens)
		}
	})
}

func TestR2LiveCancelNotDelayedBySQLiteBusyLock(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "locked_stream.db")

	readyFile := filepath.Join(t.TempDir(), "stream.ready")
	fakeAgy := writeFakeAgy(t, fmt.Sprintf(`
touch %q
printf '%%s\n' '{"event":"step_update","step_update":{"conversation_id":"c-lock","step_index":1,"usage":{"input_tokens":50,"total_tokens":50}}}'
sleep 30
`, readyFile))

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective: "live cancel bounded under sqlite lock",
		Cwd:       cwd,
		VerifyCmd: "false",
		AgyBin:    fakeAgy,
	})
	if err != nil {
		t.Fatal(err)
	}
	gen, tok, err := st.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}
	w, err := st.StartWave(g.ID, gen)
	if err != nil {
		t.Fatal(err)
	}

	// Lock SQLite exclusively on a separate connection right after child starts!
	locker, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Wait for child to start and register PID, then acquire exclusive lock and cancel ctx.
	doneCh := make(chan waveExecResult, 1)
	go func() {
		sup := New(st, nil)
		res := sup.runWaveProcess(ctx, g, w, gen, tok, "prompt", "", 10*time.Second, false, 0, false, time.Time{})
		doneCh <- res
	}()

	for dl := time.Now().Add(3 * time.Second); time.Now().Before(dl); time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(readyFile); err == nil {
			break
		}
	}
	lockConn, err := locker.Conn(context.Background())
	if err == nil {
		_, _ = lockConn.ExecContext(context.Background(), "BEGIN EXCLUSIVE")
	}

	cancelStart := time.Now()
	cancel()

	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		if lockConn != nil {
			_, _ = lockConn.ExecContext(context.Background(), "ROLLBACK")
			_ = lockConn.Close()
		}
		t.Fatalf("runWaveProcess stalled behind SQLite busy retries on live cancellation!")
	}
	elapsed := time.Since(cancelStart)
	if lockConn != nil {
		_, _ = lockConn.ExecContext(context.Background(), "ROLLBACK")
		_ = lockConn.Close()
	}
	if elapsed > 3*time.Second {
		t.Fatalf("live cancel took too long under SQLite lock: %s", elapsed)
	}
}

func TestR3Group5SupervisorPropagatesClearSupervisorProcessAndSecondaryFinishWaveErrors(t *testing.T) {
	t.Run("propagate_clear_supervisor_process_error", func(t *testing.T) {
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		cwd := t.TempDir()
		dbPath := filepath.Join(t.TempDir(), "state", "clear_sup_err.db")

		fakeAgy := writeFakeAgy(t, `
printf '%s\n' '{"event":"result","result":{"conversation_id":"c-clr","status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL"}}'
`)
		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		g, err := st.CreateGoal(store.CreateGoalParams{
			Objective: "propagate ClearSupervisorProcess error",
			Cwd:       cwd,
			VerifyCmd: "true",
			AgyBin:    fakeAgy,
		})
		if err != nil {
			t.Fatal(err)
		}

		// Inject a SQLite failure specifically on ClearSupervisorProcess (setting supervisor_pid back to 0).
		if _, err := st.DB().Exec(`
			CREATE TRIGGER fail_clear_supervisor
			BEFORE UPDATE ON goals
			WHEN OLD.supervisor_pid != 0 AND NEW.supervisor_pid = 0
			BEGIN
				SELECT RAISE(ABORT, 'injected clear_supervisor failure');
			END;
		`); err != nil {
			t.Fatal(err)
		}

		_, runErr := New(st, nil).RunGoal(context.Background(), g.ID)
		if runErr == nil || !strings.Contains(runErr.Error(), "clear supervisor process") {
			t.Fatalf("expected ClearSupervisorProcess error to propagate from RunGoal, got %v", runErr)
		}
	})

	t.Run("propagate_secondary_finish_wave_error", func(t *testing.T) {
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		cwd := t.TempDir()
		dbPath := filepath.Join(t.TempDir(), "state", "finish_wave_err.db")

		fakeAgy := writeFakeAgy(t, `
printf '%s\n' '{"event":"result","result":{"conversation_id":"c-fw","status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}}'
`)
		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		g, err := st.CreateGoal(store.CreateGoalParams{
			Objective: "propagate secondary FinishWave error",
			Cwd:       cwd,
			VerifyCmd: "true",
			AgyBin:    fakeAgy,
		})
		if err != nil {
			t.Fatal(err)
		}

		// Inject a persistence error on conversation_id update AND a secondary failure on FinishWave(WaveFailed).
		if _, err := st.DB().Exec(`
			CREATE TRIGGER fail_conv_update
			BEFORE UPDATE ON waves
			WHEN NEW.conversation_id != '' AND OLD.conversation_id = ''
			BEGIN
				SELECT RAISE(ABORT, 'injected persist_conv failure');
			END;
			CREATE TRIGGER fail_wave_failed_update
			BEFORE UPDATE ON waves
			WHEN NEW.status = 'failed'
			BEGIN
				SELECT RAISE(ABORT, 'injected finish_wave failure');
			END;
		`); err != nil {
			t.Fatal(err)
		}

		_, runErr := New(st, nil).RunGoal(context.Background(), g.ID)
		if runErr == nil {
			t.Fatalf("expected persistence + secondary FinishWave error to propagate")
		}
		if !strings.Contains(runErr.Error(), "injected persist_conv failure") || !strings.Contains(runErr.Error(), "injected finish_wave failure") {
			t.Fatalf("expected BOTH persistence and secondary FinishWave errors to propagate, got: %v", runErr)
		}
	})
}

func TestR3Group6FullSupervisorWallDeadlineContentionRegistrationAndCommit(t *testing.T) {
	// 1. Registration contention MUST NOT refund time to a quiet child past wallDeadline!
	t.Run("child_registration_contention_respects_absolute_wall_deadline", func(t *testing.T) {
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		cwd := t.TempDir()
		dbPath := filepath.Join(t.TempDir(), "state", "reg_contention.db")

		// Quiet child that produces no stdout and sleeps 30s.
		fakeAgy := writeFakeAgy(t, "exec sleep 30")
		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		g, err := st.CreateGoal(store.CreateGoalParams{
			Objective:      "quiet child bounded by single wallDeadline across registration",
			Cwd:            cwd,
			VerifyCmd:      "false",
			AgyBin:         fakeAgy,
			WallBudgetSec:  1,
			WaveTimeoutSec: 30,
		})
		if err != nil {
			t.Fatal(err)
		}
		gen, tok, err := st.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
		if err != nil {
			t.Fatal(err)
		}
		w, err := st.StartWave(g.ID, gen)
		if err != nil {
			t.Fatal(err)
		}

		// Hold BEGIN EXCLUSIVE for 550ms across child registration while absolute wallDeadline is 900ms away.
		locker, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer locker.Close()
		lockConn, err := locker.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lockConn.ExecContext(context.Background(), "BEGIN EXCLUSIVE"); err != nil {
			t.Fatal(err)
		}
		go func() {
			time.Sleep(550 * time.Millisecond)
			_, _ = lockConn.ExecContext(context.Background(), "ROLLBACK")
			_ = lockConn.Close()
		}()

		start := time.Now()
		wallDeadline := start.Add(900 * time.Millisecond)
		res := New(st, nil).runWaveProcess(
			context.Background(), g, w, gen, tok, "prompt", "",
			900*time.Millisecond, true, 0, true, wallDeadline,
		)
		elapsed := time.Since(start)
		if !res.WallBudgetExceeded || !res.TimedOut {
			t.Fatalf("expected WallBudgetExceeded+TimedOut, got %+v", res)
		}
		// If registration time (550ms) had been refunded after SetWaveProcess, elapsed would be >=1.45s!
		if elapsed > 1350*time.Millisecond {
			t.Fatalf("quiet child ran past absolute wallDeadline after registration contention: elapsed=%s", elapsed)
		}
	})

	// 2. Full-supervisor contention around atomic success commit: outer verify passes BEFORE wallDeadline,
	//    while an exclusive SQLite writer holds the DB lock across wallDeadline. Supervisor MUST NOT commit
	//    complete after the deadline and MUST cleanly transition to budget_limited!
	t.Run("full_supervisor_commit_contention_prevents_late_complete", func(t *testing.T) {
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		cwd := t.TempDir()
		dbPath := filepath.Join(t.TempDir(), "state", "commit_contention.db")
		verifyStarted := filepath.Join(t.TempDir(), "verify.started")

		fakeAgy := writeFakeAgy(t, `
printf '%s\n' '{"event":"result","result":{"conversation_id":"c-cc","status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}}'
`)
		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		g, err := st.CreateGoal(store.CreateGoalParams{
			Objective:      "full supervisor commit contention",
			Cwd:            cwd,
			VerifyCmd:      fmt.Sprintf("touch %q; sleep 0.15; exit 0", verifyStarted),
			AgyBin:         fakeAgy,
			WallBudgetSec:  1,
			WaveTimeoutSec: 30,
			MaxWaves:       2,
		})
		if err != nil {
			t.Fatal(err)
		}

		locker, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer locker.Close()

		type runResult struct {
			goal *store.Goal
			err  error
		}
		doneCh := make(chan runResult, 1)
		runStart := time.Now()
		go func() {
			fg, rErr := New(st, nil).RunGoal(context.Background(), g.ID)
			doneCh <- runResult{goal: fg, err: rErr}
		}()

		// Wait for outer verify to run (well before the 1s wallDeadline), then hold BEGIN EXCLUSIVE past wallDeadline!
		locked := false
		for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(5 * time.Millisecond) {
			if _, err := os.Stat(verifyStarted); err == nil {
				lockConn, cErr := locker.Conn(context.Background())
				if cErr == nil {
					if _, lErr := lockConn.ExecContext(context.Background(), "BEGIN EXCLUSIVE"); lErr == nil {
						locked = true
						rem := time.Until(runStart.Add(1250 * time.Millisecond))
						if rem > 0 {
							time.Sleep(rem)
						}
						_, _ = lockConn.ExecContext(context.Background(), "ROLLBACK")
						_ = lockConn.Close()
					} else {
						_ = lockConn.Close()
					}
				}
				break
			}
		}
		if !locked {
			t.Fatalf("failed to acquire SQLite exclusive lock during outer verify/commit window")
		}

		rr := <-doneCh
		if rr.err != nil {
			t.Fatalf("RunGoal returned error: %v", rr.err)
		}
		if rr.goal == nil || rr.goal.Status != store.StatusBudgetLimited {
			t.Fatalf("expected budget_limited when SQLite contention pushed completion past wallDeadline, got %+v", rr.goal)
		}
		if rr.goal.CompletedAt != "" {
			t.Fatalf("expected empty completed_at on budget_limited goal, got %q", rr.goal.CompletedAt)
		}
		waves, _ := st.ListWaves(g.ID)
		if len(waves) != 1 || waves[0].VerifyPassed {
			t.Fatalf("expected wave verify_passed=false when commit missed wallDeadline, got %+v", waves)
		}
	})
}

func TestR3Group3SupervisorOuterVerifyKillsDetachedBackgroundChildBeforeComplete(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "detached_verify.db")
	bgPIDFile := filepath.Join(t.TempDir(), "outer_bg.pid")

	fakeAgy := writeFakeAgy(t, `
printf '%s\n' '{"event":"result","result":{"conversation_id":"c-det","status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL"}}'
`)
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective: "kill detached background child before committing complete",
		Cwd:       cwd,
		VerifyCmd: fmt.Sprintf(`sh -c 'echo $$ > %q; exec sleep 5' </dev/null >/dev/null 2>&1 & sleep 0.08; exit 0`, bgPIDFile),
		AgyBin:    fakeAgy,
	})
	if err != nil {
		t.Fatal(err)
	}

	finalGoal, err := New(st, nil).RunGoal(context.Background(), g.ID)
	if err != nil {
		t.Fatalf("RunGoal: %v", err)
	}
	if finalGoal.Status != store.StatusComplete {
		t.Fatalf("expected complete, got %q", finalGoal.Status)
	}
	b, err := os.ReadFile(bgPIDFile)
	if err != nil {
		t.Fatalf("read outer_bg.pid: %v", err)
	}
	var bgPID int
	if _, err := fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &bgPID); err != nil || bgPID <= 1 {
		t.Fatalf("invalid bg pid %q", string(b))
	}
	if err := syscall.Kill(bgPID, 0); !errors.Is(err, syscall.ESRCH) {
		_ = syscall.Kill(bgPID, syscall.SIGKILL)
		t.Fatalf("detached outer verifier child pid %d survived RunGoal completion! err=%v", bgPID, err)
	}
}

func TestR4Group6ShortVerifyTimeoutDuringRegistrationNotBudgetLimited(t *testing.T) {
	setupGitCwd := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		runGit := func(args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=Test",
				"GIT_AUTHOR_EMAIL=test@example.com",
				"GIT_COMMITTER_NAME=Test",
				"GIT_COMMITTER_EMAIL=test@example.com",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, out)
			}
		}
		runGit("init")
		if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("hello\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit("add", "README.md")
		runGit("commit", "-m", "init")
		return dir
	}

	// 1. Exact L2_VERDICT_R4 repro: short verify_timeout (1s) expires during outer verify process
	//    registration while ample wall budget (30s) still remains. Goal MUST NOT become budget_limited;
	//    wave 1 records a normal verify timeout and wave 2 completes cleanly!
	t.Run("short_verify_timeout_during_registration_does_not_mark_budget_limited", func(t *testing.T) {
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		cwd := setupGitCwd(t)
		dbPath := filepath.Join(t.TempDir(), "state", "short_verify_reg.db")
		w1VerifyRan := filepath.Join(t.TempDir(), "w1_verify_ran.log")

		fakeAgy := writeFakeAgy(t, `
wave="${AGY_PERSISTENT_WAVE:-1}"
if [ "$wave" = "1" ]; then
  sleep 0.12
fi
printf '{"event":"result","result":{"conversation_id":"c-w%s","status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}}\n' "$wave"
`)
		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		g, err := st.CreateGoal(store.CreateGoalParams{
			Objective:        "short verify timeout during registration with wall budget remaining",
			Cwd:              cwd,
			VerifyCmd:        fmt.Sprintf("echo ok >> %q; exit 0", w1VerifyRan),
			AgyBin:           fakeAgy,
			VerifyTimeoutSec: 1,
			WallBudgetSec:    30,
			WaveTimeoutSec:   15,
			MaxWaves:         2,
			MaxNoProgress:    3,
		})
		if err != nil {
			t.Fatal(err)
		}

		locker, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer locker.Close()

		type runRes struct {
			goal *store.Goal
			err  error
		}
		doneCh := make(chan runRes, 1)
		go func() {
			fg, rErr := New(st, nil).RunGoal(context.Background(), g.ID)
			doneCh <- runRes{goal: fg, err: rErr}
		}()

		// Record wall_seconds once wave 1 has started (while fakeAgy sleeps 120ms), then wait until
		// post-wave syncWallLive increments wall_seconds AFTER runWaveProcess's final persistence pass!
		// Immediately hold BEGIN IMMEDIATE for 1.35s (> VerifyTimeoutSec=1s, << WallBudgetSec=30s)
		// across wave 1's outer verify registration!
		wallDuringWave1 := -1.0
		locked := false
		for dl := time.Now().Add(5 * time.Second); time.Now().Before(dl); time.Sleep(1 * time.Millisecond) {
			cur, gErr := st.GetGoal(g.ID)
			if gErr != nil || cur.CurrentWave != 1 {
				continue
			}
			if wallDuringWave1 < 0 {
				wallDuringWave1 = cur.WallSeconds
				continue
			}
			if cur.WallSeconds > wallDuringWave1 {
				lockConn, cErr := locker.Conn(context.Background())
				if cErr == nil {
					if _, lErr := lockConn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); lErr == nil {
						locked = true
						time.Sleep(1350 * time.Millisecond)
						_, _ = lockConn.ExecContext(context.Background(), "ROLLBACK")
						_ = lockConn.Close()
					} else {
						_ = lockConn.Close()
					}
				}
				break
			}
		}
		if !locked {
			t.Fatalf("failed to acquire SQLite write lock before wave 1 outer verify registration")
		}

		rr := <-doneCh
		if rr.err != nil {
			t.Fatalf("RunGoal returned unexpected error: %v", rr.err)
		}
		if rr.goal == nil || rr.goal.Status == store.StatusBudgetLimited {
			t.Fatalf("REGRESSION: short verify timeout during registration marked goal budget_limited with ~28s wall remaining! goal=%+v", rr.goal)
		}
		if rr.goal.Status != store.StatusComplete {
			t.Fatalf("expected goal to recover on wave 2 and complete, got status=%q waves=%d", rr.goal.Status, rr.goal.CurrentWave)
		}

		events, err := st.ListEvents(g.ID, 50)
		if err != nil {
			t.Fatal(err)
		}
		sawRegTimeout := false
		for _, ev := range events {
			if ev.EventType == "outer_verify_fail" && strings.Contains(ev.Message, "during process registration") {
				sawRegTimeout = true
			}
		}
		if !sawRegTimeout {
			t.Fatalf("test did not exercise wave 1 outer verify registration timeout path; events=%+v", events)
		}
	})

	// 2. Positive control: when the ACTUAL wall budget expires during outer verify registration,
	//    the goal MUST still transition cleanly to budget_limited!
	t.Run("actual_wall_expiry_during_verify_registration_marks_budget_limited", func(t *testing.T) {
		t.Setenv("XDG_STATE_HOME", t.TempDir())
		cwd := setupGitCwd(t)
		dbPath := filepath.Join(t.TempDir(), "state", "wall_verify_reg.db")

		fakeAgy := writeFakeAgy(t, `
sleep 0.12
printf '%s\n' '{"event":"result","result":{"conversation_id":"c-wall","status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL"}}'
`)
		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()

		g, err := st.CreateGoal(store.CreateGoalParams{
			Objective:        "actual wall budget expiry during outer verify registration",
			Cwd:              cwd,
			VerifyCmd:        "exit 0",
			AgyBin:           fakeAgy,
			VerifyTimeoutSec: 30,
			WallBudgetSec:    1,
			WaveTimeoutSec:   15,
			MaxWaves:         2,
		})
		if err != nil {
			t.Fatal(err)
		}

		locker, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer locker.Close()

		type runRes struct {
			goal *store.Goal
			err  error
		}
		doneCh := make(chan runRes, 1)
		runStart := time.Now()
		go func() {
			fg, rErr := New(st, nil).RunGoal(context.Background(), g.ID)
			doneCh <- runRes{goal: fg, err: rErr}
		}()

		wallDuringWave1 := -1.0
		locked := false
		for dl := time.Now().Add(3 * time.Second); time.Now().Before(dl); time.Sleep(1 * time.Millisecond) {
			cur, gErr := st.GetGoal(g.ID)
			if gErr != nil || cur.CurrentWave != 1 {
				continue
			}
			if wallDuringWave1 < 0 {
				wallDuringWave1 = cur.WallSeconds
				continue
			}
			if cur.WallSeconds > wallDuringWave1 {
				lockConn, cErr := locker.Conn(context.Background())
				if cErr == nil {
					if _, lErr := lockConn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); lErr == nil {
						locked = true
						rem := time.Until(runStart.Add(1300 * time.Millisecond))
						if rem > 0 {
							time.Sleep(rem)
						}
						_, _ = lockConn.ExecContext(context.Background(), "ROLLBACK")
						_ = lockConn.Close()
					} else {
						_ = lockConn.Close()
					}
				}
				break
			}
		}
		if !locked {
			t.Fatalf("failed to acquire SQLite write lock across wallDeadline")
		}

		rr := <-doneCh
		if rr.err != nil {
			t.Fatalf("RunGoal returned error: %v", rr.err)
		}
		if rr.goal == nil || rr.goal.Status != store.StatusBudgetLimited {
			t.Fatalf("expected budget_limited on actual wall expiry during verify registration, got %+v", rr.goal)
		}
		events, err := st.ListEvents(g.ID, 50)
		if err != nil {
			t.Fatal(err)
		}
		sawWallReg := false
		for _, ev := range events {
			if ev.EventType == "wall_budget_exceeded" && strings.Contains(ev.Message, "outer verify registration") {
				sawWallReg = true
			}
		}
		if !sawWallReg {
			t.Fatalf("expected wall_budget_exceeded during outer verify registration event; events=%+v", events)
		}
	})
}

func TestSupervisorRejectedHostNeverRunsOuter(t *testing.T) {
	for _, tc := range []struct {
		name, script, outcome, status string
		budget                        int64
	}{
		{"input_only", `echo '{"event":"result","result":{"status":"SUCCESS","usage":{"input_tokens":70}}}'`, "unattributable_usage", store.StatusBlocked, 100},
		{"cache_only", `echo '{"event":"result","result":{"status":"SUCCESS","usage":{"cache_read_tokens":500}}}'`, "unattributable_usage", store.StatusBlocked, 100},
		{"missing_terminal", `exit 0`, "missing_terminal", store.StatusBlocked, 0},
		{"nonzero", `exec /bin/false`, "nonzero_exit", store.StatusBlocked, 0},
		{"crash", `echo '{"event":"result","result":{"status":"SUCCESS"}}'; exit 5`, "nonzero_exit", store.StatusBlocked, 0},
		{"malformed", `echo '{"event":"result","result":{"status":"SUCCESS"}}'; printf '{"event":'`, "malformed_stream", store.StatusBlocked, 0},
		{"provider", `echo '{"event":"result","result":{"status":"ERROR","error":"API_KEY=providerCanary"}}'`, "provider_error", store.StatusBlocked, 0},
		{"quota", `echo '{"event":"result","result":{"status":"429"}}'; exit 1`, "quota_limited", store.StatusUsageLimited, 0},
		{"cancel", `echo '{"event":"result","result":{"status":"SUCCESS","finished_reason":"USER_CANCELED"}}'`, "canceled", store.StatusCanceled, 0},
		{"timeout", `echo '{"event":"result","result":{"status":"SUCCESS"}}'; exec sleep 20`, "timeout", store.StatusBlocked, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, g := testGoal(t, store.CreateGoalParams{VerifyCmd: "touch should-not-run", AgyBin: writeFakeAgy(t, tc.script), TokenBudget: tc.budget, WaveTimeoutSec: 1})
			final, err := New(st, nil).RunGoal(context.Background(), g.ID)
			if err != nil || final.Status != tc.status || final.CurrentWave != 1 || final.CompletedAt != "" || final.ActiveLeaseStartedAt != "" {
				t.Fatalf("host failure settled incorrectly: %+v %v", final, err)
			}
			if _, err := os.Stat(filepath.Join(g.Cwd, "should-not-run")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("executed outer gate on %s: %v", tc.name, err)
			}
			r, err := st.GetWaveReceipt(g.ID, final.RunGen, 1)
			if err != nil || r.ExecutionOutcome != tc.outcome || r.ArtifactVerdict != "not_run" || r.ResetReason == "" || r.ObservedModel != nil || r.ObservedEffort != nil {
				t.Fatalf("wrong host receipt: %+v %v", r, err)
			}
			w, err := st.GetWave(g.ID, 1)
			if err != nil || w.VerifyPassed || strings.Contains(w.Error, "providerCanary") {
				t.Fatalf("unsafe wave: %+v %v", w, err)
			}
		})
	}
}

func TestGitSnapshotAndProgressStripControlAndProviderSecrets(t *testing.T) {
	bin := t.TempDir()
	git := `#!/bin/sh
set -eu
if env | grep -Ei '^(AGY_PERSISTENT_|AGY_PERSIST_|OPENAI_|GEMINI_|GOOGLE_API_KEY=)' >/dev/null; then
  echo capability-leaked
  exit 1
fi
printf '?? visible\n?? API_KEY=outputCanary\n\033]7501;state=evil\007'
`
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(git), 0755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, k := range []string{"AGY_PERSISTENT_TOKEN", "aGy_PeRsIsTeNt_DB", "AGY_PERSIST_TOKEN", "aGy_PeRsIsT_DB", "OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"} {
		t.Setenv(k, "envCanary")
	}
	cwd := t.TempDir()
	out, err := runGitSnapCmd(context.Background(), cwd, "status", "--short")
	if err != nil || !bytes.Contains(out, []byte("visible")) || !bytes.Contains(out, []byte("[REDACTED]")) {
		t.Fatalf("git helper did not filter its environment/output: %q %v", out, err)
	}
	g := &store.Goal{Cwd: cwd, Objective: "API_KEY=objectiveCanary", LastVerifyStatus: "fail", LastVerifySummary: "Bearer summaryCanary", LastErrorTail: "API_KEY=tailCanary"}
	prompt := BuildWavePrompt(g, 2, nil)
	var log bytes.Buffer
	sup := New(nil, &log)
	sup.EnableOSC = true
	sup.emitOSC7501("working", "API_KEY=phaseCanary\x1b]0;evil\x07")
	obs := newWaveProgressObserver(1, cwd, false, sup.writeLine)
	obs.Observe(StreamEvent{Event: "result", Result: &ResultEvent{Response: "ok\nAPI_KEY=assistantCanary"}}, StreamSummary{})
	obs.Observe(StreamEvent{Event: "step_update", StepUpdate: &StepUpdateEvent{StepType: "tool", ToolName: "run_command", State: "FAILED", ToolInfo: &ToolInfoPayload{Output: "API_KEY=\"" + strings.Repeat("x", 2*maxBufferedOutputLen) + "\nlongCanary\""}}}, StreamSummary{})
	all := string(out) + prompt + log.String()
	if strings.Contains(all, "Canary") || strings.Contains(all, "evil") || !strings.Contains(prompt, "visible") || strings.Count(log.String(), "\x1b]7501;") != 1 {
		t.Fatalf("unsafe progress or mission: %q", all)
	}
}

func TestSupervisorThreeWaveHandoffAndOrderedPlan(t *testing.T) {
	cwd, prompts := t.TempDir(), t.TempDir()
	if out, err := exec.Command("git", "-C", cwd, "init").CombinedOutput(); err != nil {
		t.Fatalf("git init: %s %v", out, err)
	}
	bin := writeFakeAgy(t, fmt.Sprintf(`
wave="$AGY_PERSISTENT_WAVE"
printf '%%s' "$2" > %q/"$wave"
echo "$wave" > work
printf '%%s\n' '{"event":"init","init":{"model":"actual","cli_version":"1.5.30"}}'
printf '%%s\n' '{"event":"result","result":{"status":"SUCCESS","finished_reason":"MAX_INVOCATIONS","usage":{"input_tokens":2,"output_tokens":0}}}'`, prompts))
	st, g := testGoal(t, store.CreateGoalParams{Cwd: cwd, AgyBin: bin, VerifyCmds: []string{
		`cat work >> first; test "$(cat work)" -ge 2`,
		`cat work >> second; if [ "$(cat work)" = 3 ]; then echo ok > artifact; fi`,
	}, Deliverables: []string{"artifact"}, MaxWaves: 3, TokenBudget: 10})
	final, err := New(st, nil).RunGoal(context.Background(), g.ID)
	if err != nil || final.Status != store.StatusComplete || final.CurrentWave != 3 || final.LastErrorHash != "" || final.LastErrorTail != "" || final.EffectiveTokens != 6 {
		t.Fatalf("three-wave settlement: %+v %v", final, err)
	}
	for file, want := range map[string]string{"first": "1\n2\n3\n", "second": "2\n3\n"} {
		b, err := os.ReadFile(filepath.Join(cwd, file))
		if err != nil || string(b) != want {
			t.Fatalf("ordered gates %s: %q %v", file, b, err)
		}
	}
	var prevEvent int64
	prefix := BuildStaticPrefix(g)
	for wave := 1; wave <= 3; wave++ {
		b, err := os.ReadFile(filepath.Join(prompts, fmt.Sprint(wave)))
		if err != nil {
			t.Fatal(err)
		}
		var data struct {
			Handoff store.HandoffSnapshot `json:"handoff"`
		}
		if !strings.HasPrefix(string(b), prefix) || json.Unmarshal(b[len(prefix):], &data) != nil {
			t.Fatalf("bad shared prompt on wave %d: %s", wave, b)
		}
		snap := data.Handoff
		if snap.RunGen != final.RunGen || snap.WaveNum != wave-1 || snap.LastEventID <= prevEvent || snap.ContractDigest != g.ContractDigest() || (wave > 1 && (snap.AttemptID == "" || !strings.Contains(snap.SanitizedLastCheck, "FAIL") || len(snap.ChangedPaths) == 0)) {
			t.Fatalf("bad handoff on wave %d: %+v", wave, snap)
		}
		prevEvent = snap.LastEventID
		r, err := st.GetWaveReceipt(g.ID, final.RunGen, wave)
		if err != nil || r.PrefixDigest != fmt.Sprintf("%x", sha256.Sum256([]byte(prefix))) || r.TailBytes != len(b)-len(prefix) || r.TotalTokens != nil || r.BudgetEffectiveTokens != 2 || r.ObservedEffort != nil || r.CLIVersion != "1.5.30" {
			t.Fatalf("bad receipt on wave %d: %+v %v", wave, r, err)
		}
		if wave < 3 && (r.ExecutionOutcome != "wave_rotated" || r.ArtifactVerdict != "fail") || wave == 3 && (r.ExecutionOutcome != "success" || r.ArtifactVerdict != "pass") {
			t.Fatalf("wrong outcome: %+v", r)
		}
		w, err := st.GetWave(g.ID, wave)
		if err != nil || w.VerifyPID != 0 || w.VerifyPGID != 0 || w.VerifyJobName != "" {
			t.Fatalf("slot leaked: %+v %v", w, err)
		}
	}
	state, err := store.ResolveStateDir()
	if err != nil {
		t.Fatal(err)
	}
	head, err := st.LoadValidatedHandoffSnapshot(state, g.ID)
	if err != nil || head.Disposition != store.StatusComplete || head.AttemptID == "" || head.LastEventID <= prevEvent || head.ArtifactDigests["artifact"] != fmt.Sprintf("%x", sha256.Sum256([]byte("ok\n"))) {
		t.Fatalf("bad final handoff: %+v %v", head, err)
	}
}

func TestSupervisorCrashBeforeSpawnRebuildsHandoff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resume-prompt")
	bin := writeFakeAgy(t, fmt.Sprintf(`printf '%%s' "$2" > %q
echo '{"event":"result","result":{"status":"SUCCESS"}}'`, path))
	st, g := testGoal(t, store.CreateGoalParams{AgyBin: bin, Deliverables: []string{"out"}, WallBudgetSec: 30})
	gen, _, err := st.StartSupervisorRun(g.ID, os.Getpid(), currentProcessGroupID(), "")
	if err != nil {
		t.Fatal(err)
	}
	state, err := store.ResolveStateDir()
	if err != nil {
		t.Fatal(err)
	}
	boot, err := store.CurrentBootID()
	if err != nil {
		t.Fatal(err)
	}
	sup := New(st, nil)
	snap, err := sup.saveHandoff(context.Background(), state, g.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	snap.NextAction = "stale-before-spawn"
	if err := store.SaveHandoffSnapshot(state, *snap); err != nil {
		t.Fatal(err)
	}
	started := time.Now().Add(-2 * time.Second)
	if err := st.BeginWallLease(g.ID, gen, started, started.Add(30*time.Second), boot); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncWallLease(g.ID, gen, time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := st.StartWave(g.ID, gen); err != nil {
		t.Fatal(err)
	}
	// No child identity or terminal result: crash immediately after StartWave.
	if err := os.WriteFile(filepath.Join(g.Cwd, "out"), []byte("new disk evidence"), 0600); err != nil {
		t.Fatal(err)
	}
	final, recovered, err := sup.ResumeGoal(context.Background(), g.ID, store.ResumeOverrides{})
	if err != nil || final.Status != store.StatusComplete || recovered != 1 || final.RunGen != 2 || final.CurrentWave != 2 || final.ActiveLeaseStartedAt != "" || final.WallSeconds < 2 || final.WallSeconds > time.Since(started).Seconds()+0.02 {
		t.Fatalf("crash-before-spawn recovery: %+v recovered=%d %v", final, recovered, err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte("stale-before-spawn")) || !bytes.Contains(b, []byte(`"run_gen":2`)) || !bytes.Contains(b, []byte(fmt.Sprintf("%x", sha256.Sum256([]byte("new disk evidence"))))) {
		t.Fatalf("stale resume prompt: %s", b)
	}
	r, err := st.GetWaveReceipt(g.ID, gen, 1)
	if err != nil || r.ResetReason != "interrupted" || r.ExecutionOutcome != "missing_terminal" || r.UsageEvidence != "missing" || r.InputTokens != nil {
		t.Fatalf("invented evidence for unlaunched wave: %+v %v", r, err)
	}
}

func TestSupervisorCleanLeaseCoversBackoffAndOuterWithoutDoubleCharge(t *testing.T) {
	bin := writeFakeAgy(t, `
if [ "$AGY_PERSISTENT_WAVE" = 1 ]; then
  echo '{"event":"result","result":{"status":"ERROR","error":"HTTP 429"}}'
  exit 1
fi
echo '{"event":"result","result":{"status":"SUCCESS"}}'`)
	st, g := testGoal(t, store.CreateGoalParams{AgyBin: bin, VerifyCmd: "sleep 0.7", WallBudgetSec: 30, QuotaBackoffMS: 700, MaxQuotaWaits: 1})
	started := time.Now()
	final, err := New(st, nil).RunGoal(context.Background(), g.ID)
	elapsed := time.Since(started).Seconds()
	if err != nil || final.Status != store.StatusComplete || final.ActiveLeaseStartedAt != "" || final.WallSeconds < 1.4 || final.WallSeconds > elapsed+0.025 || final.ActiveLeaseBaseWallSec < 0.7 {
		t.Fatalf("watermark refunded or double charged: elapsed %.3f goal %+v err=%v", elapsed, final, err)
	}
	if err := st.ReconcileWallLease(g.ID, time.Now().Add(time.Hour), ""); err != nil {
		t.Fatal(err)
	}
	after, err := st.GetGoal(g.ID)
	if err != nil || after.WallSeconds != final.WallSeconds || after.Status != store.StatusComplete {
		t.Fatalf("clean exit charged idle time: %+v %v", after, err)
	}
}

func TestSupervisorUnknownProgressBreaker(t *testing.T) {
	st, g := testGoal(t, store.CreateGoalParams{AgyBin: writeFakeAgy(t, `echo '{"event":"result","result":{"status":"SUCCESS"}}'`), VerifyCmd: "false", MaxWaves: 6, MaxNoProgress: 1})
	if err := os.MkdirAll(filepath.Join(g.Cwd, "nested", ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	final, err := New(st, nil).RunGoal(context.Background(), g.ID)
	if err != nil || final.Status != store.StatusBlocked || final.CurrentWave != 3 || final.UnknownProgressStreak != 3 || final.NoProgressStreak != 0 {
		t.Fatalf("unknown progress breaker: %+v %v", final, err)
	}
}

func TestR2IsQuotaErrorDoesNotMatchConfigParseError(t *testing.T) {
	// Direct unit precision checks.
	for _, msg := range []string{
		"failed to parse rate limit configuration",
		"invalid rate_limit config option",
		"loading quota settings from file",
		"usage limit flag must be positive",
	} {
		if IsQuotaError(StreamSummary{Status: "ERROR", Error: msg}, "") {
			t.Fatalf("expected IsQuotaError=false for %q", msg)
		}
	}
	for _, msg := range []string{
		"rate limit exceeded",
		"rate limit reached",
		"rate limit hit",
		"request rate-limited by upstream",
		"quota exceeded",
		"quota exhausted",
		"usage limit exceeded",
		"usage limit reached",
		"HTTP 429 Too Many Requests",
		"RESOURCE_EXHAUSTED",
	} {
		if !IsQuotaError(StreamSummary{Status: "ERROR", Error: msg}, "") {
			t.Fatalf("expected IsQuotaError=true for %q", msg)
		}
	}

	// End-to-end supervisor check reproducing L2_VERDICT_R2:
	// scripted ERROR "failed to parse rate limit configuration" + passing verify MUST NOT enter usage_limited!
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")
	fakeAgy := writeFakeAgy(t, `
printf '%s\n' '{"event":"result","result":{"conversation_id":"c-cfg","status":"ERROR","error":"failed to parse rate limit configuration","num_turns":1}}'
exit 1
`)
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective:      "do not treat config parse error as quota wait",
		Cwd:            cwd,
		VerifyCmd:      "true",
		AgyBin:         fakeAgy,
		QuotaBackoffMS: 50,
		MaxQuotaWaits:  2,
	})
	if err != nil {
		t.Fatal(err)
	}
	finalGoal, err := New(st, nil).RunGoal(context.Background(), g.ID)
	if err != nil {
		t.Fatalf("RunGoal: %v", err)
	}
	if finalGoal.Status == store.StatusUsageLimited || finalGoal.QuotaWaits != 0 {
		t.Fatalf("config parse error falsely triggered usage_limited! status=%s quota_waits=%d", finalGoal.Status, finalGoal.QuotaWaits)
	}
}

func TestR3Group7PossessiveQuotaMessagesAndNegativeCases(t *testing.T) {
	for _, msg := range []string{
		"You have exceeded your rate limit",
		"You exceeded your current quota, please check your plan and billing details",
		"exceeded your quota",
		"rate limit for model gemini-4-neon exceeded",
		"rate limit has been exceeded",
		"You have reached your daily usage limit",
		"Your account hit its API rate limit",
		"quota for this project was exhausted",
	} {
		if !IsQuotaError(StreamSummary{Status: "ERROR", Error: msg}, "") {
			t.Fatalf("expected IsQuotaError=true for possessive/phrased quota error %q", msg)
		}
	}
	for _, msg := range []string{
		"failed to parse rate limit configuration",
		"invalid rate_limit config option",
		"disk quota exceeded",
		"write failed: EDQUOT (filesystem quota exceeded)",
		"loading quota settings from file",
		"usage limit flag must be positive",
		"error code 14290: unexpected EOF",
	} {
		if IsQuotaError(StreamSummary{Status: "ERROR", Error: msg}, "") {
			t.Fatalf("expected IsQuotaError=false for non-provider error %q", msg)
		}
	}

	// Exact L2_VERDICT_R3 repro: scripted ERROR "You have exceeded your rate limit" followed by passing
	// verification MUST enter usage_limited (quota_waits > 0), NEVER complete with quota_waits=0!
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "quota_possessive.db")
	fakeAgy := writeFakeAgy(t, `
printf '%s\n' '{"event":"result","result":{"conversation_id":"c-qposs","status":"ERROR","error":"You have exceeded your rate limit","num_turns":1}}'
exit 1
`)
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective:      "detect possessive rate limit message",
		Cwd:            cwd,
		VerifyCmd:      "true",
		AgyBin:         fakeAgy,
		QuotaBackoffMS: 50,
		MaxQuotaWaits:  0,
	})
	if err != nil {
		t.Fatal(err)
	}
	finalGoal, err := New(st, nil).RunGoal(context.Background(), g.ID)
	if err != nil {
		t.Fatalf("RunGoal: %v", err)
	}
	if finalGoal.Status != store.StatusUsageLimited || finalGoal.QuotaWaits != 1 {
		t.Fatalf("expected usage_limited with quota_waits=1 for possessive rate limit error, got status=%s quota_waits=%d",
			finalGoal.Status, finalGoal.QuotaWaits)
	}
}

func TestV02R3ProgressDisplayPathNeverBlocksOnUnopenedFIFO(t *testing.T) {
	cwd := t.TempDir()
	extDir := t.TempDir()
	extFIFO := filepath.Join(extDir, "no-writer.fifo")
	if err := syscall.Mkfifo(extFIFO, 0o600); err != nil {
		t.Fatalf("mkfifo external: %v", err)
	}
	innerFIFO := filepath.Join(cwd, "nested", "pipe.fifo")
	if err := os.MkdirAll(filepath.Dir(innerFIFO), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(innerFIFO, 0o600); err != nil {
		t.Fatalf("mkfifo inner: %v", err)
	}

	done := make(chan []string, 1)
	go func() {
		var lines []string
		obs := newWaveProgressObserver(1, cwd, false, func(line string) {
			lines = append(lines, line)
		})
		obs.Observe(StreamEvent{
			Event: "step_update",
			StepUpdate: &StepUpdateEvent{
				StepIndex:       1,
				State:           "DONE",
				StepType:        "tool",
				ToolName:        "read_file",
				DurationSeconds: 0.1,
				ToolInfo: &ToolInfoPayload{
					Name:       "read_file",
					Parameters: map[string]any{"Path": extFIFO},
				},
			},
		}, StreamSummary{})
		obs.Observe(StreamEvent{
			Event: "step_update",
			StepUpdate: &StepUpdateEvent{
				StepIndex:       2,
				State:           "DONE",
				StepType:        "tool",
				ToolName:        "read_file",
				DurationSeconds: 0.1,
				ToolInfo: &ToolInfoPayload{
					Name:       "read_file",
					Parameters: map[string]any{"Path": innerFIFO},
				},
			},
		}, StreamSummary{})
		done <- lines
	}()

	select {
	case lines := <-done:
		joined := strings.Join(lines, "\n")
		if !strings.Contains(joined, "● read no-writer.fifo (0.1s)") {
			t.Fatalf("expected lexical basename for external FIFO, got:\n%s", joined)
		}
		if !strings.Contains(joined, "● read nested/pipe.fifo (0.1s)") {
			t.Fatalf("expected lexical relative path for inner FIFO, got:\n%s", joined)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("P1 REGRESSION: formatDisplayPath blocked on an unopened FIFO!")
	}
}
