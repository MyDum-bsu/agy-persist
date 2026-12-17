//go:build linux

package supervisor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"agy-persistent/internal/store"
)

func TestP1RunWaveProcessBoundedWaitWhenGrandchildHoldsPipeOpen(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

	// Child starts a detached background sleeper (inheriting stdout/stderr fds) in a new session,
	// writes its artifact + result event, and exits immediately. Supervisor must NOT hang 30s!
	pidFile := filepath.Join(t.TempDir(), "detached.pid")
	fakeAgy := writeFakeAgy(t, fmt.Sprintf(`
setsid sh -c 'echo $$ > %[1]q; exec sleep 30' &
while [ ! -s %[1]q ]; do sleep 0.01; done
echo "ok" > done.txt
printf '%%s\n' '{"event":"result","result":{"conversation_id":"conv-pipe","status":"SUCCESS","response":"done","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":100,"output_tokens":20,"total_tokens":120}}}'
`, pidFile))

	defer func() {
		if b, err := os.ReadFile(pidFile); err == nil {
			var pid int
			if _, err := fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &pid); err == nil && pid > 1 {
				_ = syscall.Kill(-pid, syscall.SIGKILL)
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	}()

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective:    "bounded pipe drain on detached grandchild",
		Cwd:          cwd,
		VerifyCmd:    "grep -qx ok done.txt",
		Deliverables: []string{"done.txt"},
		AgyBin:       fakeAgy,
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
	// The forced stdout close is a non-EOF read error, even after SUCCESS.
	// FL-5 requires a bounded drain *and* a fail-closed terminal verdict.
	r, err := st.GetWaveReceipt(g.ID, finalGoal.RunGen, 1)
	if err != nil || finalGoal.Status != store.StatusBlocked || r.ExecutionOutcome != "malformed_stream" || r.ArtifactVerdict != "not_run" {
		t.Fatalf("forced drain must not certify success: %s %+v %v", finalGoal.Status, r, err)
	}
	if elapsed > 6*time.Second {
		t.Fatalf("expected bounded pipe drain (~2s), took %s", elapsed)
	}
}

// Kill the actual supervisor, not a mock clock, after each phase has published
// a periodic watermark. Resume while holding the same workspace lock each time.
func TestSupervisorRepeatedSIGKILLWallLeases(t *testing.T) {
	if path := os.Getenv("AGY_TEST_KILL_DB"); path != "" {
		st, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		id := os.Getenv("AGY_TEST_KILL_ID")
		g, err := st.GetGoal(id)
		if err != nil {
			t.Fatal(err)
		}
		if g.RunGen == 0 {
			_, err = New(st, nil).RunGoal(context.Background(), id)
		} else {
			_, _, err = New(st, nil).ResumeGoal(context.Background(), id, store.ResumeOverrides{})
		}
		t.Fatalf("supervisor exited before SIGKILL: %v", err)
	}
	bin := writeFakeAgy(t, `
case "$AGY_PERSISTENT_WAVE" in
  1) exec sleep 25 ;;
  2) echo '{"event":"result","result":{"status":"429"}}'; exit 1 ;;
  4) echo done > finish ;;
esac
echo '{"event":"result","result":{"status":"SUCCESS","usage":{"total_tokens":7}}}'`)
	st, g := testGoal(t, store.CreateGoalParams{AgyBin: bin, VerifyCmd: `if [ ! -s finish ]; then touch verifying; exec sleep 25; fi`, WallBudgetSec: 30, MaxQuotaWaits: 2, QuotaBackoffMS: 15000, MaxWaves: 5})
	defer st.RecoverOrphanedWaves(g.ID)
	start := time.Now()
	var lower float64
	for target := 1; target <= 3; target++ {
		var log bytes.Buffer
		cmd := exec.Command(os.Args[0], "-test.run=^TestSupervisorRepeatedSIGKILLWallLeases$")
		cmd.Env = append(os.Environ(), "AGY_TEST_KILL_DB="+st.DBPath(), "AGY_TEST_KILL_ID="+g.ID)
		cmd.Stdout, cmd.Stderr = &log, &log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		var live *store.Goal
		for until := time.Now().Add(8 * time.Second); time.Now().Before(until); time.Sleep(10 * time.Millisecond) {
			cur, err := st.GetGoal(g.ID)
			if err != nil || cur.CurrentWave != target || cur.ActiveLeaseStartedAt == "" || cur.ActiveLeaseGen != int64(target) || cur.WallSeconds-cur.ActiveLeaseBaseWallSec < 0.45 {
				continue
			}
			w, err := st.GetWave(g.ID, target)
			if err != nil {
				continue
			}
			switch target {
			case 1:
				if w.ChildPID <= 1 {
					continue
				}
			case 2:
				// The backoff lease must be distinct from the finished wave.
				ended, endErr := time.Parse(time.RFC3339Nano, w.EndedAt)
				opened, startErr := time.Parse(time.RFC3339Nano, cur.ActiveLeaseStartedAt)
				if cur.Status != store.StatusUsageLimited || w.Status != store.WaveUsageLimited || endErr != nil || startErr != nil || !opened.After(ended) {
					continue
				}
			case 3:
				if _, err := os.Stat(filepath.Join(g.Cwd, "verifying")); err != nil || w.VerifyPGID <= 1 || w.VerifyStartTicks == "" {
					continue
				}
			}
			live = cur
			break
		}
		killErr := cmd.Process.Kill()
		waitErr := cmd.Wait()
		if live == nil || killErr != nil || waitErr == nil || cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
			t.Fatalf("wave %d missing live lease or SIGKILL: %v %v %s", target, killErr, waitErr, log.String())
		}
		if live.ActiveLeaseBaseWallSec < lower || live.WallSeconds > time.Since(start).Seconds()+0.05 {
			t.Fatalf("wave %d refunded/double-charged: base %.3f lower %.3f live %.3f", target, live.ActiveLeaseBaseWallSec, lower, live.WallSeconds)
		}
		lower = live.WallSeconds
		time.Sleep(80 * time.Millisecond)
		lower += 0.07
	}
	final, recovered, err := New(st, nil).ResumeGoal(context.Background(), g.ID, store.ResumeOverrides{})
	if err != nil || recovered != 1 || final.Status != store.StatusComplete || final.RunGen != 4 || final.ActiveLeaseStartedAt != "" || final.WallSeconds < lower || final.WallSeconds > time.Since(start).Seconds()+0.05 {
		t.Fatalf("recovery wall charge: %+v recovered=%d lower=%.3f elapsed=%s err=%v", final, recovered, lower, time.Since(start), err)
	}
	for wave := 1; wave <= 4; wave++ {
		r, err := st.GetWaveReceipt(g.ID, int64(wave), wave)
		if err != nil || r.ResetReason == "" || wave == 2 && r.ExecutionOutcome != "quota_limited" || wave == 3 && (r.UsageEvidence != "partial" || r.TotalTokens == nil || *r.TotalTokens != 7) {
			t.Fatalf("wave %d receipt after recovery: %+v %v", wave, r, err)
		}
		w, err := st.GetWave(g.ID, wave)
		if err != nil || w.VerifyPGID != 0 || w.Status == store.WaveActive {
			t.Fatalf("unresolved wave %d: %+v %v", wave, w, err)
		}
	}
}

func TestSupervisorCancelAtRegisteredOuterGate(t *testing.T) {
	st, g := testGoal(t, store.CreateGoalParams{AgyBin: writeFakeAgy(t, `echo '{"event":"result","result":{"status":"SUCCESS"}}'`), VerifyCmds: []string{"touch first", "touch second"}})
	state, err := store.ResolveStateDir()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	gate, err := store.AcquireVerifyGateLockContext(ctx, state, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Release()
	done := make(chan error, 1)
	go func() { _, err := New(st, nil).RunGoal(ctx, g.ID); done <- err }()
	var w *store.Wave
	for until := time.Now().Add(4 * time.Second); time.Now().Before(until); time.Sleep(5 * time.Millisecond) {
		w, err = st.GetWave(g.ID, 1)
		if err == nil && w.VerifyPID > 1 {
			break
		}
	}
	if w == nil || w.VerifyPGID <= 1 || w.VerifyStartTicks == "" {
		t.Fatalf("registration missing before gate: %+v %v", w, err)
	}
	snaps, err := st.RevokeAndSnapshotVerifiers(ctx, g.ID, w.RunGen, "", store.StatusCanceled, "test revoke before release")
	if err != nil || len(snaps) != 1 || snaps[0].VerifyPID != w.VerifyPID {
		t.Fatalf("cancel snapshot: %+v %v", snaps, err)
	}
	if err = st.TerminateVerifiers(ctx, snaps); err != nil {
		t.Fatal(err)
	}
	if err = gate.Release(); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"first", "second"} {
		if _, err := os.Stat(filepath.Join(g.Cwd, path)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("command %q ran despite revoke: %v", path, err)
		}
	}
	w, err = st.GetWave(g.ID, 1)
	if err != nil || w.VerifyPID != 0 || w.VerifyPassed || w.Status != store.WaveInterrupted {
		t.Fatalf("wrong terminal wave: %+v %v", w, err)
	}
}
