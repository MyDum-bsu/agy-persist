//go:build unix

package hooks

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"agy-persistent/internal/store"
)

func TestStopHookGateProvisionalPassCircuitBreakerResetAndDedup(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()

	counterFile := filepath.Join(t.TempDir(), "verify_runs.txt")
	verifyCmd := fmt.Sprintf(`echo run >> %q; grep -qx PASS marker.txt`, counterFile)

	if err := os.WriteFile(filepath.Join(cwd, "marker.txt"), []byte("FAIL_A\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective:               "make marker PASS",
		Cwd:                     cwd,
		VerifyCmd:               verifyCmd,
		Deliverables:            []string{"marker.txt"},
		MaxNoProgress:           3,
		MaxContinuationsPerWave: 5,
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

	callStop := func(payload map[string]any) StopOutput {
		t.Helper()
		b, _ := json.Marshal(payload)
		var out bytes.Buffer
		if err := HandleStop(context.Background(), bytes.NewReader(b), &out); err != nil {
			t.Fatalf("HandleStop error: %v", err)
		}
		var res StopOutput
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("invalid Stop output json %q: %v", out.String(), err)
		}
		return res
	}

	// 1. fullyIdle: false -> allow stop immediately ({}).
	res := callStop(map[string]any{
		"executionNum":      1,
		"terminationReason": "NO_TOOL_CALL",
		"fullyIdle":         false,
		"cwd":               cwd,
	})
	if res.Decision != "" {
		t.Fatalf("expected {} when fullyIdle=false, got %+v", res)
	}

	// 2. NO_TOOL_CALL with failing verify -> decision: continue, streak 1/3, false_done_intercepts=1.
	res = callStop(map[string]any{
		"executionNum":      1,
		"terminationReason": "NO_TOOL_CALL",
		"fullyIdle":         true,
		"cwd":               cwd,
	})
	if res.Decision != "continue" || !strings.Contains(res.Reason, "1/3") {
		t.Fatalf("expected continue with streak 1/3, got %+v", res)
	}

	// 2b. P1 #6: Duplicate Stop invocation with SAME executionNum=1 MUST NOT double-increment streak/intercepts!
	dupRes := callStop(map[string]any{
		"executionNum":      1,
		"terminationReason": "NO_TOOL_CALL",
		"fullyIdle":         true,
		"cwd":               cwd,
	})
	if dupRes.Decision != "continue" {
		t.Fatalf("expected deduplicated continue response, got %+v", dupRes)
	}
	stMid, _ := store.Open(dbPath)
	gMid, _ := stMid.GetGoal(g.ID)
	stMid.Close()
	if gMid.NoProgressStreak != 1 || gMid.FalseDoneIntercepts != 1 {
		t.Fatalf("duplicate executionNum double-incremented: streak=%d intercepts=%d", gMid.NoProgressStreak, gMid.FalseDoneIntercepts)
	}

	// 3. A distinct delivery must verify again even when the workspace is unchanged.
	res = callStop(map[string]any{
		"executionNum":      2,
		"terminationReason": "NO_TOOL_CALL",
		"fullyIdle":         true,
		"cwd":               cwd,
	})
	if res.Decision != "continue" || !strings.Contains(res.Reason, "2/3") {
		t.Fatalf("expected continue with streak 2/3, got %+v", res)
	}
	runsRaw, err := os.ReadFile(counterFile)
	if err != nil || string(runsRaw) != "run\nrun\n" {
		t.Fatalf("expected fresh verification on unchanged worktree (2 runs), got %q: %v", runsRaw, err)
	}

	// 4. Modify workspace to a different failure -> streak resets to 1/3!
	if err := os.WriteFile(filepath.Join(cwd, "marker.txt"), []byte("FAIL_B\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res = callStop(map[string]any{
		"executionNum":      3,
		"terminationReason": "NO_TOOL_CALL",
		"fullyIdle":         true,
		"cwd":               cwd,
	})
	if res.Decision != "continue" || !strings.Contains(res.Reason, "1/3") {
		t.Fatalf("expected streak reset to 1/3 on changed workspace, got %+v", res)
	}

	// 5. P1 #3: Fix marker.txt to PASS -> Stop records PROVISIONAL pass ONLY, returns {},
	// and MUST NOT mark goal complete or set completed_at or wave.verify_passed!
	if err := os.WriteFile(filepath.Join(cwd, "marker.txt"), []byte("PASS\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res = callStop(map[string]any{
		"executionNum":      4,
		"terminationReason": "NO_TOOL_CALL",
		"fullyIdle":         true,
		"cwd":               cwd,
	})
	if res.Decision != "" {
		t.Fatalf("expected {} on passing verify, got %+v", res)
	}

	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	gAfter, err := st2.GetGoal(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	wAfter, err := st2.GetWave(g.ID, w.WaveNum)
	if err != nil {
		t.Fatal(err)
	}
	if gAfter.Status != store.StatusActive || gAfter.CompletedAt != "" {
		t.Fatalf("P1 #3 violation: Stop hook prematurely set terminal state! status=%s completed_at=%q", gAfter.Status, gAfter.CompletedAt)
	}
	if gAfter.LastErrorHash != "" || gAfter.LastErrorTail != "" {
		t.Fatal("provisional pass retained the preceding failure")
	}
	if gAfter.LastVerifyStatus != "provisional_pass" || gAfter.FalseDoneIntercepts != 3 {
		t.Fatalf("expected provisional_pass & 3 intercepts, got status=%s intercepts=%d", gAfter.LastVerifyStatus, gAfter.FalseDoneIntercepts)
	}
	if !wAfter.HookVerifyPassed || wAfter.VerifyPassed {
		t.Fatalf("expected wave hook_verify_passed=true and verify_passed=false, got %+v", wAfter)
	}
}

func TestR2StopHookRejectsReadable0644DBAndRelativeDBPath(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran.flag")

	customDir := filepath.Join(t.TempDir(), "custom-0755")
	if err := os.MkdirAll(customDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(customDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(customDir, "ledger.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective: "reject 0644 db",
		Cwd:       cwd,
		VerifyCmd: fmt.Sprintf("touch %q", marker),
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
	st.Close()

	// Make DB file group/world-readable (0644) -> hook MUST reject it!
	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatal(err)
	}
	setHookEnv(t, g.ID, w.WaveNum, gen, tok, dbPath)
	payload := fmt.Sprintf(`{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
	var out bytes.Buffer
	if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("SECURITY BREACH: hook executed verify_cmd using 0644 world-readable DB!")
	}

	// Restore 0600, test relative AGY_PERSISTENT_DB -> hook MUST reject it!
	if err := os.Chmod(dbPath, 0o600); err != nil {
		t.Fatal(err)
	}
	setHookEnv(t, g.ID, w.WaveNum, gen, tok, "relative/ledger.db")
	out.Reset()
	if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("SECURITY BREACH: hook accepted relative AGY_PERSISTENT_DB!")
	}
}

func TestR2StopHookReservesBeforeVerifyCmdIncludingExecNumZero(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()
	counterFile := filepath.Join(t.TempDir(), "count.log")

	// 1. Two identical passing Stops with executionNum=1 AND executionNum=0 (plus concurrent calls):
	// verify_cmd MUST execute only ONCE per unique executionNum!
	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective: "dedup before verify_cmd",
		Cwd:       cwd,
		VerifyCmd: fmt.Sprintf("sleep 0.15; echo run >> %q", counterFile),
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

	// Concurrent identical passing Stops with executionNum=1
	payload1 := fmt.Sprintf(`{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out bytes.Buffer
			if err := HandleStop(context.Background(), strings.NewReader(payload1), &out); err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent passing Stop error: %v", err)
	}

	// Sequential replay of executionNum=1 MUST also NOT re-run verify_cmd.
	var out bytes.Buffer
	if err := HandleStop(context.Background(), strings.NewReader(payload1), &out); err != nil {
		t.Fatalf("replay Stop exec=1: %v", err)
	}
	raw, _ := os.ReadFile(counterFile)
	if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) != 1 {
		t.Fatalf("expected verify_cmd to run ONCE for 3 identical executionNum=1 Stops, got %d runs", len(lines))
	}

	// 2. Duplicate Stops with executionNum=0 MUST ALSO deduplicate before running verify_cmd!
	payload0 := fmt.Sprintf(`{"executionNum":0,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
	for i := 0; i < 2; i++ {
		out.Reset()
		if err := HandleStop(context.Background(), strings.NewReader(payload0), &out); err != nil {
			t.Fatalf("passing Stop exec=0 call %d: %v", i, err)
		}
	}
	raw2, _ := os.ReadFile(counterFile)
	if lines := strings.Split(strings.TrimSpace(string(raw2)), "\n"); len(lines) != 2 {
		t.Fatalf("expected verify_cmd to run ONCE for duplicate executionNum=0 Stops (total 2), got %d runs", len(lines))
	}

	// 3. Failing duplicate Stops with executionNum=0 replay exact continue decision/reason without re-running verify_cmd!
	cwdFail := t.TempDir()
	failCount := filepath.Join(t.TempDir(), "fail_count.log")
	dbFail, gFail, wFail, genFail, tokFail := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective:               "dedup failing exec 0",
		Cwd:                     cwdFail,
		VerifyCmd:               fmt.Sprintf("echo fail >> %q; exit 1", failCount),
		MaxContinuationsPerWave: 5,
		MaxNoProgress:           3,
	})
	setHookEnv(t, gFail.ID, wFail.WaveNum, genFail, tokFail, dbFail)

	failPayload := fmt.Sprintf(`{"executionNum":0,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwdFail)
	var outA, outB bytes.Buffer
	if err := HandleStop(context.Background(), strings.NewReader(failPayload), &outA); err != nil {
		t.Fatalf("fail Stop 1: %v", err)
	}
	if err := HandleStop(context.Background(), strings.NewReader(failPayload), &outB); err != nil {
		t.Fatalf("fail Stop 2: %v", err)
	}
	if outA.String() != outB.String() || !strings.Contains(outA.String(), `"continue"`) {
		t.Fatalf("expected identical replayed continue response for exec=0:\nA=%s\nB=%s", outA.String(), outB.String())
	}
	failRaw, _ := os.ReadFile(failCount)
	if lines := strings.Split(strings.TrimSpace(string(failRaw)), "\n"); len(lines) != 1 {
		t.Fatalf("expected failing verify_cmd to run ONCE for duplicate exec=0, got %d runs", len(lines))
	}
}

func TestR2StopHookRechecksIgnoredDeliverableDir(t *testing.T) {
	clearHookEnv(t)
	gitDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", gitDir}, args...)...)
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
	if err := os.WriteFile(filepath.Join(gitDir, ".gitignore"), []byte("out/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".gitignore")
	runGit("commit", "-m", "init")

	if err := os.MkdirAll(filepath.Join(gitDir, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "out", "file"), []byte("bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective:               "fix ignored out/file",
		Cwd:                     gitDir,
		VerifyCmd:               "grep -qx yes out/file",
		Deliverables:            []string{"out/"},
		MaxNoProgress:           3,
		MaxContinuationsPerWave: 5,
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

	callStop := func(execNum int) StopOutput {
		t.Helper()
		payload := fmt.Sprintf(`{"executionNum":%d,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, execNum, gitDir)
		var out bytes.Buffer
		if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
			t.Fatalf("Stop %d: %v", execNum, err)
		}
		var res StopOutput
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		return res
	}

	// Stop 1 fails (streak 1/3), Stop 2 fails a fresh check (streak 2/3).
	if r := callStop(1); r.Decision != "continue" {
		t.Fatalf("stop 1 expected continue, got %+v", r)
	}
	if r := callStop(2); r.Decision != "continue" {
		t.Fatalf("stop 2 expected continue, got %+v", r)
	}

	// Fix ignored out/file from "bad" to "yes" -> Stop 3 MUST record provisional_pass (NOT blocked)!
	if err := os.WriteFile(filepath.Join(gitDir, "out", "file"), []byte("yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := callStop(3); r.Decision != "" {
		t.Fatalf("stop 3 expected {} after fixing ignored out/file, got %+v", r)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	gAfter, err := st.GetGoal(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gAfter.Status != store.StatusActive || gAfter.LastVerifyStatus != "provisional_pass" || gAfter.NoProgressStreak != 0 {
		t.Fatalf("expected active + provisional_pass + streak 0 after fixing ignored out/file, got status=%s verify=%s streak=%d",
			gAfter.Status, gAfter.LastVerifyStatus, gAfter.NoProgressStreak)
	}
}

func TestR3Group3StopHookRegistersVerifyPGIDAndSessionStartFenced(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()
	readyFile := filepath.Join(t.TempDir(), "verify.ready")
	releaseFile := filepath.Join(t.TempDir(), "verify.go")

	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective: "register stop verify pgid",
		Cwd:       cwd,
		VerifyCmd: fmt.Sprintf("touch %q; while [ ! -f %q ]; do sleep 0.02; done", readyFile, releaseFile),
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

	payload := fmt.Sprintf(`{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
	stopDone := make(chan error, 1)
	go func() {
		var out bytes.Buffer
		stopDone <- HandleStop(context.Background(), strings.NewReader(payload), &out)
	}()

	// Wait for Stop verify_cmd to start and confirm its PGID + start_ticks were durably stored on
	// its own stop_executions row (leaving waves.verify_pgid untouched for outer verification!).
	var recordedPGID int
	var recordedTicks string
	var waveVerifyPGID int
	for dl := time.Now().Add(4 * time.Second); time.Now().Before(dl); time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(readyFile); err == nil {
			st, err := store.OpenExisting(dbPath)
			if err == nil {
				rec, found, gErr := st.GetStopExecution(context.Background(), g.ID, w.WaveNum, runGen, 1)
				wv, wErr := st.GetWave(g.ID, w.WaveNum)
				st.Close()
				if gErr == nil && found && rec.VerifyPGID > 1 {
					recordedPGID = rec.VerifyPGID
					recordedTicks = rec.VerifyStartTicks
					if wErr == nil {
						waveVerifyPGID = wv.VerifyPGID
					}
					break
				}
			}
		}
	}
	if err := os.WriteFile(releaseFile, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-stopDone; err != nil {
		t.Fatalf("HandleStop: %v", err)
	}
	if recordedPGID <= 1 || recordedTicks == "" {
		t.Fatalf("expected Stop-hook verify PGID and start_ticks registered on stop_executions, got pgid=%d ticks=%q", recordedPGID, recordedTicks)
	}
	if waveVerifyPGID != 0 {
		t.Fatalf("expected Stop-hook verify registration not to clobber waves.verify_pgid, got %d", waveVerifyPGID)
	}

	// Verify metadata is cleared once verify process group is confirmed gone.
	stAfter, err := store.OpenExisting(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer stAfter.Close()
	recAfter, foundAfter, err := stAfter.GetStopExecution(context.Background(), g.ID, w.WaveNum, runGen, 1)
	if err != nil || !foundAfter {
		t.Fatalf("GetStopExecution after exit: found=%v err=%v", foundAfter, err)
	}
	if recAfter.VerifyPGID != 0 || recAfter.VerifyPID != 0 {
		t.Fatalf("expected Stop verify metadata cleared after exit, got %+v", recAfter)
	}
}

func TestR3Group5FullDeadlineStopReplayAbandonedReclaimAndStorageErrors(t *testing.T) {
	// 1. Exact L2_VERDICT_R3 repro: two authenticated executionNum=0 Stops 200ms apart with a 16-second
	//    failing verification (VerifyTimeoutSec=30). BOTH MUST return the exact same continue decision/reason
	//    and exit without ErrStopInFlight, running verify_cmd strictly ONCE!
	t.Run("long_16s_stop_replay_matches_owner_decision", func(t *testing.T) {
		clearHookEnv(t)
		cwd := t.TempDir()
		counterFile := filepath.Join(t.TempDir(), "verify16.count")

		dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
			Objective:               "16s failing verify stop replay",
			Cwd:                     cwd,
			VerifyCmd:               fmt.Sprintf("echo run >> %q; sleep 16; echo boom; exit 1", counterFile),
			VerifyTimeoutSec:        30,
			MaxContinuationsPerWave: 5,
			MaxNoProgress:           3,
		})
		setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

		payload := fmt.Sprintf(`{"executionNum":0,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
		var out1, out2 bytes.Buffer
		err1Ch := make(chan error, 1)
		err2Ch := make(chan error, 1)

		go func() {
			err1Ch <- HandleStop(context.Background(), strings.NewReader(payload), &out1)
		}()
		time.Sleep(200 * time.Millisecond)
		go func() {
			err2Ch <- HandleStop(context.Background(), strings.NewReader(payload), &out2)
		}()

		err1 := <-err1Ch
		err2 := <-err2Ch
		if err1 != nil {
			t.Fatalf("owner Stop failed: %v", err1)
		}
		if err2 != nil {
			t.Fatalf("duplicate Stop failed (should wait past 15s and replay!): %v", err2)
		}
		if out1.String() != out2.String() || !strings.Contains(out1.String(), `"continue"`) {
			t.Fatalf("expected identical replayed continue decision:\nowner=%s\ndup=%s", out1.String(), out2.String())
		}
		raw, _ := os.ReadFile(counterFile)
		if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) != 1 {
			t.Fatalf("expected verify_cmd to execute ONCE across 16s duplicate Stops, got %d runs", len(lines))
		}
	})

	// 2. Abandoned pending row whose reserving owner PID died (even leaving an orphaned Stop verify_pgid)
	//    is cleanly reclaimed after terminating the orphaned verify_pgid, preserving a single new execution!
	t.Run("abandoned_pending_owner_reclaimed_with_orphan_verify_cleanup", func(t *testing.T) {
		clearHookEnv(t)
		cwd := t.TempDir()
		counterFile := filepath.Join(t.TempDir(), "reclaim.count")

		dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
			Objective:        "reclaim abandoned stop pending row",
			Cwd:              cwd,
			VerifyCmd:        fmt.Sprintf("echo reclaimed >> %q; exit 1", counterFile),
			VerifyTimeoutSec: 20,
		})

		// Spawn a real dummy owner process, capture its PID & start_ticks, reserve the row, then kill it.
		ownerCmd := exec.Command("sh", "-c", "sleep 30")
		if err := ownerCmd.Start(); err != nil {
			t.Fatal(err)
		}
		deadOwnerPID := ownerCmd.Process.Pid
		deadOwnerTicks := store.ProcessStartTicks(deadOwnerPID)
		if deadOwnerTicks == "" {
			_ = ownerCmd.Process.Kill()
			_ = ownerCmd.Wait()
			t.Fatalf("failed to read dummy owner start_ticks")
		}

		// Also spawn an orphaned Stop verify process group recorded on the active wave.
		orphanVerify := exec.Command("sh", "-c", "sleep 30")
		orphanVerify.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := orphanVerify.Start(); err != nil {
			_ = ownerCmd.Process.Kill()
			_ = ownerCmd.Wait()
			t.Fatal(err)
		}
		orphanVPID := orphanVerify.Process.Pid
		orphanVTicks := store.ProcessStartTicks(orphanVPID)
		orphanDone := make(chan error, 1)
		go func() { orphanDone <- orphanVerify.Wait() }()
		defer func() { _ = syscall.Kill(-orphanVPID, syscall.SIGKILL) }()

		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		resv, err := st.ReserveStopExecution(context.Background(), g.ID, w.WaveNum, runGen, 0, deadOwnerPID, deadOwnerTicks, time.Now().Add(30*time.Second))
		if err != nil || !resv.Reserved {
			st.Close()
			t.Fatalf("seed pending reservation: resv=%+v err=%v", resv, err)
		}
		if err := st.SetStopExecutionVerifyProcessContext(context.Background(), g.ID, w.WaveNum, runGen, 0, deadOwnerPID, deadOwnerTicks, orphanVPID, orphanVPID, orphanVTicks); err != nil {
			st.Close()
			t.Fatal(err)
		}
		st.Close()

		// Kill the simulated reserving owner process so the pending row is truly abandoned!
		_ = ownerCmd.Process.Kill()
		_ = ownerCmd.Wait()

		setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)
		payload := fmt.Sprintf(`{"executionNum":0,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
		var out bytes.Buffer
		if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
			t.Fatalf("reclaim HandleStop failed: %v", err)
		}
		if !strings.Contains(out.String(), `"continue"`) {
			t.Fatalf("expected continue decision after reclaiming abandoned Stop, got %s", out.String())
		}
		<-orphanDone
		if store.ProcessGroupAlive(orphanVPID) {
			t.Fatalf("orphaned Stop verify group %d survived abandoned row reclamation!", orphanVPID)
		}
		raw, _ := os.ReadFile(counterFile)
		if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) != 1 {
			t.Fatalf("expected reclaimed verify_cmd to run ONCE, got %d", len(lines))
		}
	})

	// 3. Separate DB/storage errors from auth failures across all three hooks.
	t.Run("storage_errors_propagated_separately_from_auth_rejections", func(t *testing.T) {
		clearHookEnv(t)
		cwd := t.TempDir()
		stateDir := filepath.Join(t.TempDir(), "state")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		corruptDB := filepath.Join(stateDir, "corrupt.db")
		if err := os.WriteFile(corruptDB, []byte("not-a-valid-sqlite-header-payload"), 0o600); err != nil {
			t.Fatal(err)
		}
		setHookEnv(t, "g-any", 1, 1, "tok-any", corruptDB)

		cases := []struct {
			name    string
			payload string
		}{
			{"session-start", fmt.Sprintf(`{"conversationId":"c1","cwd":%q}`, cwd)},
			{"post-tool-use", fmt.Sprintf(`{"toolCall":{"id":"t1","name":"run_command"},"stepIdx":1,"result":"%s","cwd":%q}`, strings.Repeat("A", 128), cwd)},
			{"stop", fmt.Sprintf(`{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)},
		}
		for _, tc := range cases {
			var out bytes.Buffer
			if err := Dispatch(context.Background(), tc.name, strings.NewReader(tc.payload), &out); err == nil {
				t.Fatalf("hook %s swallowed corrupt DB storage error instead of propagating it!", tc.name)
			}
		}
	})
}

func TestR3Group7StopHookRechecksInternalDirSymlink(t *testing.T) {
	clearHookEnv(t)
	gitDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", gitDir}, args...)...)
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
	if err := os.WriteFile(filepath.Join(gitDir, ".gitignore"), []byte("out/\ndata/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".gitignore")
	runGit("commit", "-m", "init")

	if err := os.MkdirAll(filepath.Join(gitDir, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(gitDir, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "data", "file"), []byte("bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../data", filepath.Join(gitDir, "out", "current")); err != nil {
		t.Fatal(err)
	}

	// Exact L2_VERDICT_R3 repro: ignored out/ and data/, deliverable out/, internal dir symlink out/current -> ../data,
	// verify_cmd reads out/current/file. Two failed Stops, then data/file changes "bad" -> "yes" before Stop 3!
	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective:               "fix file behind internal directory symlink",
		Cwd:                     gitDir,
		VerifyCmd:               "grep -qx yes out/current/file",
		Deliverables:            []string{"out/"},
		MaxNoProgress:           3,
		MaxContinuationsPerWave: 5,
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

	callStop := func(execNum int) StopOutput {
		t.Helper()
		payload := fmt.Sprintf(`{"executionNum":%d,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, execNum, gitDir)
		var out bytes.Buffer
		if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
			t.Fatalf("Stop %d: %v", execNum, err)
		}
		var res StopOutput
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		return res
	}

	if r := callStop(1); r.Decision != "continue" {
		t.Fatalf("stop 1 expected continue, got %+v", r)
	}
	if r := callStop(2); r.Decision != "continue" {
		t.Fatalf("stop 2 expected continue, got %+v", r)
	}

	if err := os.WriteFile(filepath.Join(gitDir, "data", "file"), []byte("yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := callStop(3); r.Decision != "" {
		t.Fatalf("stop 3 expected {} (provisional_pass, NOT blocked) after fixing data/file behind out/current, got %+v", r)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	gAfter, err := st.GetGoal(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gAfter.Status != store.StatusActive || gAfter.LastVerifyStatus != "provisional_pass" || gAfter.NoProgressStreak != 0 {
		t.Fatalf("expected active + provisional_pass + streak 0 after editing data/file behind out/current, got status=%s verify=%s streak=%d",
			gAfter.Status, gAfter.LastVerifyStatus, gAfter.NoProgressStreak)
	}
}

// startHeldStop waits for a marker from the actual released verifier. Always
// cancel and join the owner on test failure, including when testing a mutant.
func startHeldStop(t *testing.T, in StopInput, ready string) func() StopOutput {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	r := payload(t, in)
	var buf bytes.Buffer
	var err error
	go func() {
		defer close(done)
		err = HandleStop(ctx, r, &buf)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	deadline := time.After(5 * time.Second)
	for {
		if info, statErr := os.Stat(ready); statErr == nil && info.Size() > 0 {
			break
		}
		select {
		case <-done:
			t.Fatalf("Stop exited before verifier signaled readiness: %v %s", err, &buf)
		case <-deadline:
			t.Fatal("verifier never signaled readiness")
		case <-time.After(10 * time.Millisecond):
		}
	}
	return func() StopOutput {
		t.Helper()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("verifier owner did not settle")
		}
		var out StopOutput
		if err != nil || json.Unmarshal(buf.Bytes(), &out) != nil || out.Decision == "" && strings.TrimSpace(buf.String()) != "{}" {
			t.Fatalf("held Stop failed: %v %s", err, &buf)
		}
		return out
	}
}

func stopRow(t *testing.T, st *store.Store, g *store.Goal, num int) store.StopExecutionRecord {
	t.Helper()
	row, found, err := st.GetStopExecution(t.Context(), g.ID, g.CurrentWave, g.RunGen, num)
	if err != nil || !found {
		t.Fatalf("missing Stop %d: %v", num, err)
	}
	return row
}

func TestR4Group3And5ConcurrentStopHooksPreservePerExecutionVerifySlots(t *testing.T) {
	dir := t.TempDir()
	ready1, ready2 := filepath.Join(dir, "first"), filepath.Join(dir, "second")
	release, overlap := filepath.Join(dir, "release"), filepath.Join(dir, "overlap")
	// The older verifier deliberately returns success on TERM. It must not
	// settle that result, and its process must be gone before the next launch.
	cmd := fmt.Sprintf(`
		if [ ! -f %[1]q ]; then
			trap 'exit 0' TERM
			echo $$ > %[1]q
			while :; do :; done
		fi
		read old < %[1]q
		if kill -0 "$old" 2>/dev/null; then echo overlap > %[2]q; fi
		echo $$ > %[3]q
		while [ ! -f %[4]q ]; do :; done
		echo newer-failure >&2; exit 1`, ready1, overlap, ready2, release)
	a := newArmedChat(t, store.CreateGoalParams{VerifyCmd: cmd, VerifyTimeoutSec: 15})
	first := startHeldStop(t, a.input(1), ready1)
	old := stopRow(t, a.st, a.g, 1)
	if !store.ProcessMatchesIdentity(old.VerifyPID, old.VerifyPGID, old.VerifyStartTicks) {
		t.Fatal("first verifier was not durably registered before release")
	}
	second := startHeldStop(t, a.input(2), ready2)
	if out := first(); out != (StopOutput{}) {
		t.Fatalf("superseded Stop emitted %+v", out)
	}
	if _, err := os.Stat(overlap); !errors.Is(err, os.ErrNotExist) || store.ProcessGroupAlive(old.VerifyPGID) {
		t.Fatal("new verifier started before prior-epoch group exited")
	}
	r1, r2 := stopRow(t, a.st, a.g, 1), stopRow(t, a.st, a.g, 2)
	if !r1.Revoked || r1.VerifyPGID != 0 || r1.Decision != "noop" || r2.SettlementEpoch != r1.SettlementEpoch+1 || !store.ProcessMatchesIdentity(r2.VerifyPID, r2.VerifyPGID, r2.VerifyStartTicks) {
		t.Fatalf("wrong per-epoch slots: old=%+v new=%+v", r1, r2)
	}
	if err := os.WriteFile(release, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := second(); out.Decision != "continue" || !strings.Contains(out.Reason, "newer-failure") {
		t.Fatalf("newer failure not settled: %+v", out)
	}
	if out := callStop(t, a.input(1)); out != (StopOutput{}) {
		t.Fatalf("revoked Stop replayed a continuation: %+v", out)
	}
	g := a.current(t)
	if g.Status != store.StatusActive || g.LastVerifyStatus != "fail" || !strings.Contains(g.LastErrorTail, "newer-failure") || g.FalseDoneIntercepts != 1 || g.SettlementEpoch != r2.SettlementEpoch || stopRow(t, a.st, g, 2).VerifyPGID != 0 {
		t.Fatal("stale Stop overwrote the newer failure or its verifier slot")
	}
	if sess, err := store.LoadArmedSession(a.state, chatID); err != nil || a.st.ValidateArmedBinding(g, sess) != nil {
		t.Fatalf("stale Stop removed the armed binding: %v", err)
	}
}

func TestCancelTerminatesInFlightVerifier(t *testing.T) {
	dir := t.TempDir()
	ready, release := filepath.Join(dir, "ready"), filepath.Join(dir, "release")
	marker := filepath.Join(dir, "post-cancel-write")
	cmd := fmt.Sprintf(`
		trap 'wait; exit 1' TERM
		(while [ ! -f %q ]; do :; done; echo wrote > %q) &
		echo $! > %q
		wait`, release, marker, ready)
	a := newArmedChat(t, store.CreateGoalParams{VerifyCmd: cmd, VerifyTimeoutSec: 20})
	finish := startHeldStop(t, a.input(1), ready)
	row := stopRow(t, a.st, a.g, 1)
	if !store.ProcessMatchesIdentity(row.VerifyPID, row.VerifyPGID, row.VerifyStartTicks) {
		t.Fatal("no live verifier at cancellation barrier")
	}
	cancel := a.input(2)
	cancel.FullyIdle, cancel.TerminationReason = false, "USER_CANCELED"
	if out := callStop(t, cancel); out != (StopOutput{}) || a.current(t).Status != store.StatusCanceled {
		t.Fatalf("cancel was not committed: %+v", out)
	}
	alive := store.ProcessGroupAlive(row.VerifyPGID)
	if err := os.WriteFile(release, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}
	if alive {
		t.Fatal("USER_CANCELED left verifier group alive")
	}
	if out := finish(); out != (StopOutput{}) {
		t.Fatalf("canceled Stop emitted a decision: %+v", out)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("verifier wrote after USER_CANCELED: %v", err)
	}
	if row := stopRow(t, a.st, a.g, 1); !row.Revoked || row.VerifyPGID != 0 || row.Decision != "noop" {
		t.Fatalf("canceled verifier slot not fenced: %+v", row)
	}
	if _, err := store.LoadArmedSession(a.state, chatID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cancel retained armed binding: %v", err)
	}
}

func TestTerminalStopsKillLiveVerifier(t *testing.T) {
	for _, tc := range []struct {
		name, reason, want string
		supervised         bool
	}{
		{"supervised cancel", "USER_CANCELED", store.StatusCanceled, true},
		{"armed provider", "PROVIDER_ERROR", store.StatusBlocked, false},
		{"armed quota", "RESOURCE_EXHAUSTED", store.StatusUsageLimited, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ready := filepath.Join(t.TempDir(), "ready")
			p := store.CreateGoalParams{Objective: "hold", Cwd: t.TempDir(), VerifyCmd: fmt.Sprintf("echo $$ > %q; exec sleep 20", ready)}
			var st *store.Store
			var g *store.Goal
			if tc.supervised {
				clearHookEnv(t)
				path, goal, w, gen, token := setupAuthenticatedWave(t, p)
				setHookEnv(t, goal.ID, w.WaveNum, gen, token, path)
				var err error
				st, err = store.OpenExisting(path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = st.Close() })
				g, err = st.GetGoal(goal.ID)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				a := newArmedChat(t, p)
				st, g = a.st, a.g
			}
			in := StopInput{Cwd: g.Cwd, ConversationID: chatID, FullyIdle: true, ExecutionNum: 1, TerminationReason: "NO_TOOL_CALL"}
			finish := startHeldStop(t, in, ready)
			row := stopRow(t, st, g, 1)
			if !store.ProcessMatchesIdentity(row.VerifyPID, row.VerifyPGID, row.VerifyStartTicks) {
				t.Fatal("no live process at terminal stop")
			}
			in.TerminationReason, in.ExecutionNum = tc.reason, 2
			if out := callStop(t, in); out != (StopOutput{}) || store.ProcessGroupAlive(row.VerifyPGID) {
				t.Fatalf("terminal Stop did not kill active verifier: %+v", out)
			}
			if out := finish(); out != (StopOutput{}) {
				t.Fatalf("revoked Stop emitted %+v", out)
			}
			if after, err := st.GetGoal(g.ID); err != nil || after.Status != tc.want || after.FalseDoneIntercepts != 0 {
				t.Fatalf("terminal Stop did not preserve %s: %v", tc.want, err)
			}
		})
	}
}

func TestAmbiguousCancelTerminatesWaveVerifier(t *testing.T) {
	for _, n := range []int{0, 17} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			a := newArmedChat(t, store.CreateGoalParams{})
			a.rearm(t)
			// A Stop row would prove progress. Seed the other durable verifier
			// slot with a real isolated process, without creating such a row.
			cmd := exec.Command("sleep", "30")
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { _ = cmd.Wait(); close(done) }()
			defer func() { _ = cmd.Process.Kill(); <-done }()
			pid := cmd.Process.Pid
			ticks := store.ProcessStartTicks(pid)
			if !store.ProcessMatchesIdentity(pid, pid, ticks) {
				t.Fatal("cannot verify fixture process")
			}
			if _, err := a.st.DB().Exec(`UPDATE waves SET verify_pid=?,verify_pgid=?,verify_start_ticks=? WHERE goal_id=? AND wave_num=?`, pid, pid, ticks, a.g.ID, a.g.CurrentWave); err != nil {
				t.Fatal(err)
			}
			in := a.input(n)
			in.TerminationReason = "USER_CANCELED"
			if out := callStop(t, in); out != (StopOutput{}) || a.current(t).Status != store.StatusPaused || store.ProcessGroupAlive(pid) {
				t.Fatalf("ambiguous cancel did not pause and terminate verifier: %+v", out)
			}
			if wave, err := a.st.GetWave(a.g.ID, a.g.CurrentWave); err != nil || wave.VerifyPID != 0 || wave.VerifyPGID != 0 {
				t.Fatalf("wave verifier evidence not cleared after termination: %v", err)
			}
			if _, err := store.LoadArmedSession(a.state, chatID); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("ambiguous cancel retained binding: %v", err)
			}
		})
	}
}

type slowInput struct {
	*bytes.Reader
	delay time.Duration
}

func (r *slowInput) Read(b []byte) (int, error) {
	time.Sleep(r.delay)
	r.delay = 0
	return r.Reader.Read(b)
}

func TestStopSlowInputConsumesVerificationBudget(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "late-spawn")
	a := newArmedChat(t, store.CreateGoalParams{VerifyTimeoutSec: 1, VerifyCmd: fmt.Sprintf("echo late > %q", marker)})
	var buf bytes.Buffer
	if err := HandleStop(t.Context(), &slowInput{payload(t, a.input(1)), 1100 * time.Millisecond}, &buf); err != nil {
		t.Fatal(err)
	}
	g := a.current(t)
	if g.LastVerifyExitCode != 124 || g.Status != store.StatusActive || !strings.Contains(buf.String(), `"continue"`) {
		t.Fatalf("slow input restarted verification clock: status=%s exit=%d reply=%s", g.Status, g.LastVerifyExitCode, &buf)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("verifier started after entry + verify timeout")
	}
}

func TestStopRefusesUnconfirmedPriorVerifier(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "launched")
	a := newArmedChat(t, store.CreateGoalParams{VerifyCmd: fmt.Sprintf("echo launched > %q", marker)})
	// An invalid group is never safe to signal or discard.
	if _, err := a.st.DB().Exec(`UPDATE waves SET verify_pgid=1 WHERE goal_id=?`, a.g.ID); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{1, 2} {
		var out bytes.Buffer
		err := HandleStop(t.Context(), payload(t, a.input(n)), &out)
		if !errors.Is(err, store.ErrUnresolvedProcessOwnership) || strings.Contains(out.String(), "continue") {
			t.Fatalf("unconfirmed cleanup accepted: %v %s", err, &out)
		}
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("replacement verifier ran despite unresolved prior evidence")
	}
	if wave, err := a.st.GetWave(a.g.ID, a.g.CurrentWave); err != nil || wave.VerifyPGID != 1 {
		t.Fatalf("unresolved evidence lost: %v", err)
	}
}

func TestArmedOrderedGatesAndSanitizedContinuation(t *testing.T) {
	a := newArmedChat(t, store.CreateGoalParams{
		Objective: "build TOKEN=objectiveCanary",
		VerifyCmds: []string{
			`echo one > order`,
			`test -f fixed || { echo API_KEY=tailCanary >&2; exit 3; }; echo two >> order`,
			`echo three >> order; test ! -f publish || echo ready > artifact`,
		},
		Deliverables: []string{"artifact"},
	})
	first := callStop(t, a.input(1))
	g := a.current(t)
	if first.Decision != "continue" || !strings.Contains(first.Reason, "[REDACTED]") || strings.Contains(first.Reason+g.LastErrorTail, "Canary") || g.LastVerifyExitCode != 3 {
		t.Fatalf("unsanitized or missing ordered failure: %+v", first)
	}
	if data, err := os.ReadFile(filepath.Join(g.Cwd, "order")); err != nil || string(data) != "one\n" {
		t.Fatalf("continued past failing gate: %q %v", data, err)
	}
	if err := os.WriteFile(filepath.Join(g.Cwd, "fixed"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if second := callStop(t, a.input(2)); second.Decision != "continue" || !strings.Contains(second.Reason, "Missing deliverables") {
		t.Fatalf("skipped post-command deliverable check: %+v", second)
	}
	if err := os.WriteFile(filepath.Join(g.Cwd, "publish"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if third := callStop(t, a.input(3)); third != (StopOutput{}) || a.current(t).Status != store.StatusComplete {
		t.Fatalf("post-command artifact not accepted: %+v", third)
	}
	if data, err := os.ReadFile(filepath.Join(g.Cwd, "order")); err != nil || string(data) != "one\ntwo\nthree\n" {
		t.Fatalf("gates not ordered: %q %v", data, err)
	}
}

func TestStopTracksUnknownProgressSeparately(t *testing.T) {
	a := newArmedChat(t, store.CreateGoalParams{VerifyCmd: "exit 1", MaxNoProgress: 1})
	if err := os.MkdirAll(filepath.Join(a.g.Cwd, "nested", ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= 3; n++ {
		out := callStop(t, a.input(n))
		g := a.current(t)
		if g.UnknownProgressStreak != n || g.NoProgressStreak != 0 || (out.Decision == "continue") != (n < 3) || (g.Status == store.StatusBlocked) != (n == 3) {
			t.Fatalf("attempt %d: unknown=%d known=%d status=%s out=%+v", n, g.UnknownProgressStreak, g.NoProgressStreak, g.Status, out)
		}
	}
}

func TestPostToolUseSymlinkSpillDegrades(t *testing.T) {
	a := newArmedChat(t, store.CreateGoalParams{MaskBytes: 32})
	if err := os.Symlink(a.g.Cwd, filepath.Join(a.state, "tool-logs")); err != nil {
		t.Fatal(err)
	}
	preview := callMask(t, a.g.Cwd, strings.Repeat("🙂", 100))
	if preview == nil || len(*preview) > 32 || !strings.Contains(*preview, "log unavailable") {
		t.Fatal("symlink error did not degrade to bounded preview")
	}
	if files, err := os.ReadDir(a.g.Cwd); err != nil || len(files) != 0 {
		t.Fatalf("spill followed symlink: %v %v", files, err)
	}
}

func TestR4Group5StopDeadlineEnforcedThroughCommitAndSidecarStatErrors(t *testing.T) {
	// 1. Owner MUST enforce its recorded opDeadline through commit (never stalling 6x5s behind
	//    background busy retries or committing after the deadline while duplicates give up).
	t.Run("owner_enforces_recorded_deadline_through_commit_no_late_commit", func(t *testing.T) {
		clearHookEnv(t)
		origGrace := stopOpGrace
		stopOpGrace = 1200 * time.Millisecond
		defer func() { stopOpGrace = origGrace }()

		cwd := t.TempDir()
		verifyDone := filepath.Join(t.TempDir(), "verify.done")
		dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
			Objective:               "stop deadline enforced through commit",
			Cwd:                     cwd,
			VerifyCmd:               fmt.Sprintf("touch %q; sleep 0.15; exit 1", verifyDone),
			VerifyTimeoutSec:        1, // opDeadline = now + 1s + 1.2s = ~2.2s
			MaxContinuationsPerWave: 5,
			MaxNoProgress:           3,
		})
		setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

		locker, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer locker.Close()

		payload := fmt.Sprintf(`{"executionNum":0,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
		var out bytes.Buffer
		start := time.Now()
		errCh := make(chan error, 1)
		go func() {
			errCh <- HandleStop(context.Background(), strings.NewReader(payload), &out)
		}()

		// Acquire BEGIN EXCLUSIVE as soon as verify_cmd finishes and hold it PAST opDeadline (~2.8s)!
		locked := false
		for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(5 * time.Millisecond) {
			if _, err := os.Stat(verifyDone); err == nil {
				lockConn, cErr := locker.Conn(context.Background())
				if cErr == nil {
					if _, lErr := lockConn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); lErr == nil {
						locked = true
						go func() {
							time.Sleep(2800 * time.Millisecond)
							_, _ = lockConn.ExecContext(context.Background(), "ROLLBACK")
							_ = lockConn.Close()
						}()
					} else {
						_ = lockConn.Close()
					}
				}
				break
			}
		}
		if !locked {
			t.Fatalf("failed to acquire SQLite exclusive lock during Stop commit window")
		}

		ownerErr := <-errCh
		elapsed := time.Since(start)
		if ownerErr == nil {
			t.Fatalf("expected owner HandleStop to fail when exclusive lock held past opDeadline, got nil (out=%s)", out.String())
		}
		if !errors.Is(ownerErr, context.DeadlineExceeded) && !errors.Is(ownerErr, store.ErrStopDeadlineExceeded) {
			t.Fatalf("expected deadline error from owner HandleStop, got %v", ownerErr)
		}
		// Previously background retries could stall up to 6x5s = 30s! Must return promptly around opDeadline (~2.2s).
		if elapsed > 3800*time.Millisecond {
			t.Fatalf("owner HandleStop stalled past opDeadline (elapsed=%s, expected ~2.2s)", elapsed)
		}

		// Wait for lock release and confirm NO late commit mutated stop_executions past opDeadline!
		time.Sleep(800 * time.Millisecond)
		stCheck, err := store.OpenExisting(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer stCheck.Close()
		rec, found, err := stCheck.GetStopExecution(context.Background(), g.ID, w.WaveNum, runGen, 0)
		if err != nil {
			t.Fatal(err)
		}
		if found && rec.Decision != "pending" {
			t.Fatalf("REGRESSION: owner committed decision %q AFTER recorded opDeadline!", rec.Decision)
		}
	})

	// 2. Transient contention ending BEFORE opDeadline commits cleanly and duplicate replays exact decision!
	t.Run("contention_within_deadline_commits_and_duplicate_replays", func(t *testing.T) {
		clearHookEnv(t)
		origGrace := stopOpGrace
		stopOpGrace = 2 * time.Second
		defer func() { stopOpGrace = origGrace }()

		cwd := t.TempDir()
		verifyDone := filepath.Join(t.TempDir(), "verify_ok.done")
		counterFile := filepath.Join(t.TempDir(), "count.log")
		dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
			Objective:               "transient contention within opDeadline replays cleanly",
			Cwd:                     cwd,
			VerifyCmd:               fmt.Sprintf("echo run >> %q; touch %q; sleep 0.15; exit 1", counterFile, verifyDone),
			VerifyTimeoutSec:        1, // opDeadline = now + 3s
			MaxContinuationsPerWave: 5,
			MaxNoProgress:           3,
		})
		setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

		locker, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer locker.Close()

		payload := fmt.Sprintf(`{"executionNum":0,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
		var out1, out2 bytes.Buffer
		err1Ch := make(chan error, 1)
		err2Ch := make(chan error, 1)

		go func() {
			err1Ch <- HandleStop(context.Background(), strings.NewReader(payload), &out1)
		}()

		// Hold BEGIN EXCLUSIVE for 700ms right after verify_cmd finishes (well inside the 2s grace),
		// while a duplicate Stop hook arrives concurrently and waits for replay.
		for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(5 * time.Millisecond) {
			if _, err := os.Stat(verifyDone); err == nil {
				lockConn, cErr := locker.Conn(context.Background())
				if cErr == nil {
					if _, lErr := lockConn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); lErr == nil {
						go func() {
							time.Sleep(700 * time.Millisecond)
							_, _ = lockConn.ExecContext(context.Background(), "ROLLBACK")
							_ = lockConn.Close()
						}()
					} else {
						_ = lockConn.Close()
					}
				}
				break
			}
		}
		go func() {
			err2Ch <- HandleStop(context.Background(), strings.NewReader(payload), &out2)
		}()

		if err1 := <-err1Ch; err1 != nil {
			t.Fatalf("owner HandleStop failed despite contention ending inside opDeadline: %v", err1)
		}
		if err2 := <-err2Ch; err2 != nil {
			t.Fatalf("duplicate HandleStop failed instead of replaying committed decision: %v", err2)
		}
		if out1.String() != out2.String() || !strings.Contains(out1.String(), `"continue"`) {
			t.Fatalf("expected identical replayed continue decision:\nowner=%s\ndup=%s", out1.String(), out2.String())
		}
		raw, _ := os.ReadFile(counterFile)
		if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) != 1 {
			t.Fatalf("expected verify_cmd to run ONCE, got %d", len(lines))
		}
	})

	// 3. Reservation delay does NOT restart the verification clock past the recorded opDeadline!
	t.Run("reservation_delay_does_not_restart_verification_clock", func(t *testing.T) {
		clearHookEnv(t)
		origGrace := stopOpGrace
		stopOpGrace = 1200 * time.Millisecond
		defer func() { stopOpGrace = origGrace }()

		cwd := t.TempDir()
		dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
			Objective:               "no verification clock restart after reservation",
			Cwd:                     cwd,
			VerifyCmd:               "sleep 10",
			VerifyTimeoutSec:        1, // recorded opDeadline = start + 2.2s, verifyDeadline = start + 1s
			MaxContinuationsPerWave: 5,
			MaxNoProgress:           3,
		})
		setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

		// Hold BEGIN EXCLUSIVE for 600ms across ReserveStopExecution so reservation consumes 0.6s of the 1s verify budget!
		locker, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer locker.Close()
		lockConn, err := locker.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lockConn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
			t.Fatal(err)
		}
		go func() {
			time.Sleep(600 * time.Millisecond)
			_, _ = lockConn.ExecContext(context.Background(), "ROLLBACK")
			_ = lockConn.Close()
		}()

		payload := fmt.Sprintf(`{"executionNum":0,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
		var out bytes.Buffer
		start := time.Now()
		if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
			t.Fatalf("HandleStop failed: %v", err)
		}
		elapsed := time.Since(start)
		// If verification clock had restarted after the 600ms reservation delay, verify_cmd would have run
		// until ~1.6s+ instead of timing out at ~1.0s!
		if elapsed > 1450*time.Millisecond {
			t.Fatalf("verification clock appears to have restarted after reservation delay (elapsed=%s, expected ~1.0s)", elapsed)
		}
		if !strings.Contains(out.String(), `"continue"`) {
			t.Fatalf("expected continue output on timed-out verify_cmd, got %s", out.String())
		}
	})

	// 4. Sidecar stat I/O errors (e.g., ENAMETOOLONG on dbPath+"-wal") MUST propagate as errors across
	//    ALL THREE hooks (session-start, post-tool-use, stop) rather than silently becoming auth rejections!
	t.Run("sidecar_stat_io_errors_propagate_across_all_hooks", func(t *testing.T) {
		clearHookEnv(t)
		cwd := t.TempDir()
		longDir := filepath.Join(t.TempDir(), "longdir")
		if err := os.MkdirAll(longDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(longDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// 253-byte filename is valid (<= NAME_MAX=255), while filename+"-wal" (257 bytes) triggers ENAMETOOLONG.
		longDB := filepath.Join(longDir, strings.Repeat("a", 253))
		if err := os.WriteFile(longDB, []byte{}, 0o600); err != nil {
			t.Fatal(err)
		}
		setHookEnv(t, "g-any", 1, 1, "tok-any", longDB)

		cases := []struct {
			name    string
			payload string
		}{
			{"session-start", fmt.Sprintf(`{"conversationId":"c1","cwd":%q}`, cwd)},
			{"post-tool-use", fmt.Sprintf(`{"toolCall":{"id":"t1","name":"run_command"},"stepIdx":1,"result":"%s","cwd":%q}`, strings.Repeat("A", 128), cwd)},
			{"stop", fmt.Sprintf(`{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)},
		}
		for _, tc := range cases {
			var out bytes.Buffer
			err := Dispatch(context.Background(), tc.name, strings.NewReader(tc.payload), &out)
			if err == nil {
				t.Fatalf("hook %s silently swallowed sidecar ENAMETOOLONG stat error as auth rejection (out=%s)!", tc.name, out.String())
			}
			if !errors.Is(err, store.ErrStorageIO) || !errors.Is(err, syscall.ENAMETOOLONG) {
				t.Fatalf("hook %s expected ErrStorageIO wrapping ENAMETOOLONG, got %v", tc.name, err)
			}
		}
	})
}
