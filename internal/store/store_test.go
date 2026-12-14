package store

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestOpenPragmasAndPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	dbPath := filepath.Join(dir, "ledger.db")

	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer s.Close()

	// Newly created directory gets 0700 and DB file gets 0600.
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected dir perm 0700, got %o", perm)
	}
	fileInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat db: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected db perm 0600, got %o", perm)
	}

	// Verify WAL mode, busy_timeout >= 5000, and foreign_keys=ON.
	var journalMode string
	if err := s.DB().QueryRow("PRAGMA journal_mode;").Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("expected WAL journal_mode, got %q", journalMode)
	}
	var busyTimeout int
	if err := s.DB().QueryRow("PRAGMA busy_timeout;").Scan(&busyTimeout); err != nil {
		t.Fatalf("query busy_timeout: %v", err)
	}
	if busyTimeout < 5000 {
		t.Fatalf("expected busy_timeout >= 5000, got %d", busyTimeout)
	}
	var fk int
	if err := s.DB().QueryRow("PRAGMA foreign_keys;").Scan(&fk); err != nil {
		t.Fatalf("query foreign_keys: %v", err)
	}
	if fk != 1 {
		t.Fatalf("expected foreign_keys=1, got %d", fk)
	}

	// Re-open to verify idempotent migrations.
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	s2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-open failed: %v", err)
	}
	defer s2.Close()
}

func TestP1CustomDBDoesNotChmodExistingParentAndRejectsSymlink(t *testing.T) {
	// P1 #7: Existing parent dir of custom --db must NOT be chmodded.
	customParent := filepath.Join(t.TempDir(), "custom-parent")
	if err := os.MkdirAll(customParent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(customParent, 0o755); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(customParent, "custom.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open custom db: %v", err)
	}
	s.Close()

	parentInfo, err := os.Stat(customParent)
	if err != nil {
		t.Fatal(err)
	}
	if perm := parentInfo.Mode().Perm(); perm != 0o755 {
		t.Fatalf("expected existing custom parent perm to remain 0755, got %o", perm)
	}
	dbInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if perm := dbInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected db perm 0600, got %o", perm)
	}

	// P1 #7: Symlink DB target must be rejected (O_NOFOLLOW).
	realTarget := filepath.Join(t.TempDir(), "real.db")
	if err := os.WriteFile(realTarget, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	symDB := filepath.Join(customParent, "sym.db")
	if err := os.Symlink(realTarget, symDB); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(symDB); err == nil {
		t.Fatalf("expected symlink DB path to be rejected")
	}

	// P1 #7: World-writable and group-writable directories must be rejected.
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{"world-writable", 0o777},
		{"group-writable", 0o775},
	} {
		badDir := filepath.Join(t.TempDir(), tc.name)
		if err := os.MkdirAll(badDir, tc.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(badDir, tc.mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(filepath.Join(badDir, "ledger.db")); err == nil {
			t.Fatalf("expected %s (%04o) DB parent directory to be rejected", tc.name, tc.mode)
		}
	}
}

func TestP1CorruptDeliverablesJSONRejected(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state", "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	g, err := s.CreateGoal(CreateGoalParams{
		Objective:    "test corrupt json",
		Cwd:          t.TempDir(),
		VerifyCmd:    "true",
		Deliverables: []string{"ok.txt"},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{`{broken`, ``, `null`, `["../escape.txt"]`, `[""]`} {
		if _, err := s.DB().Exec(`UPDATE goals SET deliverables_json = ? WHERE id = ?`, bad, g.ID); err != nil {
			t.Fatalf("corrupt update %q: %v", bad, err)
		}
		if _, err := s.GetGoal(g.ID); err == nil {
			t.Fatalf("expected GetGoal to reject corrupt deliverables_json %q", bad)
		}
	}
}

func TestTokenAggregationAndConsistentCacheHitPct(t *testing.T) {
	// P2 #1: Verify exact consistent formula cache_read / (input + cache_read) * 100
	// against real agy 1.5.30 telemetry and unit examples.
	assertClose := func(got, want float64) {
		t.Helper()
		if math.Abs(got-want) > 0.05 {
			t.Fatalf("got %.4f%%, want %.4f%%", got, want)
		}
	}
	assertClose(CacheHitPct(3000, 2400), 44.4444)
	assertClose(CacheHitPct(24637, 69185), 73.7407) // Real agy 1.5.30 sample
	assertClose(CacheHitPct(200, 800), 80.0)
	assertClose(CacheHitPct(1000, 0), 0.0)

	s, err := Open(filepath.Join(t.TempDir(), "state", "ledger.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	g, err := s.CreateGoal(CreateGoalParams{
		Name:         "tokens-test",
		Objective:    "test token sums",
		Cwd:          t.TempDir(),
		VerifyCmd:    "true",
		Deliverables: []string{"out.txt"},
	})
	if err != nil {
		t.Fatalf("CreateGoal: %v", err)
	}
	runGen, _, err := s.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatalf("StartSupervisorRun: %v", err)
	}

	w1, err := s.StartWave(g.ID, runGen)
	if err != nil {
		t.Fatalf("StartWave 1: %v", err)
	}
	// Stream intermediate update then authoritative result update (must not double count).
	if err := s.UpdateWaveUsage(g.ID, w1.WaveNum, runGen, TokenUsage{
		InputTokens:     500,
		OutputTokens:    100,
		ThinkingTokens:  50,
		CacheReadTokens: 300,
		TotalTokens:     650,
	}, 1, 1.5); err != nil {
		t.Fatalf("UpdateWaveUsage 1a: %v", err)
	}
	if err := s.UpdateWaveUsage(g.ID, w1.WaveNum, runGen, TokenUsage{
		InputTokens:     1000,
		OutputTokens:    200,
		ThinkingTokens:  100,
		CacheReadTokens: 800,
		TotalTokens:     1300,
	}, 2, 3.0); err != nil {
		t.Fatalf("UpdateWaveUsage 1b: %v", err)
	}
	// Partial/zero late update MUST NOT erase known totals (P2 #1).
	if err := s.UpdateWaveUsage(g.ID, w1.WaveNum, runGen, TokenUsage{
		OutputTokens: 10,
	}, 1, 0.5); err != nil {
		t.Fatalf("UpdateWaveUsage 1c: %v", err)
	}
	if err := s.FinishWave(g.ID, w1.WaveNum, runGen, WaveRotated, "wave_rotation", "NO_TOOL_CALL", "", false, 3.0); err != nil {
		t.Fatalf("FinishWave 1: %v", err)
	}

	w2, err := s.StartWave(g.ID, runGen)
	if err != nil {
		t.Fatalf("StartWave 2: %v", err)
	}
	if err := s.UpdateWaveUsage(g.ID, w2.WaveNum, runGen, TokenUsage{
		InputTokens:     2000,
		OutputTokens:    400,
		ThinkingTokens:  200,
		CacheReadTokens: 1600,
		TotalTokens:     2600,
	}, 3, 4.0); err != nil {
		t.Fatalf("UpdateWaveUsage 2: %v", err)
	}

	got, err := s.GetGoal(g.ID)
	if err != nil {
		t.Fatalf("GetGoal: %v", err)
	}
	if got.InputTokens != 3000 || got.OutputTokens != 600 || got.ThinkingTokens != 300 || got.CacheReadTokens != 2400 || got.TotalTokens != 3900 {
		t.Fatalf("unexpected token totals: %+v", got)
	}
	// Consistent formula: 2400 / (3000 + 2400) = 44.44%
	assertClose(got.CacheHitPct, 44.4444)
}

func TestCrashRecoveryAndBlockedResumeResetsStreak(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state", "ledger.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	g, err := s.CreateGoal(CreateGoalParams{
		Objective:     "crash recovery test",
		Cwd:           t.TempDir(),
		VerifyCmd:     "false",
		MaxNoProgress: 3,
	})
	if err != nil {
		t.Fatalf("CreateGoal: %v", err)
	}
	gen1, _, err := s.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate orphaned active wave (SIGKILL) and tripped blocked streak.
	w1, err := s.StartWave(g.ID, gen1)
	if err != nil {
		t.Fatalf("StartWave: %v", err)
	}
	for i := 1; i <= 3; i++ {
		out, err := s.ProcessStopFailure(StopFailParams{
			GoalID:       g.ID,
			WaveNum:      w1.WaveNum,
			RunGen:       gen1,
			ExecutionNum: i,
			WorkspaceFP:  "fp1",
			ErrorHash:    "hashA",
			ErrorTail:    "fail tail",
			Summary:      "exit 1",
			ExitCode:     1,
		})
		if err != nil {
			t.Fatalf("ProcessStopFailure %d: %v", i, err)
		}
		if out.NewStreak != i {
			t.Fatalf("expected streak %d, got %d", i, out.NewStreak)
		}
	}

	// Resume must recover orphaned wave 1 as interrupted and reset streak to 0!
	resumed, recovered, err := s.PrepareResume(g.ID, ResumeOverrides{})
	if err != nil {
		t.Fatalf("PrepareResume: %v", err)
	}
	if recovered != 1 {
		t.Fatalf("expected 1 recovered orphaned wave, got %d", recovered)
	}
	if resumed.Status != StatusActive {
		t.Fatalf("expected active status after resume, got %q", resumed.Status)
	}
	if resumed.NoProgressStreak != 0 {
		t.Fatalf("expected no_progress_streak reset to 0 on resume, got %d", resumed.NoProgressStreak)
	}
	if resumed.LastErrorHash != "" {
		t.Fatalf("expected last_error_hash cleared on resume, got %q", resumed.LastErrorHash)
	}
	if resumed.LastErrorTail != "fail tail" {
		t.Fatalf("expected last_error_tail preserved for handoff, got %q", resumed.LastErrorTail)
	}

	w1After, err := s.GetWave(g.ID, 1)
	if err != nil {
		t.Fatalf("GetWave 1: %v", err)
	}
	if w1After.Status != WaveInterrupted || w1After.HandoffReason != "interrupted" || w1After.EndedAt == "" {
		t.Fatalf("expected wave 1 interrupted, got %+v", w1After)
	}

	// Start generation 2 and wave 2.
	gen2, _, err := s.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}
	if gen2 != gen1+1 {
		t.Fatalf("expected monotonic gen %d, got %d", gen1+1, gen2)
	}
	w2, err := s.StartWave(g.ID, gen2)
	if err != nil {
		t.Fatalf("StartWave 2: %v", err)
	}
	if w2.WaveNum != 2 {
		t.Fatalf("expected wave 2, got %d", w2.WaveNum)
	}
}

func TestPauseCancelAndTerminalGuards(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state", "ledger.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	g1, err := s.CreateGoal(CreateGoalParams{Objective: "g1", Cwd: t.TempDir(), VerifyCmd: "true"})
	if err != nil {
		t.Fatalf("CreateGoal g1: %v", err)
	}
	paused, err := s.PauseGoal(g1.ID)
	if err != nil || paused.Status != StatusPaused {
		t.Fatalf("PauseGoal: got %+v, err %v", paused, err)
	}
	// Pausing an already paused goal must fail conditionally (status must be active/usage_limited).
	if _, err := s.PauseGoal(g1.ID); err == nil {
		t.Fatalf("expected error pausing already-paused goal")
	}
	canceled, err := s.CancelGoal(g1.ID)
	if err != nil || canceled.Status != StatusCanceled {
		t.Fatalf("CancelGoal: got %+v, err %v", canceled, err)
	}
	if _, _, err := s.PrepareResume(g1.ID, ResumeOverrides{}); err == nil {
		t.Fatalf("expected error resuming canceled goal")
	}

	g2, err := s.CreateGoal(CreateGoalParams{Objective: "g2", Cwd: t.TempDir(), VerifyCmd: "true"})
	if err != nil {
		t.Fatalf("CreateGoal g2: %v", err)
	}
	gen, _, err := s.StartSupervisorRun(g2.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}
	w, err := s.StartWave(g2.ID, gen)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CommitWaveAndGoalComplete(g2.ID, w.WaveNum, gen, "fp", "NO_TOOL_CALL", 1.0); err != nil {
		t.Fatalf("CommitWaveAndGoalComplete: %v", err)
	}
	if _, err := s.PauseGoal(g2.ID); err == nil {
		t.Fatalf("expected error pausing complete goal")
	}
	if _, err := s.CancelGoal(g2.ID); err == nil {
		t.Fatalf("expected error canceling complete goal")
	}
	if _, _, err := s.PrepareResume(g2.ID, ResumeOverrides{}); err == nil {
		t.Fatalf("expected error resuming complete goal")
	}
}

func TestP1SQLiteContentionImmediateAndStopDedup(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state", "contend.db")
	s1, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()

	s2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	g, err := s1.CreateGoal(CreateGoalParams{
		Objective:               "concurrent sqlite contention test",
		Cwd:                     t.TempDir(),
		VerifyCmd:               "false",
		MaxContinuationsPerWave: 2,
		MaxNoProgress:           10,
	})
	if err != nil {
		t.Fatal(err)
	}
	gen, _, err := s1.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}
	w, err := s1.StartWave(g.ID, gen)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Concurrent duplicate Stop invocations with SAME executionNum=1 across two DB handles
	// MUST deduplicate and increment counters EXACTLY ONCE!
	var wg sync.WaitGroup
	errs := make(chan error, 12)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		st := s1
		if i%2 == 1 {
			st = s2
		}
		go func(idx int, handle *Store) {
			defer wg.Done()
			_, err := handle.ProcessStopFailure(StopFailParams{
				GoalID:       g.ID,
				WaveNum:      w.WaveNum,
				RunGen:       gen,
				ExecutionNum: 1,
				WorkspaceFP:  "fp1",
				ErrorHash:    "hash1",
				ErrorTail:    "err",
				Summary:      "FAIL",
				ExitCode:     1,
				BuildReason:  func(streak, cont int) string { return fmt.Sprintf("cont-%d", cont) },
			})
			if err != nil {
				errs <- err
			}
		}(i, st)
	}
	// Concurrently write usage updates & events from both connections to stress SQLite contention.
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if err := s1.UpdateWaveUsage(g.ID, w.WaveNum, gen, TokenUsage{InputTokens: int64(100 * (idx + 1)), TotalTokens: int64(120 * (idx + 1))}, idx+1, float64(idx)); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("unexpected contention error: %v", err)
	}

	gAfter, err := s1.GetGoal(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	wAfter, err := s1.GetWave(g.ID, w.WaveNum)
	if err != nil {
		t.Fatal(err)
	}
	if gAfter.FalseDoneIntercepts != 1 || gAfter.NoProgressStreak != 1 || wAfter.HookContinuations != 1 {
		t.Fatalf("expected deduplicated single increment, got intercepts=%d streak=%d conts=%d",
			gAfter.FalseDoneIntercepts, gAfter.NoProgressStreak, wAfter.HookContinuations)
	}

	// 2. Concurrent distinct executionNums (2..6) with MaxContinuationsPerWave=2:
	// atomic continuation reservation must grant at most 1 more continuation (total == 2), never > 2!
	var wg2 sync.WaitGroup
	continues := make(chan int, 5)
	errs2 := make(chan error, 5)
	for execNum := 2; execNum <= 6; execNum++ {
		wg2.Add(1)
		st := s1
		if execNum%2 == 0 {
			st = s2
		}
		go func(en int, handle *Store) {
			defer wg2.Done()
			out, err := handle.ProcessStopFailure(StopFailParams{
				GoalID:       g.ID,
				WaveNum:      w.WaveNum,
				RunGen:       gen,
				ExecutionNum: en,
				WorkspaceFP:  fmt.Sprintf("fp-%d", en),
				ErrorHash:    fmt.Sprintf("hash-%d", en),
				ErrorTail:    "err",
				Summary:      "FAIL",
				ExitCode:     1,
			})
			if err != nil {
				errs2 <- err
				return
			}
			if out.Decision == "continue" {
				continues <- 1
			}
		}(execNum, st)
	}
	wg2.Wait()
	close(errs2)
	close(continues)
	for err := range errs2 {
		t.Fatalf("unexpected concurrent reservation error: %v", err)
	}
	contGranted := 0
	for range continues {
		contGranted++
	}
	if contGranted != 1 {
		t.Fatalf("expected exactly 1 additional continuation granted (cap=2, used=1), got %d", contGranted)
	}
	wFinal, _ := s1.GetWave(g.ID, w.WaveNum)
	if wFinal.HookContinuations != 2 {
		t.Fatalf("expected final hook_continuations == 2 (never exceeding cap), got %d", wFinal.HookContinuations)
	}
}
