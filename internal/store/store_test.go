package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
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

func TestR2TrustBoundaryAbsoluteStateAndPrivatePermissions(t *testing.T) {
	cwd := t.TempDir()

	// 1. With HOME, XDG_STATE_HOME, and AGY_PERSIST_DB unset, fail closed and NEVER create .agy-persist-state in cwd.
	t.Setenv("HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("AGY_PERSIST_DB", "")
	if _, err := ResolveStateDir(); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath from ResolveStateDir when env unset, got %v", err)
	}
	if _, err := DefaultDBPath(); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath from DefaultDBPath when env unset, got %v", err)
	}
	if _, err := Open(""); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath from Open(\"\") when env unset, got %v", err)
	}
	if _, err := AcquireWorkspaceLock(cwd); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath from AcquireWorkspaceLock when env unset, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(cwd, ".agy-persist-state")); !os.IsNotExist(err) {
		t.Fatalf("expected NO .agy-persist-state directory in cwd")
	}

	// 2. Relative XDG_STATE_HOME, HOME, and AGY_PERSIST_DB MUST be rejected.
	t.Setenv("XDG_STATE_HOME", "relative/state")
	if _, err := ResolveStateDir(); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected relative XDG_STATE_HOME rejected, got %v", err)
	}
	if _, err := AcquireWorkspaceLock(cwd); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected AcquireWorkspaceLock to reject relative XDG_STATE_HOME, got %v", err)
	}
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("HOME", "relative/home")
	if _, err := ResolveStateDir(); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected relative HOME rejected, got %v", err)
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("AGY_PERSIST_DB", "relative/ledger.db")
	if _, err := DefaultDBPath(); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected relative AGY_PERSIST_DB rejected, got %v", err)
	}
	if _, err := ValidateDBPath("relative/ledger.db", false); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ValidateDBPath to reject relative path, got %v", err)
	}

	// 3. Locks directory inside workspace cwd MUST be rejected.
	t.Setenv("AGY_PERSIST_DB", "")
	t.Setenv("XDG_STATE_HOME", filepath.Join(cwd, "nested-state"))
	if _, err := AcquireWorkspaceLock(cwd); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected AcquireWorkspaceLock inside cwd to be rejected, got %v", err)
	}

	// 4. Default state directory with group/world access (0755) MUST be rejected.
	xdgRoot := t.TempDir()
	t.Setenv("XDG_STATE_HOME", xdgRoot)
	defaultState := filepath.Join(xdgRoot, "agy-persist")
	if err := os.MkdirAll(defaultState, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(defaultState, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(""); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected Open(\"\") to reject 0755 default state dir, got %v", err)
	}

	// 5. DB file with group- or world-readable permissions (0644/0640/0604) in a 0755 custom dir
	// MUST be rejected by ValidateDBPath / OpenExisting, while 0600 in 0755 custom parent is accepted.
	customParent := filepath.Join(t.TempDir(), "custom-0755")
	if err := os.MkdirAll(customParent, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(customParent, 0o755); err != nil {
		t.Fatal(err)
	}
	customDB := filepath.Join(customParent, "ledger.db")
	st, err := Open(customDB)
	if err != nil {
		t.Fatalf("Open custom db: %v", err)
	}
	st.Close()
	if _, err := ValidateDBPath(customDB, true); err != nil {
		t.Fatalf("expected 0600 DB in 0755 custom parent to pass ValidateDBPath, got %v", err)
	}
	for _, badMode := range []os.FileMode{0o644, 0o640, 0o604, 0o660} {
		if err := os.Chmod(customDB, badMode); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenExisting(customDB); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected OpenExisting to reject %04o DB file, got %v", badMode, err)
		}
	}
	if err := os.Chmod(customDB, 0o600); err != nil {
		t.Fatal(err)
	}
	// Group/world-readable -wal sidecar must also be rejected.
	walPath := customDB + "-wal"
	if err := os.WriteFile(walPath, []byte("wal"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(walPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExisting(customDB); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected OpenExisting to reject 0644 -wal sidecar, got %v", err)
	}
}

func TestR2LegacyV1MigrationResumeValidationAndYoloConsent(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state", "legacy_v1.db")
	if err := CreateMissingDirs0700(filepath.Dir(dbPath)); err != nil {
		t.Fatal(err)
	}

	// Build a genuine schema v1 database directly with legacy gateless and legacy yolo=1 rows.
	rawDB, err := sql.Open("sqlite", sqliteDSN(dbPath, false))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`
		CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
	`); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(migrations[0].sql); err != nil {
		t.Fatal(err)
	}
	now := nowUTC()
	if _, err := rawDB.Exec(`INSERT INTO schema_migrations(version, name, applied_at) VALUES(1, 'init_goals_waves_events', ?)`, now); err != nil {
		t.Fatal(err)
	}
	cwd := t.TempDir()
	// Legacy gateless goal
	if _, err := rawDB.Exec(`
		INSERT INTO goals(id, objective, cwd, verify_cmd, deliverables_json, yolo, status, created_at, updated_at)
		VALUES('v1-nogate', 'legacy no gate', ?, '', '[]', 0, 'paused', ?, ?)
	`, cwd, now, now); err != nil {
		t.Fatal(err)
	}
	// Legacy yolo=1 goal with valid verify_cmd
	if _, err := rawDB.Exec(`
		INSERT INTO goals(id, objective, cwd, verify_cmd, deliverables_json, yolo, status, created_at, updated_at)
		VALUES('v1-yolo-yes', 'legacy yolo 1', ?, 'true', '[]', 1, 'paused', ?, ?)
	`, cwd, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`
		INSERT INTO goals(id, objective, cwd, verify_cmd, deliverables_json, yolo, status, created_at, updated_at)
		VALUES('v1-yolo-disable', 'legacy yolo disable', ?, 'true', '[]', 1, 'paused', ?, ?)
	`, cwd, now, now); err != nil {
		t.Fatal(err)
	}
	rawDB.Close()
	if err := os.Chmod(dbPath, 0o600); err != nil {
		t.Fatal(err)
	}

	// Open migrates v1 -> v3 cleanly.
	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open migrating v1 DB: %v", err)
	}
	defer s.Close()

	// 1. Legacy gateless goal MUST be rejected before PrepareResume mutates anything.
	if _, _, err := s.PrepareResume("v1-nogate", ResumeOverrides{}); err == nil {
		t.Fatalf("expected PrepareResume to reject legacy v1 gateless goal")
	}

	// 2. Legacy yolo=1 goal migrated with yolo_explicit=0 MUST require explicit Yolo consent on resume.
	gLegacy, err := s.GetGoal("v1-yolo-yes")
	if err != nil {
		t.Fatal(err)
	}
	if !gLegacy.Yolo || gLegacy.YoloExplicit {
		t.Fatalf("expected migrated legacy yolo=true with yolo_explicit=false, got %+v", gLegacy)
	}
	if _, _, err := s.PrepareResume("v1-yolo-yes", ResumeOverrides{}); err == nil {
		t.Fatalf("expected PrepareResume to reject ambiguous legacy yolo=1 without explicit --yolo")
	}

	// 3. Explicit --yolo confirms consent and persists yolo_explicit=true.
	yes := true
	resumedYes, _, err := s.PrepareResume("v1-yolo-yes", ResumeOverrides{Yolo: &yes})
	if err != nil {
		t.Fatalf("PrepareResume with explicit yolo=true failed: %v", err)
	}
	if !resumedYes.Yolo || !resumedYes.YoloExplicit {
		t.Fatalf("expected yolo=true and yolo_explicit=true after confirmation, got %+v", resumedYes)
	}

	// 4. Explicit --yolo=false disables legacy yolo safely.
	no := false
	resumedNo, _, err := s.PrepareResume("v1-yolo-disable", ResumeOverrides{Yolo: &no})
	if err != nil {
		t.Fatalf("PrepareResume with explicit yolo=false failed: %v", err)
	}
	if resumedNo.Yolo || resumedNo.YoloExplicit {
		t.Fatalf("expected yolo=false and yolo_explicit=false after disabling, got %+v", resumedNo)
	}
}

func TestR2FullActiveTupleFencingSameGenerationWaveNvsNPlus1(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state", "fence.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	g, err := s.CreateGoal(CreateGoalParams{Objective: "fencing", Cwd: t.TempDir(), VerifyCmd: "true"})
	if err != nil {
		t.Fatal(err)
	}
	gen, _, err := s.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}
	w1, err := s.StartWave(g.ID, gen)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FinishWave(g.ID, w1.WaveNum, gen, WaveRotated, "wave_rotation", "NO_TOOL_CALL", "", false, 1.0); err != nil {
		t.Fatal(err)
	}
	w2, err := s.StartWave(g.ID, gen)
	if err != nil {
		t.Fatal(err)
	}

	// Stale Wave 1 hook in the SAME generation MUST fail both CancelGoalFromHook and RecordToolMask!
	if transitioned, err := s.CancelGoalFromHook(g.ID, w1.WaveNum, gen, "stale cancel", 1); !errors.Is(err, ErrStaleGeneration) || transitioned {
		t.Fatalf("expected ErrStaleGeneration for stale wave 1 CancelGoalFromHook, got transitioned=%v err=%v", transitioned, err)
	}
	if err := s.RecordToolMask(g.ID, w1.WaveNum, gen, 2048, "run_command", "/tmp/x.log"); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("expected ErrStaleGeneration for stale wave 1 RecordToolMask, got %v", err)
	}

	gMid, _ := s.GetGoal(g.ID)
	if gMid.Status != StatusActive || gMid.MaskedToolOutputs != 0 {
		t.Fatalf("stale wave 1 hook mutated active wave 2 goal: status=%s masked=%d", gMid.Status, gMid.MaskedToolOutputs)
	}

	// Active Wave 2 hook succeeds cleanly.
	if err := s.RecordToolMask(g.ID, w2.WaveNum, gen, 1024, "run_command", "/tmp/y.log"); err != nil {
		t.Fatalf("active wave 2 RecordToolMask failed: %v", err)
	}
	if transitioned, err := s.CancelGoalFromHook(g.ID, w2.WaveNum, gen, "real cancel", 1); err != nil || !transitioned {
		t.Fatalf("active wave 2 CancelGoalFromHook failed: transitioned=%v err=%v", transitioned, err)
	}
}

func TestR2ProcessGroupLeaderExitsOnTermDescendantsEscalatedToKill(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state", "pgid.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	g, err := s.CreateGoal(CreateGoalParams{Objective: "descendant kill", Cwd: t.TempDir(), VerifyCmd: "true"})
	if err != nil {
		t.Fatal(err)
	}
	gen, _, err := s.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}
	w, err := s.StartWave(g.ID, gen)
	if err != nil {
		t.Fatal(err)
	}

	// Spawn a process group where the leader exits immediately on SIGTERM, while its child traps/ignores SIGTERM!
	descPIDFile := filepath.Join(t.TempDir(), "desc.pid")
	cmd := exec.Command("sh", "-c", fmt.Sprintf(`
		(trap '' TERM; echo $$ > %q; sleep 30) &
		trap 'exit 0' TERM
		sleep 30 &
		wait
	`, descPIDFile))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	leaderPID := cmd.Process.Pid
	doneCh := make(chan error, 1)
	go func() { doneCh <- cmd.Wait() }()
	defer func() { _ = syscall.Kill(-leaderPID, syscall.SIGKILL) }()

	// Wait for descendant to arm its SIGTERM trap and write its PID.
	var descPID int
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(descPIDFile); err == nil {
			if _, err := fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &descPID); err == nil && descPID > 1 {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if descPID <= 1 {
		t.Fatalf("descendant did not start")
	}

	// Record as outer verify process group to exercise BOTH verify_pgid recovery and SIGKILL escalation!
	if err := s.SetWaveVerifyProcess(g.ID, w.WaveNum, gen, leaderPID, leaderPID, ProcessStartTicks(leaderPID)); err != nil {
		t.Fatal(err)
	}

	recovered, err := s.RecoverOrphanedWaves(g.ID)
	if err != nil {
		t.Fatalf("RecoverOrphanedWaves failed: %v", err)
	}
	if recovered != 1 {
		t.Fatalf("expected 1 recovered wave, got %d", recovered)
	}
	<-doneCh

	// Verify BOTH the process group and the SIGTERM-ignoring descendant are completely dead (ESRCH)!
	if ProcessGroupAlive(leaderPID) {
		t.Fatalf("process group %d still alive after RecoverOrphanedWaves!", leaderPID)
	}
	if err := syscall.Kill(descPID, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("SIGTERM-ignoring descendant %d survived escalation (kill 0 err=%v)!", descPID, err)
	}
}

func TestR2PrepareResumeCASDoesNotOverwriteConcurrentPauseOrCancel(t *testing.T) {
	for _, action := range []string{"pause", "cancel"} {
		t.Run(action, func(t *testing.T) {
			s, err := Open(filepath.Join(t.TempDir(), "state", "cas.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()

			g, err := s.CreateGoal(CreateGoalParams{Objective: "cas resume", Cwd: t.TempDir(), VerifyCmd: "true"})
			if err != nil {
				t.Fatal(err)
			}
			gen, _, err := s.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
			if err != nil {
				t.Fatal(err)
			}
			w, err := s.StartWave(g.ID, gen)
			if err != nil {
				t.Fatal(err)
			}

			// Spawn an orphan that traps SIGTERM so RecoverOrphanedWaves holds open an ~800ms window
			// during which a concurrent pause/cancel commits in SQLite!
			readyFile := filepath.Join(t.TempDir(), "orphan.ready")
			cmd := exec.Command("sh", "-c", fmt.Sprintf("trap '' TERM; touch %q; sleep 30", readyFile))
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			pid := cmd.Process.Pid
			go func() { _ = cmd.Wait() }()
			defer func() { _ = syscall.Kill(-pid, syscall.SIGKILL) }()

			for dl := time.Now().Add(3 * time.Second); time.Now().Before(dl); time.Sleep(15 * time.Millisecond) {
				if _, err := os.Stat(readyFile); err == nil {
					break
				}
			}
			if err := s.SetWaveProcess(g.ID, w.WaveNum, gen, pid, pid, ProcessStartTicks(pid)); err != nil {
				t.Fatal(err)
			}

			resumeErrCh := make(chan error, 1)
			go func() {
				_, _, err := s.PrepareResume(g.ID, ResumeOverrides{})
				resumeErrCh <- err
			}()

			// Wait briefly for PrepareResume to enter RecoverOrphanedWaves, then commit pause/cancel concurrently.
			time.Sleep(120 * time.Millisecond)
			if action == "pause" {
				if _, err := s.PauseGoal(g.ID); err != nil {
					t.Fatalf("concurrent PauseGoal: %v", err)
				}
			} else {
				if _, err := s.CancelGoal(g.ID); err != nil {
					t.Fatalf("concurrent CancelGoal: %v", err)
				}
			}

			resumeErr := <-resumeErrCh
			if resumeErr == nil {
				t.Fatalf("expected PrepareResume CAS to fail when %s committed concurrently during orphan cleanup", action)
			}
			after, err := s.GetGoal(g.ID)
			if err != nil {
				t.Fatal(err)
			}
			want := StatusPaused
			if action == "cancel" {
				want = StatusCanceled
			}
			if after.Status != want {
				t.Fatalf("PrepareResume overwrote concurrent %s: got status %q, want %q", action, after.Status, want)
			}
		})
	}
}

func TestR2DeadlineAwareWriteTxDoesNotStallUnderBusyLock(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state", "busy_ctx.db")
	s1, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()

	g, err := s1.CreateGoal(CreateGoalParams{Objective: "ctx busy", Cwd: t.TempDir(), VerifyCmd: "true"})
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

	// Acquire an exclusive SQLite write lock from a second connection.
	locker, err := sql.Open("sqlite", sqliteDSN(dbPath, false))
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

	// 1. Deadline-bounded write MUST fail promptly (~300ms), NEVER stall 6x5s!
	ctx1, cancel1 := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel1()
	start := time.Now()
	err = s1.UpdateWaveUsageContext(ctx1, g.ID, w.WaveNum, gen, TokenUsage{InputTokens: 50}, 50, 1, 0.5)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected busy/deadline error while exclusive lock held")
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("deadline-aware write stalled too long: %s", elapsed)
	}

	// 2. Cancelled context MUST also abort promptly.
	ctx2, cancel2 := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel2()
	}()
	start2 := time.Now()
	err2 := s1.SetWaveConversationIDContext(ctx2, g.ID, w.WaveNum, gen, "conv-cancel")
	elapsed2 := time.Since(start2)
	if !errors.Is(err2, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err2)
	}
	if elapsed2 > 1500*time.Millisecond {
		t.Fatalf("cancel-aware write stalled too long: %s", elapsed2)
	}

	// Release lock and verify normal write succeeds cleanly (connection pool & busy_timeout restored).
	_, _ = lockConn.ExecContext(context.Background(), "COMMIT")
	_ = lockConn.Close()
	if err := s1.UpdateWaveUsageContext(context.Background(), g.ID, w.WaveNum, gen, TokenUsage{InputTokens: 70}, 70, 1, 1.0); err != nil {
		t.Fatalf("post-unlock write failed: %v", err)
	}
	got, _ := s1.GetGoal(g.ID)
	if got.InputTokens != 70 || got.TotalTokens != 0 || got.EffectiveTokens != 70 {
		t.Fatalf("unexpected token accounting after recovery: input=%d total=%d effective=%d", got.InputTokens, got.TotalTokens, got.EffectiveTokens)
	}
}

func TestR3Group1StrictDBPathValidationAndReadOnlyWorkspaceCheck(t *testing.T) {
	// 1. ResolveDBPath and Open MUST reject any relative disk path without calling filepath.Abs or creating it.
	relPath := filepath.Join("rel-r3-dir", "ledger.db")
	if _, err := ResolveDBPath(relPath); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ResolveDBPath to reject relative path, got %v", err)
	}
	if _, err := Open(relPath); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected Open to reject relative path, got %v", err)
	}
	if _, err := os.Stat(relPath); !os.IsNotExist(err) {
		t.Fatalf("relative ledger file/dir was created unexpectedly")
	}

	// 2. Open MUST fail closed on an existing 0644 DB and NEVER chmod it into 0600.
	customDir := filepath.Join(t.TempDir(), "custom-0755")
	if err := os.MkdirAll(customDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(customDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(customDir, "existing.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("initial Open: %v", err)
	}
	st.Close()
	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dbPath); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected Open to reject existing 0644 DB, got %v", err)
	}
	info, err := os.Lstat(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("Open silently chmodded existing 0644 DB to %04o!", info.Mode().Perm())
	}

	// Same for an existing 0644 -wal sidecar: Open MUST fail closed without chmodding it.
	if err := os.Chmod(dbPath, 0o600); err != nil {
		t.Fatal(err)
	}
	walPath := dbPath + "-wal"
	if err := os.WriteFile(walPath, []byte("wal"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(walPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dbPath); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected Open to reject existing 0644 -wal sidecar, got %v", err)
	}
	if winfo, err := os.Lstat(walPath); err != nil || winfo.Mode().Perm() != 0o644 {
		t.Fatalf("Open mutated existing 0644 -wal sidecar: mode=%v err=%v", winfo, err)
	}
	_ = os.Remove(walPath)

	// 3. ValidateDBPath MUST return non-os.ErrNotExist stat errors on -wal/-shm sidecars as ErrStorageIO
	// (separate from ErrInvalidPath auth/policy rejection) while preserving the underlying syscall error.
	// A 253-byte filename is valid (<= NAME_MAX=255), while filename+"-wal" (257 bytes) triggers ENAMETOOLONG.
	longDir := filepath.Join(t.TempDir(), "longdir")
	if err := os.MkdirAll(longDir, 0o700); err != nil {
		t.Fatal(err)
	}
	longDB := filepath.Join(longDir, strings.Repeat("a", 253))
	if err := os.WriteFile(longDB, []byte{}, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateDBPath(longDB, true); !errors.Is(err, ErrStorageIO) || !errors.Is(err, syscall.ENAMETOOLONG) || errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ValidateDBPath to propagate ENAMETOOLONG sidecar stat error as ErrStorageIO (not ErrInvalidPath), got %v", err)
	}

	// 4. OpenExisting rejects DB inside invocation cwd (before opening) AND DB inside recorded goal.Cwd
	// strictly read-only BEFORE any SQLite migration/write!
	t.Run("open_existing_rejects_invocation_cwd_and_recorded_goal_cwd_without_migration", func(t *testing.T) {
		// 4a. DB inside invocation cwd.
		invDir := t.TempDir()
		inInvDB := filepath.Join(invDir, "state", "inv.db")
		stInv, err := Open(inInvDB)
		if err != nil {
			t.Fatal(err)
		}
		stInv.Close()

		origWD, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(invDir); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chdir(origWD) })
		if _, err := OpenExisting(inInvDB); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected OpenExisting to reject DB inside invocation cwd, got %v", err)
		}
		if err := os.Chdir(origWD); err != nil {
			t.Fatal(err)
		}

		// 4b. Unmigrated v1 DB inside its own recorded goal.Cwd (opened from a DIFFERENT invocation cwd):
		// OpenExisting MUST reject BEFORE running migrations!
		goalWork := t.TempDir()
		inGoalDB := filepath.Join(goalWork, "state", "v1-in-work.db")
		if err := CreateMissingDirs0700(filepath.Dir(inGoalDB)); err != nil {
			t.Fatal(err)
		}
		rawDB, err := sql.Open("sqlite", sqliteDSN(inGoalDB, false))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rawDB.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);`); err != nil {
			t.Fatal(err)
		}
		if _, err := rawDB.Exec(migrations[0].sql); err != nil {
			t.Fatal(err)
		}
		now := nowUTC()
		if _, err := rawDB.Exec(`INSERT INTO schema_migrations VALUES (1, 'init_goals_waves_events', ?)`, now); err != nil {
			t.Fatal(err)
		}
		if _, err := rawDB.Exec(`INSERT INTO goals(id, objective, cwd, verify_cmd, deliverables_json, status, created_at, updated_at) VALUES ('g-in-work', 'test', ?, 'true', '[]', 'paused', ?, ?)`, goalWork, now, now); err != nil {
			t.Fatal(err)
		}
		rawDB.Close()
		if err := os.Chmod(inGoalDB, 0o600); err != nil {
			t.Fatal(err)
		}

		if _, err := OpenExisting(inGoalDB); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected OpenExisting to reject DB inside recorded goal.Cwd, got %v", err)
		}

		// Confirm schema_migrations was NOT bumped (zero writes / zero migrations occurred!).
		checkDB, err := sql.Open("sqlite", sqliteReadOnlyDSN(inGoalDB))
		if err != nil {
			t.Fatal(err)
		}
		defer checkDB.Close()
		var maxVer int
		if err := checkDB.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&maxVer); err != nil {
			t.Fatal(err)
		}
		if maxVer != 1 {
			t.Fatalf("OpenExisting migrated workspace-resident DB before rejecting it! schema version=%d, want 1", maxVer)
		}
	})
}

func TestR3Group3SessionStartFencingAndUnresolvedProcessOwnership(t *testing.T) {
	// 1. RecordSessionStart atomically checks active goal + current_wave + active wave row.
	t.Run("session_start_single_tx_fencing", func(t *testing.T) {
		s, err := Open(filepath.Join(t.TempDir(), "state", "ss_fence.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()

		g, err := s.CreateGoal(CreateGoalParams{Objective: "ss fence", Cwd: t.TempDir(), VerifyCmd: "true"})
		if err != nil {
			t.Fatal(err)
		}
		gen, _, err := s.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
		if err != nil {
			t.Fatal(err)
		}
		w1, err := s.StartWave(g.ID, gen)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.FinishWave(g.ID, w1.WaveNum, gen, WaveRotated, "wave_rotation", "NO_TOOL_CALL", "", false, 0.5); err != nil {
			t.Fatal(err)
		}
		w2, err := s.StartWave(g.ID, gen)
		if err != nil {
			t.Fatal(err)
		}

		// Stale wave 1 in the SAME generation MUST fail with ErrStaleGeneration and write neither conv_id nor event!
		if err := s.RecordSessionStart(g.ID, w1.WaveNum, gen, "stale-conv", "gemini-4-neon"); !errors.Is(err, ErrStaleGeneration) {
			t.Fatalf("expected ErrStaleGeneration for stale wave 1 RecordSessionStart, got %v", err)
		}
		w1After, _ := s.GetWave(g.ID, w1.WaveNum)
		if w1After.ConversationID != "" {
			t.Fatalf("stale RecordSessionStart wrote conversation_id=%q to rotated wave 1!", w1After.ConversationID)
		}
		events, _ := s.ListEvents(g.ID, 50)
		for _, ev := range events {
			if ev.EventType == "session_start" {
				t.Fatalf("stale RecordSessionStart appended session_start event: %+v", ev)
			}
		}

		// Active wave 2 succeeds and records both conversation_id and session_start event.
		if err := s.RecordSessionStart(g.ID, w2.WaveNum, gen, "conv-w2", "gemini-4-neon"); err != nil {
			t.Fatalf("active wave 2 RecordSessionStart failed: %v", err)
		}
		w2After, _ := s.GetWave(g.ID, w2.WaveNum)
		if w2After.ConversationID != "conv-w2" {
			t.Fatalf("expected conv-w2, got %q", w2After.ConversationID)
		}

		// After pausing goal, RecordSessionStart on wave 2 MUST fail fenced too!
		if _, err := s.PauseGoal(g.ID); err != nil {
			t.Fatal(err)
		}
		if err := s.RecordSessionStart(g.ID, w2.WaveNum, gen, "paused-conv", "gemini-4-neon"); !errors.Is(err, ErrStaleGeneration) {
			t.Fatalf("expected ErrStaleGeneration for paused goal RecordSessionStart, got %v", err)
		}
	})

	// 2. proc.go distinguishes confirmed ESRCH absence from ErrUnresolvedProcessOwnership, NEVER signals unverified groups,
	//    and RecoverOrphanedWaves refuses resume on uncertainty while retaining active wave metadata.
	t.Run("unresolved_ownership_refuses_signal_and_resume", func(t *testing.T) {
		s, err := Open(filepath.Join(t.TempDir(), "state", "proc_uncertain.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()

		g, err := s.CreateGoal(CreateGoalParams{Objective: "unresolved pgid", Cwd: t.TempDir(), VerifyCmd: "true"})
		if err != nil {
			t.Fatal(err)
		}
		gen, _, err := s.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
		if err != nil {
			t.Fatal(err)
		}
		w, err := s.StartWave(g.ID, gen)
		if err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command("sh", "-c", "sleep 30")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		pid := cmd.Process.Pid
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		defer func() {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			<-done
		}()
		realTicks := ProcessStartTicks(pid)
		if realTicks == "" {
			t.Fatalf("failed to read real start ticks for pid %d", pid)
		}

		// Case A: empty start_ticks on live group -> ErrUnresolvedProcessOwnership, NOT signaled!
		if sig, err := TerminateProcessGroup(pid, pid, "", 100*time.Millisecond); !errors.Is(err, ErrUnresolvedProcessOwnership) || sig {
			t.Fatalf("expected (false, ErrUnresolvedProcessOwnership) for missing ticks, got sig=%v err=%v", sig, err)
		}
		if !ProcessGroupAlive(pid) {
			t.Fatalf("unverified live group with empty ticks was signaled!")
		}

		// Case B: mismatched start_ticks on live group -> ErrUnresolvedProcessOwnership, NOT signaled!
		if sig, err := TerminateProcessGroup(pid, pid, "999999999999", 100*time.Millisecond); !errors.Is(err, ErrUnresolvedProcessOwnership) || sig {
			t.Fatalf("expected (false, ErrUnresolvedProcessOwnership) for mismatched ticks, got sig=%v err=%v", sig, err)
		}
		if !ProcessGroupAlive(pid) {
			t.Fatalf("unverified live group with mismatched ticks was signaled!")
		}

		// Case C: /proc unavailable -> ErrUnresolvedProcessOwnership, NOT signaled!
		origProc := procFSRoot
		procFSRoot = filepath.Join(t.TempDir(), "no-proc")
		if sig, err := TerminateProcessGroup(pid, pid, realTicks, 100*time.Millisecond); !errors.Is(err, ErrUnresolvedProcessOwnership) || sig {
			procFSRoot = origProc
			t.Fatalf("expected (false, ErrUnresolvedProcessOwnership) when /proc unavailable, got sig=%v err=%v", sig, err)
		}
		procFSRoot = origProc
		if !ProcessGroupAlive(pid) {
			t.Fatalf("live group was signaled when /proc was unreadable!")
		}

		// Case D: RecoverOrphanedWaves refuses resume when active wave records live group with wrong start_ticks,
		// leaving the process untouched and the wave still active with metadata intact.
		if err := s.SetWaveProcess(g.ID, w.WaveNum, gen, pid, pid, "999999999999"); err != nil {
			t.Fatal(err)
		}
		if rec, err := s.RecoverOrphanedWaves(g.ID); !errors.Is(err, ErrUnresolvedProcessOwnership) || rec != 0 {
			t.Fatalf("expected RecoverOrphanedWaves to fail with ErrUnresolvedProcessOwnership, got rec=%d err=%v", rec, err)
		}
		if !ProcessGroupAlive(pid) {
			t.Fatalf("RecoverOrphanedWaves signaled an unverified process group!")
		}
		wStill, _ := s.GetWave(g.ID, w.WaveNum)
		if wStill.Status != WaveActive || wStill.ChildPGID != pid {
			t.Fatalf("RecoverOrphanedWaves mutated wave despite unresolved ownership: %+v", wStill)
		}

		// Case E: Once group is truly absent (ESRCH), TerminateProcessGroup returns (false, nil) and recovery succeeds!
		_ = syscall.Kill(-pid, syscall.SIGKILL)
		for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(10 * time.Millisecond) {
			if !ProcessGroupAlive(pid) {
				break
			}
		}
		if sig, err := TerminateProcessGroup(pid, pid, "999999999999", 100*time.Millisecond); err != nil || sig {
			t.Fatalf("expected (false, nil) on confirmed ESRCH absence, got sig=%v err=%v", sig, err)
		}
		if rec, err := s.RecoverOrphanedWaves(g.ID); err != nil || rec != 1 {
			t.Fatalf("expected RecoverOrphanedWaves to succeed after confirmed ESRCH, got rec=%d err=%v", rec, err)
		}
	})
}

func TestR3Group6CommitWaveAndGoalCompleteChecksWallDeadlineInsideTx(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "state", "commit_wall_dl.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	g, err := s.CreateGoal(CreateGoalParams{
		Objective:     "inside-tx wall deadline check",
		Cwd:           t.TempDir(),
		VerifyCmd:     "true",
		WallBudgetSec: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	gen, _, err := s.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}
	w, err := s.StartWave(g.ID, gen)
	if err != nil {
		t.Fatal(err)
	}

	// Acquire exclusive SQLite write lock from a second connection and hold it past wallDeadline.
	locker, err := sql.Open("sqlite", sqliteDSN(dbPath, false))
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

	// 1. Even with context.Background() (so BEGIN IMMEDIATE waits until lock releases AFTER wallDeadline),
	//    the inside-tx wallDeadline check right after acquiring BEGIN IMMEDIATE MUST reject with ErrWallBudgetExceeded!
	wallDL := time.Now().Add(200 * time.Millisecond)
	go func() {
		time.Sleep(350 * time.Millisecond)
		_, _ = lockConn.ExecContext(context.Background(), "ROLLBACK")
		_ = lockConn.Close()
	}()

	err = s.CommitWaveAndGoalCompleteContext(context.Background(), g.ID, w.WaveNum, gen, "fp1", "NO_TOOL_CALL", 0.3, wallDL)
	if !errors.Is(err, ErrWallBudgetExceeded) {
		t.Fatalf("expected ErrWallBudgetExceeded inside BEGIN IMMEDIATE after writer delay, got %v", err)
	}

	gAfter, err := s.GetGoal(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gAfter.Status != StatusActive || gAfter.CompletedAt != "" {
		t.Fatalf("late commit mutated goal to %q (completed_at=%q)!", gAfter.Status, gAfter.CompletedAt)
	}
	wAfter, err := s.GetWave(g.ID, w.WaveNum)
	if err != nil {
		t.Fatal(err)
	}
	if wAfter.VerifyPassed || wAfter.Status != WaveActive {
		t.Fatalf("late commit mutated wave: %+v", wAfter)
	}
}

func snapshotDirState(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir %s: %v", dir, err)
	}
	snap := make(map[string]string, len(entries))
	for _, e := range entries {
		info, err := os.Lstat(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("lstat %s: %v", e.Name(), err)
		}
		snap[e.Name()] = fmt.Sprintf("%o:%d:%d", info.Mode(), info.Size(), info.ModTime().UnixNano())
	}
	return snap
}

func assertDirUnchanged(t *testing.T, dir string, before map[string]string) {
	t.Helper()
	after := snapshotDirState(t, dir)
	if len(before) != len(after) {
		t.Fatalf("directory %s contents changed!\nbefore=%v\nafter=%v", dir, before, after)
	}
	for k, v := range before {
		if after[k] != v {
			t.Fatalf("directory %s entry %q changed: before=%s after=%s", dir, k, v, after[k])
		}
	}
}

func TestR4Group1OpenExistingSideEffectFreeWALPreflight(t *testing.T) {
	// 1. Exact L2_VERDICT_R4 repro: private WAL database inside its own recorded workspace, cleanly closed
	//    (no -wal/-shm on disk). OpenExisting MUST reject with ErrInvalidPath AND leave the target directory
	//    100% unchanged (NO -wal and NO -shm created!).
	t.Run("rejects_private_wal_db_inside_workspace_without_creating_wal_or_shm", func(t *testing.T) {
		goalWork := t.TempDir()
		stateDir := filepath.Join(goalWork, "state")
		dbPath := filepath.Join(stateDir, "ledger.db")

		st, err := Open(dbPath)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if _, err := st.CreateGoal(CreateGoalParams{
			Objective: "wal preflight repro",
			Cwd:       goalWork,
			VerifyCmd: "true",
		}); err != nil {
			st.Close()
			t.Fatalf("CreateGoal: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		// Confirm DB header is WAL mode (bytes 18-19 == 2,2) and neither -wal nor -shm exists.
		hdr, err := os.ReadFile(dbPath)
		if err != nil || len(hdr) < 20 {
			t.Fatalf("read db header: len=%d err=%v", len(hdr), err)
		}
		if hdr[18] != 2 || hdr[19] != 2 {
			t.Fatalf("expected WAL journal header (2,2), got (%d,%d)", hdr[18], hdr[19])
		}
		if _, err := os.Lstat(dbPath + "-wal"); !os.IsNotExist(err) {
			t.Fatalf("expected no -wal after clean close, got err=%v", err)
		}
		if _, err := os.Lstat(dbPath + "-shm"); !os.IsNotExist(err) {
			t.Fatalf("expected no -shm after clean close, got err=%v", err)
		}

		before := snapshotDirState(t, stateDir)
		if _, err := OpenExisting(dbPath); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected OpenExisting to reject workspace-resident WAL DB with ErrInvalidPath, got %v", err)
		}
		assertDirUnchanged(t, stateDir, before)
	})

	// 2. WAL-aware preflight: a WAL DB whose workspace-resident goal exists ONLY in an uncheckpointed -wal
	//    file (with NO -shm file on disk) MUST STILL be rejected by OpenExisting AND must NOT create -shm
	//    or modify any file in the target directory!
	t.Run("wal_aware_preflight_sees_uncheckpointed_wal_without_creating_shm", func(t *testing.T) {
		goalWork := t.TempDir()
		otherWork := t.TempDir()

		// Build a live WAL DB where goal 1 (outside goalWork) is checkpointed into the main file,
		// while goal 2 (cwd == goalWork) lives strictly in the uncheckpointed -wal file!
		srcDir := filepath.Join(t.TempDir(), "src")
		srcDB := filepath.Join(srcDir, "ledger.db")
		st, err := Open(srcDB)
		if err != nil {
			t.Fatalf("Open src: %v", err)
		}
		if _, err := st.CreateGoal(CreateGoalParams{
			Objective: "outside goal",
			Cwd:       otherWork,
			VerifyCmd: "true",
		}); err != nil {
			st.Close()
			t.Fatalf("CreateGoal outside: %v", err)
		}
		if _, err := st.DB().Exec(`PRAGMA wal_checkpoint(TRUNCATE);`); err != nil {
			st.Close()
			t.Fatalf("checkpoint: %v", err)
		}
		if _, err := st.DB().Exec(`PRAGMA wal_autocheckpoint=0;`); err != nil {
			st.Close()
			t.Fatalf("disable autocheckpoint: %v", err)
		}
		if _, err := st.CreateGoal(CreateGoalParams{
			Objective: "uncheckpointed workspace-resident goal",
			Cwd:       goalWork,
			VerifyCmd: "true",
		}); err != nil {
			st.Close()
			t.Fatalf("CreateGoal inside: %v", err)
		}

		// Copy ONLY main DB + non-empty -wal (NO -shm!) into goalWork/state while src is still open.
		targetDir := filepath.Join(goalWork, "state")
		if err := CreateMissingDirs0700(targetDir); err != nil {
			st.Close()
			t.Fatal(err)
		}
		targetDB := filepath.Join(targetDir, "uncheckpointed.db")
		if err := copyRegularNoFollow(srcDB, targetDB); err != nil {
			st.Close()
			t.Fatalf("copy main db: %v", err)
		}
		if err := copyRegularNoFollow(srcDB+"-wal", targetDB+"-wal"); err != nil {
			st.Close()
			t.Fatalf("copy -wal: %v", err)
		}
		st.Close()

		walInfo, err := os.Lstat(targetDB + "-wal")
		if err != nil || walInfo.Size() == 0 {
			t.Fatalf("expected non-empty copied -wal, got info=%v err=%v", walInfo, err)
		}
		if _, err := os.Lstat(targetDB + "-shm"); !os.IsNotExist(err) {
			t.Fatalf("expected no -shm before OpenExisting, got err=%v", err)
		}

		before := snapshotDirState(t, targetDir)
		if _, err := OpenExisting(targetDB); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected WAL-aware OpenExisting to reject uncheckpointed workspace-resident goal, got %v", err)
		}
		assertDirUnchanged(t, targetDir, before)
	})

	// 3. Valid WAL DB outside workspace with active writer in the same process still opens cleanly
	//    without dropping transaction locks.
	t.Run("valid_external_wal_db_opens_alongside_active_writer", func(t *testing.T) {
		workDir := t.TempDir()
		dbPath := filepath.Join(t.TempDir(), "state", "ext.db")
		st1, err := Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer st1.Close()
		g, err := st1.CreateGoal(CreateGoalParams{
			Objective: "external valid wal",
			Cwd:       workDir,
			VerifyCmd: "true",
		})
		if err != nil {
			t.Fatal(err)
		}

		st2, err := OpenExisting(dbPath)
		if err != nil {
			t.Fatalf("OpenExisting on valid external active WAL DB failed: %v", err)
		}
		defer st2.Close()
		got, err := st2.GetGoal(g.ID)
		if err != nil || got.ID != g.ID {
			t.Fatalf("expected goal %s from OpenExisting, got %+v err=%v", g.ID, got, err)
		}
	})
}

func TestR4Group3LeaderlessProcessGroupNeverSignaled(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state", "leaderless.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	g, err := s.CreateGoal(CreateGoalParams{Objective: "leaderless pgid", Cwd: t.TempDir(), VerifyCmd: "true"})
	if err != nil {
		t.Fatal(err)
	}
	gen, _, err := s.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}
	w, err := s.StartWave(g.ID, gen)
	if err != nil {
		t.Fatal(err)
	}

	// Exact L2_VERDICT_R4 repro: spawn a process group where the leader starts a child in the
	// same PGID and then exits immediately, leaving a live leaderless process group!
	descPIDFile := filepath.Join(t.TempDir(), "desc.pid")
	cmd := exec.Command("sh", "-c", fmt.Sprintf(`sh -c 'echo $$ > "$1"; exec sleep 30' _ %q </dev/null >/dev/null 2>&1 & exit 0`, descPIDFile))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	leaderPID := cmd.Process.Pid
	realLeaderTicks := ProcessStartTicks(leaderPID)
	// Wait for the leader to exit and be reaped while the descendant remains alive in -leaderPID!
	if err := cmd.Wait(); err != nil {
		t.Fatalf("leader wait: %v", err)
	}
	defer func() { _ = syscall.Kill(-leaderPID, syscall.SIGKILL) }()

	var descPID int
	for dl := time.Now().Add(3 * time.Second); time.Now().Before(dl); time.Sleep(15 * time.Millisecond) {
		if b, err := os.ReadFile(descPIDFile); err == nil {
			if _, err := fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &descPID); err == nil && descPID > 1 {
				break
			}
		}
	}
	if descPID <= 1 || descPID == leaderPID {
		t.Fatalf("expected distinct descendant pid != leader %d, got %d", leaderPID, descPID)
	}
	if _, statErr := readProcStatErr(leaderPID); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected leader %d to be gone from /proc, got statErr=%v", leaderPID, statErr)
	}
	if !ProcessGroupAlive(leaderPID) {
		t.Fatalf("expected leaderless process group %d to be alive", leaderPID)
	}

	// 1. InspectProcessGroup with intentionally wrong leader start tick "1" MUST fail closed!
	alive, owned, err := InspectProcessGroup(leaderPID, leaderPID, "1")
	if !alive || owned || !errors.Is(err, ErrUnresolvedProcessOwnership) {
		t.Fatalf("expected (true, false, ErrUnresolvedProcessOwnership) for leaderless PGID with wrong tick '1', got alive=%v owned=%v err=%v", alive, owned, err)
	}

	// 2. Even with the original leader's start ticks, once leader is gone and member cannot be
	//    independently verified against a recycled leaderless PGID, InspectProcessGroup MUST fail closed!
	if realLeaderTicks != "" {
		alive2, owned2, err2 := InspectProcessGroup(leaderPID, leaderPID, realLeaderTicks)
		if !alive2 || owned2 || !errors.Is(err2, ErrUnresolvedProcessOwnership) {
			t.Fatalf("expected (true, false, ErrUnresolvedProcessOwnership) for leaderless PGID, got alive=%v owned=%v err=%v", alive2, owned2, err2)
		}
	}

	// 3. TerminateProcessGroup MUST NOT signal the leaderless group!
	sig, termErr := TerminateProcessGroup(leaderPID, leaderPID, "1", 100*time.Millisecond)
	if sig || !errors.Is(termErr, ErrUnresolvedProcessOwnership) {
		t.Fatalf("expected (false, ErrUnresolvedProcessOwnership) from TerminateProcessGroup, got sig=%v err=%v", sig, termErr)
	}
	if err := syscall.Kill(descPID, 0); err != nil {
		t.Fatalf("leaderless descendant %d was signaled unexpectedly! kill 0 err=%v", descPID, err)
	}

	// 4. RecoverOrphanedWaves refuses to recover while leaderless PGID is unresolved, keeping descendant alive!
	if err := s.SetWaveProcess(g.ID, w.WaveNum, gen, leaderPID, leaderPID, "1"); err != nil {
		t.Fatal(err)
	}
	if rec, rErr := s.RecoverOrphanedWaves(g.ID); rec != 0 || !errors.Is(rErr, ErrUnresolvedProcessOwnership) {
		t.Fatalf("expected RecoverOrphanedWaves to fail closed with ErrUnresolvedProcessOwnership, got rec=%d err=%v", rec, rErr)
	}
	if err := syscall.Kill(descPID, 0); err != nil {
		t.Fatalf("RecoverOrphanedWaves signaled unverified leaderless descendant %d! err=%v", descPID, err)
	}

	// 5. Once cleaned up (ESRCH), InspectProcessGroup returns (false, false, nil).
	_ = syscall.Kill(-leaderPID, syscall.SIGKILL)
	for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(15 * time.Millisecond) {
		if !ProcessGroupAlive(leaderPID) {
			break
		}
	}
	alive3, owned3, err3 := InspectProcessGroup(leaderPID, leaderPID, "1")
	if alive3 || owned3 || err3 != nil {
		t.Fatalf("expected (false, false, nil) after confirmed ESRCH, got alive=%v owned=%v err=%v", alive3, owned3, err3)
	}
}

func TestR4Group3And5PerExecutionVerifySlotIsolationAndReclaim(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "state", "verify_slots.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	g, err := s.CreateGoal(CreateGoalParams{Objective: "verify slot isolation", Cwd: t.TempDir(), VerifyCmd: "true"})
	if err != nil {
		t.Fatal(err)
	}
	gen, _, err := s.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}
	w, err := s.StartWave(g.ID, gen)
	if err != nil {
		t.Fatal(err)
	}

	spawnSleepGroup := func() (int, string, func()) {
		t.Helper()
		cmd := exec.Command("sh", "-c", "exec sleep 30")
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		pid := cmd.Process.Pid
		ticks := ProcessStartTicks(pid)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		cleanup := func() {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
			<-done
		}
		return pid, ticks, cleanup
	}

	// Dummy owner A (will die) and dummy owner B (stays alive).
	ownerACmd := exec.Command("sh", "-c", "exec sleep 30")
	if err := ownerACmd.Start(); err != nil {
		t.Fatal(err)
	}
	ownerAPID := ownerACmd.Process.Pid
	ownerATicks := ProcessStartTicks(ownerAPID)
	ownerBCmd := exec.Command("sh", "-c", "exec sleep 30")
	if err := ownerBCmd.Start(); err != nil {
		_ = ownerACmd.Process.Kill()
		_ = ownerACmd.Wait()
		t.Fatal(err)
	}
	ownerBPID := ownerBCmd.Process.Pid
	ownerBTicks := ProcessStartTicks(ownerBPID)
	defer func() {
		_ = ownerBCmd.Process.Kill()
		_ = ownerBCmd.Wait()
	}()

	// Spawn 3 distinct live verifier process groups: VA (exec 1), VB (exec 2), VO (outer wave verifier).
	vaPID, vaTicks, cleanupVA := spawnSleepGroup()
	defer cleanupVA()
	vbPID, vbTicks, cleanupVB := spawnSleepGroup()
	defer cleanupVB()
	voPID, voTicks, cleanupVO := spawnSleepGroup()
	defer cleanupVO()

	// Execution A reserves exec=1 and registers VA.
	dl := time.Now().Add(30 * time.Second)
	if resv, err := s.ReserveStopExecution(context.Background(), g.ID, w.WaveNum, gen, 1, ownerAPID, ownerATicks, dl); err != nil || !resv.Reserved {
		t.Fatalf("reserve A: resv=%+v err=%v", resv, err)
	}
	if err := s.SetStopExecutionVerifyProcessContext(context.Background(), g.ID, w.WaveNum, gen, 1, ownerAPID, ownerATicks, vaPID, vaPID, vaTicks); err != nil {
		t.Fatalf("register VA: %v", err)
	}

	// Execution B reserves exec=2 and registers VB. Outer supervisor registers VO on waves.
	if resv, err := s.ReserveStopExecution(context.Background(), g.ID, w.WaveNum, gen, 2, ownerBPID, ownerBTicks, dl); err != nil || !resv.Reserved {
		t.Fatalf("reserve B: resv=%+v err=%v", resv, err)
	}
	if err := s.SetStopExecutionVerifyProcessContext(context.Background(), g.ID, w.WaveNum, gen, 2, ownerBPID, ownerBTicks, vbPID, vbPID, vbTicks); err != nil {
		t.Fatalf("register VB: %v", err)
	}
	if err := s.SetWaveVerifyProcess(g.ID, w.WaveNum, gen, voPID, voPID, voTicks); err != nil {
		t.Fatalf("register VO: %v", err)
	}

	// Overwriting VO with a different verifier MUST be rejected with ErrVerifySlotOccupied!
	if err := s.SetWaveVerifyProcess(g.ID, w.WaveNum, gen, vbPID, vbPID, vbTicks); !errors.Is(err, ErrVerifySlotOccupied) {
		t.Fatalf("expected ErrVerifySlotOccupied when overwriting active wave verify slot, got %v", err)
	}
	// Clearing VO with wrong identity MUST fail and leave VO intact!
	if err := s.ClearWaveVerifyProcess(g.ID, w.WaveNum, gen, vbPID, vbPID, vbTicks); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("expected ErrStaleGeneration when clearing wave verify slot with wrong identity, got %v", err)
	}
	// Clearing B's Stop verify slot with A's owner or VA's identity MUST fail and leave VB intact!
	if err := s.ClearStopExecutionVerifyProcessContext(context.Background(), g.ID, w.WaveNum, gen, 2, ownerAPID, ownerATicks, vbPID, vbPID, vbTicks); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("expected ErrStaleGeneration when clearing exec 2 with wrong owner, got %v", err)
	}
	if err := s.ClearStopExecutionVerifyProcessContext(context.Background(), g.ID, w.WaveNum, gen, 2, ownerBPID, ownerBTicks, vaPID, vaPID, vaTicks); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("expected ErrStaleGeneration when clearing exec 2 with wrong verify identity, got %v", err)
	}

	// Owner A dies; a new caller reclaims exec=1.
	// Reclaiming A MUST terminate ONLY VA and MUST NOT kill or clear live VB (exec=2) or VO (outer wave)!
	_ = ownerACmd.Process.Kill()
	_ = ownerACmd.Wait()

	reclaimResv, err := s.ReserveStopExecution(context.Background(), g.ID, w.WaveNum, gen, 1, os.Getpid(), ProcessStartTicks(os.Getpid()), dl)
	if err != nil || !reclaimResv.Reserved {
		t.Fatalf("reclaim A failed: resv=%+v err=%v", reclaimResv, err)
	}
	if ProcessGroupAlive(vaPID) {
		t.Fatalf("expected dead owner A's orphaned verifier VA (%d) to be terminated on reclaim", vaPID)
	}
	if !ProcessGroupAlive(vbPID) {
		t.Fatalf("REGRESSION: reclaiming dead execution A killed live execution B's verifier VB (%d)!", vbPID)
	}
	if !ProcessGroupAlive(voPID) {
		t.Fatalf("REGRESSION: reclaiming dead execution A killed live outer wave verifier VO (%d)!", voPID)
	}

	// Verify B's and VO's metadata remain completely intact in SQLite!
	recB, foundB, err := s.GetStopExecution(context.Background(), g.ID, w.WaveNum, gen, 2)
	if err != nil || !foundB || recB.VerifyPID != vbPID || recB.VerifyPGID != vbPID || recB.VerifyStartTicks != vbTicks {
		t.Fatalf("execution B verify slot was clobbered! found=%v rec=%+v err=%v", foundB, recB, err)
	}
	wCur, err := s.GetWave(g.ID, w.WaveNum)
	if err != nil || wCur.VerifyPID != voPID || wCur.VerifyPGID != voPID || wCur.VerifyStartTicks != voTicks {
		t.Fatalf("outer wave verify slot was clobbered! wave=%+v err=%v", wCur, err)
	}

	// RecoverOrphanedWaves MUST cleanly terminate BOTH remaining live verifiers (VB in stop_executions AND VO in waves)!
	recovered, err := s.RecoverOrphanedWaves(g.ID)
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverOrphanedWaves: recovered=%d err=%v", recovered, err)
	}
	if ProcessGroupAlive(vbPID) {
		t.Fatalf("expected RecoverOrphanedWaves to terminate stop_executions verifier VB (%d)", vbPID)
	}
	if ProcessGroupAlive(voPID) {
		t.Fatalf("expected RecoverOrphanedWaves to terminate outer wave verifier VO (%d)", voPID)
	}
	recBAfter, _, _ := s.GetStopExecution(context.Background(), g.ID, w.WaveNum, gen, 2)
	if recBAfter.VerifyPGID != 0 || recBAfter.VerifyPID != 0 {
		t.Fatalf("expected RecoverOrphanedWaves to clear stop_executions verify metadata, got %+v", recBAfter)
	}
}

func TestR5Group1SnapshotPreflightFailClosedOnRetryExhaustion(t *testing.T) {
	// Helper that creates a v1 workspace-resident WAL ledger where Goal 1 (outside workspace) is
	// checkpointed into main.db while Goal 2 (inside goalWork) exists ONLY in the uncheckpointed -wal.
	setupUncheckpointedWorkspaceWAL := func(t *testing.T, name string) (goalWork, otherWork, stateDir, dbPath string, rawDB *sql.DB) {
		t.Helper()
		goalWork = t.TempDir()
		otherWork = t.TempDir()
		stateDir = filepath.Join(goalWork, "state")
		if err := CreateMissingDirs0700(stateDir); err != nil {
			t.Fatalf("create stateDir: %v", err)
		}
		dbPath = filepath.Join(stateDir, name)
		f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatalf("create db file: %v", err)
		}
		_ = f.Close()

		rawDB, err = sql.Open("sqlite", sqliteDSN(dbPath, false))
		if err != nil {
			t.Fatalf("open raw sqlite: %v", err)
		}
		rawDB.SetMaxOpenConns(1)
		rawDB.SetMaxIdleConns(1)
		setupSQL := []string{
			`PRAGMA journal_mode=WAL;`,
			`PRAGMA wal_autocheckpoint=0;`,
			`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL);`,
			`INSERT INTO schema_migrations(version, applied_at) VALUES (1, '2026-01-01T00:00:00Z');`,
			`CREATE TABLE goals (id TEXT PRIMARY KEY, cwd TEXT NOT NULL);`,
		}
		for _, q := range setupSQL {
			if _, err := rawDB.Exec(q); err != nil {
				rawDB.Close()
				t.Fatalf("setup sql %q: %v", q, err)
			}
		}
		if _, err := rawDB.Exec(`INSERT INTO goals(id, cwd) VALUES ('g-outside', ?)`, otherWork); err != nil {
			rawDB.Close()
			t.Fatalf("insert outside goal: %v", err)
		}
		if _, err := rawDB.Exec(`PRAGMA wal_checkpoint(TRUNCATE);`); err != nil {
			rawDB.Close()
			t.Fatalf("checkpoint outside goal: %v", err)
		}
		// Tighten sidecars created by raw sql.Open so ValidateDBPath accepts the DB itself.
		tightenSidecarMode0600(dbPath + "-wal")
		tightenSidecarMode0600(dbPath + "-shm")

		// Insert workspace-resident goal strictly into the uncheckpointed -wal!
		if _, err := rawDB.Exec(`INSERT INTO goals(id, cwd) VALUES ('g-workspace', ?)`, goalWork); err != nil {
			rawDB.Close()
			t.Fatalf("insert workspace goal: %v", err)
		}
		walInfo, err := os.Lstat(dbPath + "-wal")
		if err != nil || walInfo.Size() == 0 {
			rawDB.Close()
			t.Fatalf("expected non-empty uncheckpointed -wal, got info=%v err=%v", walInfo, err)
		}
		// Confirm immutable main.db alone does NOT contain g-workspace (it lives only in -wal).
		if err := inspectSQLiteWorkspacesDSN(sqliteReadOnlyDSN(dbPath), dbPath, "", true); err != nil {
			rawDB.Close()
			t.Fatalf("expected main.db before checkpoint to omit g-workspace, got err=%v", err)
		}
		return goalWork, otherWork, stateDir, dbPath, rawDB
	}

	// 1. Exact L2_VERDICT_R5 P1 repro:
	//    Attempts 1..4 mutate -wal between main copy and WAL copy (exhausting retries while keeping
	//    g-workspace exclusively in -wal). On Attempt 5 (final attempt), PRAGMA wal_checkpoint(TRUNCATE)
	//    runs RIGHT AFTER main.db is copied (without g-workspace) and BEFORE -wal is copied (truncated to 0).
	//    Previously attempt 5 skipped the change check, read the stale/torn snapshot, authorized the
	//    workspace-resident ledger, and migrated schema_migrations past v1!
	//    Now attempt 5 MUST fail closed with ErrStorageIO and MUST NOT migrate or authorize the DB!
	t.Run("checkpoint_truncates_wal_through_retry_exhaustion_fails_closed_without_migrating", func(t *testing.T) {
		_, otherWork, stateDir, dbPath, rawDB := setupUncheckpointedWorkspaceWAL(t, "torn_truncate.db")
		defer rawDB.Close()

		var hookCalls int
		origHook := preflightAfterMainCopyHook
		preflightAfterMainCopyHook = func(attempt int, absDB string) {
			if absDB != dbPath {
				return
			}
			hookCalls++
			if attempt+1 < preflightSnapshotMaxAttempts {
				// Mutate WAL on attempts 0..3 so all retries are consumed while g-workspace stays uncheckpointed.
				if _, err := rawDB.Exec(`INSERT INTO goals(id, cwd) VALUES (?, ?)`, fmt.Sprintf("g-churn-%d", attempt), otherWork); err != nil {
					t.Errorf("attempt %d churn insert failed: %v", attempt, err)
				}
				return
			}
			// Final attempt (attempt 4 / 5th attempt): checkpoint & truncate WAL right after main.db copy!
			if _, err := rawDB.Exec(`PRAGMA wal_checkpoint(TRUNCATE);`); err != nil {
				t.Errorf("attempt %d checkpoint truncate failed: %v", attempt, err)
			}
		}
		defer func() { preflightAfterMainCopyHook = origHook }()

		st, err := OpenExisting(dbPath)
		if st != nil {
			_ = st.Close()
			t.Fatalf("P1 REGRESSION: OpenExisting authorized workspace-resident DB on torn 5th-attempt checkpoint!")
		}
		if hookCalls != preflightSnapshotMaxAttempts {
			t.Fatalf("expected all %d snapshot attempts to run, got %d", preflightSnapshotMaxAttempts, hookCalls)
		}
		if !errors.Is(err, ErrStorageIO) || errors.Is(err, ErrInvalidPath) || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected fail-closed ErrStorageIO (not ErrInvalidPath/ErrNotExist), got %v", err)
		}

		// Confirm schema_migrations was NEVER mutated/migrated past version 1!
		var maxVer int
		if qErr := rawDB.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&maxVer); qErr != nil {
			t.Fatalf("query schema_migrations: %v", qErr)
		}
		if maxVer != 1 {
			t.Fatalf("P1 REGRESSION: OpenExisting migrated workspace-resident DB to schema version %d (want 1)!", maxVer)
		}

		// Once quiescent (no hook), OpenExisting MUST reject the now-checkpointed workspace-resident DB
		// with ErrInvalidPath, and after clean close leaves target directory 100% unchanged!
		preflightAfterMainCopyHook = nil
		if err := rawDB.Close(); err != nil {
			t.Fatalf("close rawDB: %v", err)
		}
		before := snapshotDirState(t, stateDir)
		if _, err := OpenExisting(dbPath); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected idle workspace-resident DB to be rejected with ErrInvalidPath, got %v", err)
		}
		assertDirUnchanged(t, stateDir, before)
	})

	// 2. Same-size WAL restart checkpoint (PRAGMA wal_checkpoint(RESTART) + overwrite) on the final attempt
	//    keeps main.db and -wal sizes identical; even when filesystem stat metadata appears unchanged
	//    (simulating a coarse kernel mtime/ctime tick), content-digest verification MUST still detect
	//    the torn snapshot and fail closed with ErrStorageIO without authorizing or migrating!
	t.Run("same_size_wal_restart_checkpoint_through_retry_exhaustion_fails_closed", func(t *testing.T) {
		_, otherWork, _, dbPath, rawDB := setupUncheckpointedWorkspaceWAL(t, "torn_restart.db")
		defer rawDB.Close()

		walSrc := dbPath + "-wal"
		var (
			hookCalls       int
			attempt4DBInfo  os.FileInfo
			attempt4WALInfo os.FileInfo
			freezeAfterStat bool
		)
		origLstat := preflightLstat
		preflightLstat = func(name string) (os.FileInfo, error) {
			if freezeAfterStat {
				if name == dbPath && attempt4DBInfo != nil {
					return attempt4DBInfo, nil
				}
				if name == walSrc && attempt4WALInfo != nil {
					return attempt4WALInfo, nil
				}
			}
			info, err := os.Lstat(name)
			if err == nil && hookCalls == preflightSnapshotMaxAttempts-1 {
				if name == dbPath {
					attempt4DBInfo = info
				} else if name == walSrc {
					attempt4WALInfo = info
				}
			}
			return info, err
		}
		origHook := preflightAfterMainCopyHook
		preflightAfterMainCopyHook = func(attempt int, absDB string) {
			if absDB != dbPath {
				return
			}
			hookCalls++
			if attempt+1 < preflightSnapshotMaxAttempts {
				if _, err := rawDB.Exec(`INSERT INTO goals(id, cwd) VALUES (?, ?)`, fmt.Sprintf("g-churn-%d", attempt), otherWork); err != nil {
					t.Errorf("attempt %d churn insert failed: %v", attempt, err)
				}
				return
			}
			// Final attempt: RESTART checkpoint keeps -wal allocated (non-truncated) while moving
			// g-workspace into main.db and resetting the WAL salt on next write!
			beforeDB, err1 := os.Lstat(dbPath)
			beforeWAL, err2 := os.Lstat(walSrc)
			if err1 != nil || err2 != nil {
				t.Errorf("pre-restart stat failed: err1=%v err2=%v", err1, err2)
				return
			}
			if _, err := rawDB.Exec(`PRAGMA wal_checkpoint(RESTART);`); err != nil {
				t.Errorf("attempt %d wal_checkpoint(RESTART) failed: %v", attempt, err)
			}
			if _, err := rawDB.Exec(`UPDATE goals SET cwd = ? WHERE id = 'g-outside'`, filepath.Join(otherWork, "restarted")); err != nil {
				t.Errorf("attempt %d post-restart write failed: %v", attempt, err)
			}
			afterDB, err3 := os.Lstat(dbPath)
			afterWAL, err4 := os.Lstat(walSrc)
			if err3 != nil || err4 != nil {
				t.Errorf("post-restart stat failed: err3=%v err4=%v", err3, err4)
				return
			}
			if beforeWAL.Size() != afterWAL.Size() {
				t.Errorf("expected RESTART checkpoint to keep -wal size unchanged (before=%d after=%d)", beforeWAL.Size(), afterWAL.Size())
			}
			_ = beforeDB
			_ = afterDB
			// Freeze dbAfter/walAfter lstat metadata to attempt4DBInfo/attempt4WALInfo so statChanged
			// returns false, proving SHA-256 content-digest verification alone catches the torn snapshot!
			freezeAfterStat = true
		}
		defer func() {
			preflightAfterMainCopyHook = origHook
			preflightLstat = origLstat
		}()

		st, err := OpenExisting(dbPath)
		if st != nil {
			_ = st.Close()
			t.Fatalf("P1 REGRESSION: OpenExisting authorized workspace-resident DB on same-size RESTART checkpoint!")
		}
		if hookCalls != preflightSnapshotMaxAttempts {
			t.Fatalf("expected %d attempts, got %d (err=%v)", preflightSnapshotMaxAttempts, hookCalls, err)
		}
		if !errors.Is(err, ErrStorageIO) || errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected fail-closed ErrStorageIO on RESTART retry exhaustion, got %v", err)
		}
		var maxVer int
		if qErr := rawDB.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&maxVer); qErr != nil || maxVer != 1 {
			t.Fatalf("expected unmigrated schema version 1, got ver=%d err=%v", maxVer, qErr)
		}
	})

	// 3. WAL disappears mid-copy through retry exhaustion: MUST return ErrStorageIO and MUST NOT
	//    wrap os.ErrNotExist (so hooks never misclassify snapshot instability as silent auth rejection).
	t.Run("wal_vanishes_mid_copy_through_retry_exhaustion_returns_storage_io_not_enoent", func(t *testing.T) {
		goalWork, _, stateDir, dbPath, rawDB := setupUncheckpointedWorkspaceWAL(t, "vanish_wal.db")
		// Copy main.db + -wal into an isolated quiescent copy so we can safely remove/restore -wal per attempt.
		isoDir := filepath.Join(goalWork, "iso")
		if err := CreateMissingDirs0700(isoDir); err != nil {
			rawDB.Close()
			t.Fatal(err)
		}
		isoDB := filepath.Join(isoDir, "vanish.db")
		if err := copyRegularNoFollow(dbPath, isoDB); err != nil {
			rawDB.Close()
			t.Fatal(err)
		}
		walBytes, err := os.ReadFile(dbPath + "-wal")
		if err != nil {
			rawDB.Close()
			t.Fatal(err)
		}
		rawDB.Close()
		_ = stateDir

		isoWAL := isoDB + "-wal"
		if err := os.WriteFile(isoWAL, walBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		var hookCalls int
		origHook := preflightAfterMainCopyHook
		origLstat := preflightLstat
		preflightLstat = func(name string) (os.FileInfo, error) {
			// Restore isoWAL before each attempt's walBefore check if it was removed on the previous attempt.
			if name == isoWAL {
				if _, err := os.Lstat(isoWAL); os.IsNotExist(err) {
					_ = os.WriteFile(isoWAL, walBytes, 0o600)
				}
			}
			return os.Lstat(name)
		}
		preflightAfterMainCopyHook = func(attempt int, absDB string) {
			if absDB == isoDB {
				hookCalls++
				_ = os.Remove(isoWAL)
			}
		}
		defer func() {
			preflightAfterMainCopyHook = origHook
			preflightLstat = origLstat
		}()

		err = InspectExistingDBWorkspacesReadOnly(isoDB, "")
		if hookCalls != preflightSnapshotMaxAttempts {
			t.Fatalf("expected %d attempts, got %d", preflightSnapshotMaxAttempts, hookCalls)
		}
		if !errors.Is(err, ErrStorageIO) {
			t.Fatalf("expected ErrStorageIO when WAL vanishes across all retries, got %v", err)
		}
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrInvalidPath) {
			t.Fatalf("transient WAL-vanish ErrStorageIO MUST NOT match os.ErrNotExist or ErrInvalidPath: %v", err)
		}
	})

	// 4. Real concurrent active writer & checkpoint stress (NO hooks!):
	//    - Workspace-resident DB under active continuous commits + TRUNCATE/RESTART checkpoints MUST
	//      NEVER be authorized by OpenExisting (every call returns ErrInvalidPath or ErrStorageIO).
	//    - External DB with an actively writing & checkpointing goroutine opens cleanly during burst
	//      pauses without corrupting locks or racing under -race.
	t.Run("real_active_concurrent_writer_and_checkpoints_stress", func(t *testing.T) {
		// Part A: workspace-resident DB under continuous concurrent writes & checkpoints.
		wsWork := t.TempDir()
		otherWork := t.TempDir()
		wsDB := filepath.Join(wsWork, "state", "active_ws.db")
		stWS, err := Open(wsDB)
		if err != nil {
			t.Fatalf("Open wsDB: %v", err)
		}
		if _, err := stWS.CreateGoal(CreateGoalParams{
			Objective: "outside seed",
			Cwd:       otherWork,
			VerifyCmd: "true",
		}); err != nil {
			stWS.Close()
			t.Fatal(err)
		}
		if _, err := stWS.DB().Exec(`PRAGMA wal_checkpoint(TRUNCATE);`); err != nil {
			stWS.Close()
			t.Fatal(err)
		}
		if _, err := stWS.CreateGoal(CreateGoalParams{
			Objective: "workspace resident target",
			Cwd:       wsWork,
			VerifyCmd: "true",
		}); err != nil {
			stWS.Close()
			t.Fatal(err)
		}

		stopWS := make(chan struct{})
		var wsWrites atomic.Int64
		var wgWS sync.WaitGroup
		wgWS.Add(1)
		go func() {
			defer wgWS.Done()
			for i := 0; ; i++ {
				select {
				case <-stopWS:
					return
				default:
				}
				_, _ = stWS.CreateGoal(CreateGoalParams{
					Objective: fmt.Sprintf("ws churn %d", i),
					Cwd:       otherWork,
					VerifyCmd: "true",
				})
				if i%2 == 0 {
					_, _ = stWS.DB().Exec(`PRAGMA wal_checkpoint(TRUNCATE);`)
				} else {
					_, _ = stWS.DB().Exec(`PRAGMA wal_checkpoint(RESTART);`)
				}
				wsWrites.Add(1)
			}
		}()

		// Wait until background writer has performed active writes + checkpoints.
		for dl := time.Now().Add(2 * time.Second); wsWrites.Load() < 3 && time.Now().Before(dl); time.Sleep(5 * time.Millisecond) {
		}
		for i := 0; i < 20; i++ {
			opened, err := OpenExisting(wsDB)
			if opened != nil {
				_ = opened.Close()
				close(stopWS)
				wgWS.Wait()
				stWS.Close()
				t.Fatalf("iteration %d: OpenExisting authorized workspace-resident DB under active concurrent checkpoints!", i)
			}
			if !errors.Is(err, ErrInvalidPath) && !errors.Is(err, ErrStorageIO) {
				close(stopWS)
				wgWS.Wait()
				stWS.Close()
				t.Fatalf("iteration %d: expected ErrInvalidPath or ErrStorageIO, got %v", i, err)
			}
		}
		close(stopWS)
		wgWS.Wait()
		if err := stWS.Close(); err != nil {
			t.Fatalf("close stWS: %v", err)
		}

		// Part B: valid external DB with an ACTUALLY ACTIVE concurrent writer bursting writes + checkpoints.
		extWork := t.TempDir()
		extDB := filepath.Join(t.TempDir(), "state", "active_ext.db")
		stExt, err := Open(extDB)
		if err != nil {
			t.Fatalf("Open extDB: %v", err)
		}
		seedGoal, err := stExt.CreateGoal(CreateGoalParams{
			Objective: "external seed",
			Cwd:       extWork,
			VerifyCmd: "true",
		})
		if err != nil {
			stExt.Close()
			t.Fatal(err)
		}

		stopExt := make(chan struct{})
		var extWrites atomic.Int64
		var wgExt sync.WaitGroup
		wgExt.Add(1)
		go func() {
			defer wgExt.Done()
			for i := 0; ; i++ {
				select {
				case <-stopExt:
					return
				default:
				}
				if _, wErr := stExt.CreateGoal(CreateGoalParams{
					Objective: fmt.Sprintf("active external write %d", i),
					Cwd:       extWork,
					VerifyCmd: "true",
				}); wErr == nil {
					if i%3 == 0 {
						_, _ = stExt.DB().Exec(`PRAGMA wal_checkpoint(TRUNCATE);`)
					}
					extWrites.Add(1)
				}
				select {
				case <-stopExt:
					return
				case <-time.After(20 * time.Millisecond):
				}
			}
		}()

		for dl := time.Now().Add(2 * time.Second); extWrites.Load() < 2 && time.Now().Before(dl); time.Sleep(5 * time.Millisecond) {
		}
		successes := 0
		for i := 0; i < 12; i++ {
			st2, err := OpenExisting(extDB)
			if err != nil {
				if !errors.Is(err, ErrStorageIO) {
					close(stopExt)
					wgExt.Wait()
					stExt.Close()
					t.Fatalf("iteration %d: unexpected non-ErrStorageIO failure on valid external DB: %v", i, err)
				}
				continue
			}
			got, gErr := st2.GetGoal(seedGoal.ID)
			_ = st2.Close()
			if gErr != nil || got.ID != seedGoal.ID {
				close(stopExt)
				wgExt.Wait()
				stExt.Close()
				t.Fatalf("iteration %d: GetGoal after concurrent OpenExisting failed: got=%+v err=%v", i, got, gErr)
			}
			successes++
		}
		close(stopExt)
		wgExt.Wait()
		if err := stExt.Close(); err != nil {
			t.Fatalf("close stExt: %v", err)
		}
		if extWrites.Load() < 2 {
			t.Fatalf("expected active background writer to perform >= 2 commits, got %d", extWrites.Load())
		}
		if successes == 0 {
			t.Fatalf("expected at least one concurrent OpenExisting on valid external DB to succeed alongside active writer")
		}
	})
}

func TestR5Group5ImmutableReadPostLstatErrorsPropagateAsStorageIO(t *testing.T) {
	createCleanClosedDB := func(t *testing.T, name string) (stateDir, dbPath string) {
		t.Helper()
		workDir := t.TempDir()
		stateDir = filepath.Join(t.TempDir(), "state")
		dbPath = filepath.Join(stateDir, name)
		st, err := Open(dbPath)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if _, err := st.CreateGoal(CreateGoalParams{
			Objective: "clean closed db for immutable read recheck",
			Cwd:       workDir,
			VerifyCmd: "true",
		}); err != nil {
			st.Close()
			t.Fatalf("CreateGoal: %v", err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		// Ensure neither -wal nor -journal exists so InspectExistingDBWorkspacesReadOnly uses immutable=1.
		if _, err := os.Lstat(dbPath + "-wal"); !os.IsNotExist(err) {
			t.Fatalf("expected no -wal after clean close, got %v", err)
		}
		if _, err := os.Lstat(dbPath + "-journal"); !os.IsNotExist(err) {
			t.Fatalf("expected no -journal after clean close, got %v", err)
		}
		return stateDir, dbPath
	}

	// 1. Post-immutable-read Lstat(walSrc) returns EIO: MUST propagate as ErrStorageIO (NEVER return nil!).
	t.Run("post_immutable_read_wal_lstat_eio_propagates_as_storage_io", func(t *testing.T) {
		stateDir, dbPath := createCleanClosedDB(t, "post_wal_eio.db")
		walSrc := dbPath + "-wal"
		before := snapshotDirState(t, stateDir)

		var walCalls int
		origLstat := preflightLstat
		preflightLstat = func(name string) (os.FileInfo, error) {
			if name == walSrc {
				walCalls++
				if walCalls == 2 {
					return nil, &os.PathError{Op: "lstat", Path: name, Err: syscall.EIO}
				}
			}
			return os.Lstat(name)
		}
		defer func() { preflightLstat = origLstat }()

		st, err := OpenExisting(dbPath)
		if st != nil {
			_ = st.Close()
			t.Fatalf("Group 5 REGRESSION: OpenExisting returned success despite post-immutable-read WAL Lstat EIO!")
		}
		if walCalls != 2 {
			t.Fatalf("expected exactly 2 Lstat calls on %s (initial + post-read), got %d", walSrc, walCalls)
		}
		if !errors.Is(err, ErrStorageIO) || !errors.Is(err, syscall.EIO) || errors.Is(err, ErrInvalidPath) || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected ErrStorageIO wrapping EIO (not ErrInvalidPath/ErrNotExist), got %v", err)
		}
		assertDirUnchanged(t, stateDir, before)
	})

	// 2. Post-immutable-read Lstat(journalSrc) returns EIO: MUST propagate as ErrStorageIO (NEVER return nil!).
	t.Run("post_immutable_read_journal_lstat_eio_propagates_as_storage_io", func(t *testing.T) {
		stateDir, dbPath := createCleanClosedDB(t, "post_journal_eio.db")
		journalSrc := dbPath + "-journal"
		before := snapshotDirState(t, stateDir)

		var jCalls int
		origLstat := preflightLstat
		preflightLstat = func(name string) (os.FileInfo, error) {
			if name == journalSrc {
				jCalls++
				if jCalls == 2 {
					return nil, &os.PathError{Op: "lstat", Path: name, Err: syscall.EIO}
				}
			}
			return os.Lstat(name)
		}
		defer func() { preflightLstat = origLstat }()

		st, err := OpenExisting(dbPath)
		if st != nil {
			_ = st.Close()
			t.Fatalf("Group 5 REGRESSION: OpenExisting returned success despite post-immutable-read journal Lstat EIO!")
		}
		if jCalls != 2 {
			t.Fatalf("expected exactly 2 Lstat calls on %s (initial + post-read), got %d", journalSrc, jCalls)
		}
		if !errors.Is(err, ErrStorageIO) || !errors.Is(err, syscall.EIO) || errors.Is(err, ErrInvalidPath) || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected ErrStorageIO wrapping EIO (not ErrInvalidPath/ErrNotExist), got %v", err)
		}
		assertDirUnchanged(t, stateDir, before)
	})

	// 3. Post-immutable-read Lstat(absDB) returns EIO: MUST propagate as ErrStorageIO (NEVER return nil!).
	t.Run("post_immutable_read_main_db_lstat_eio_propagates_as_storage_io", func(t *testing.T) {
		stateDir, dbPath := createCleanClosedDB(t, "post_db_eio.db")
		before := snapshotDirState(t, stateDir)

		var dbCalls int
		origLstat := preflightLstat
		preflightLstat = func(name string) (os.FileInfo, error) {
			if name == dbPath {
				dbCalls++
				if dbCalls == 2 {
					return nil, &os.PathError{Op: "lstat", Path: name, Err: syscall.EIO}
				}
			}
			return os.Lstat(name)
		}
		defer func() { preflightLstat = origLstat }()

		st, err := OpenExisting(dbPath)
		if st != nil {
			_ = st.Close()
			t.Fatalf("OpenExisting returned success despite post-immutable-read main DB Lstat EIO!")
		}
		if dbCalls != 2 {
			t.Fatalf("expected 2 Lstat calls on %s, got %d", dbPath, dbCalls)
		}
		if !errors.Is(err, ErrStorageIO) || !errors.Is(err, syscall.EIO) || errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected ErrStorageIO wrapping EIO, got %v", err)
		}
		assertDirUnchanged(t, stateDir, before)
	})

	// 4. Real kernel EACCES on post-immutable-read sidecar Lstat (non-root): chmod stateDir 0000
	//    immediately before the post-read WAL Lstat so the real OS lstat(2) returns EACCES.
	t.Run("post_immutable_read_real_kernel_eacces_propagates_as_storage_io", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("chmod 0000 does not trigger EACCES for root")
		}
		stateDir, dbPath := createCleanClosedDB(t, "post_wal_eacces.db")
		walSrc := dbPath + "-wal"

		var walCalls int
		origLstat := preflightLstat
		preflightLstat = func(name string) (os.FileInfo, error) {
			if name == walSrc {
				walCalls++
				if walCalls == 2 {
					_ = os.Chmod(stateDir, 0o000)
				}
			}
			return os.Lstat(name)
		}
		defer func() {
			preflightLstat = origLstat
			_ = os.Chmod(stateDir, 0o700)
		}()

		st, err := OpenExisting(dbPath)
		_ = os.Chmod(stateDir, 0o700)
		if st != nil {
			_ = st.Close()
			t.Fatalf("OpenExisting returned success despite real kernel EACCES on post-read WAL Lstat!")
		}
		if !errors.Is(err, ErrStorageIO) || !errors.Is(err, syscall.EACCES) || errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected ErrStorageIO wrapping EACCES, got %v", err)
		}
	})

	// 5. Post-immutable-read sidecar replaced by symlink MUST be rejected with ErrInvalidPath.
	t.Run("post_immutable_read_wal_symlink_rejected_as_invalid_path", func(t *testing.T) {
		_, dbPath := createCleanClosedDB(t, "post_wal_symlink.db")
		walSrc := dbPath + "-wal"
		decoy := filepath.Join(t.TempDir(), "decoy.wal")
		if err := os.WriteFile(decoy, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}

		var walCalls int
		origLstat := preflightLstat
		preflightLstat = func(name string) (os.FileInfo, error) {
			if name == walSrc {
				walCalls++
				if walCalls == 2 {
					_ = os.Symlink(decoy, walSrc)
				}
			}
			return os.Lstat(name)
		}
		defer func() { preflightLstat = origLstat }()

		err := InspectExistingDBWorkspacesReadOnly(dbPath, "")
		if !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected ErrInvalidPath for symlink -wal appearing during immutable read, got %v", err)
		}
	})

	// 6. Snapshot inspect error retry re-check Lstat EIO MUST propagate as ErrStorageIO instead of being discarded.
	t.Run("snapshot_inspect_error_recheck_lstat_eio_propagates_as_storage_io", func(t *testing.T) {
		stateDir := filepath.Join(t.TempDir(), "state")
		if err := CreateMissingDirs0700(stateDir); err != nil {
			t.Fatal(err)
		}
		corruptDB := filepath.Join(stateDir, "corrupt.db")
		walSrc := corruptDB + "-wal"
		if err := os.WriteFile(corruptDB, []byte("not a valid sqlite database header at all!!"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(walSrc, []byte("non-empty-wal-bytes"), 0o600); err != nil {
			t.Fatal(err)
		}

		// Lstat sequence on walSrc inside InspectExistingDBWorkspacesReadOnly -> inspectExistingDBViaTempSnapshot:
		// 1: InspectExistingDBWorkspacesReadOnly initial check
		// 2: snapshot attempt 0 walBefore
		// 3: snapshot attempt 0 walAfter
		// 4: snapshot attempt 0 post-inspectErr re-check (walNow) -> inject EIO!
		var walCalls int
		origLstat := preflightLstat
		preflightLstat = func(name string) (os.FileInfo, error) {
			if name == walSrc {
				walCalls++
				if walCalls == 4 {
					return nil, &os.PathError{Op: "lstat", Path: name, Err: syscall.EIO}
				}
			}
			return os.Lstat(name)
		}
		defer func() { preflightLstat = origLstat }()

		err := InspectExistingDBWorkspacesReadOnly(corruptDB, "")
		if walCalls != 4 {
			t.Fatalf("expected 4 wal Lstat calls reaching post-inspectErr recheck, got %d (err=%v)", walCalls, err)
		}
		if !errors.Is(err, ErrStorageIO) || !errors.Is(err, syscall.EIO) {
			t.Fatalf("expected ErrStorageIO wrapping EIO from snapshot recheck, got %v", err)
		}
	})
}
