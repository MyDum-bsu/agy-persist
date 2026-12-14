package store

import (
	"os"
	"path/filepath"
	"strings"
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

	// Verify directory permissions 0700 and file permissions 0600.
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

	// Verify WAL mode and foreign_keys=ON.
	var journalMode string
	if err := s.DB().QueryRow("PRAGMA journal_mode;").Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("expected WAL journal_mode, got %q", journalMode)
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

func TestTokenAggregationAndCacheHitPct(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "ledger.db"))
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

	w1, err := s.StartWave(g.ID)
	if err != nil {
		t.Fatalf("StartWave 1: %v", err)
	}
	// Stream intermediate update then authoritative result update (must not double count).
	if err := s.UpdateWaveUsage(g.ID, w1.WaveNum, TokenUsage{
		InputTokens:     500,
		OutputTokens:    100,
		ThinkingTokens:  50,
		CacheReadTokens: 300,
		TotalTokens:     650,
	}, 1, 1.5); err != nil {
		t.Fatalf("UpdateWaveUsage 1a: %v", err)
	}
	if err := s.UpdateWaveUsage(g.ID, w1.WaveNum, TokenUsage{
		InputTokens:     1000,
		OutputTokens:    200,
		ThinkingTokens:  100,
		CacheReadTokens: 800,
		TotalTokens:     1300,
	}, 2, 3.0); err != nil {
		t.Fatalf("UpdateWaveUsage 1b: %v", err)
	}
	if err := s.FinishWave(g.ID, w1.WaveNum, WaveRotated, "wave_rotation", "NO_TOOL_CALL", "", false, 3.0); err != nil {
		t.Fatalf("FinishWave 1: %v", err)
	}

	w2, err := s.StartWave(g.ID)
	if err != nil {
		t.Fatalf("StartWave 2: %v", err)
	}
	if err := s.UpdateWaveUsage(g.ID, w2.WaveNum, TokenUsage{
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
	if got.CacheHitPct < 79.9 || got.CacheHitPct > 80.1 {
		t.Fatalf("expected ~80%% cache_hit_pct, got %.2f", got.CacheHitPct)
	}
}

func TestCrashRecoveryAndBlockedResumeResetsStreak(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "ledger.db"))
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

	// Simulate orphaned active wave (SIGKILL) and tripped blocked streak.
	w1, err := s.StartWave(g.ID)
	if err != nil {
		t.Fatalf("StartWave: %v", err)
	}
	for i := 1; i <= 3; i++ {
		streak, err := s.RecordVerifyFail(g.ID, w1.WaveNum, "fp1", "hashA", "fail tail", "exit 1", 1, true, true)
		if err != nil {
			t.Fatalf("RecordVerifyFail %d: %v", i, err)
		}
		if streak != i {
			t.Fatalf("expected streak %d, got %d", i, streak)
		}
	}
	if err := s.UpdateGoalStatus(g.ID, StatusBlocked); err != nil {
		t.Fatalf("UpdateGoalStatus blocked: %v", err)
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

	// Next wave starts cleanly at Wave 2.
	w2, err := s.StartWave(g.ID)
	if err != nil {
		t.Fatalf("StartWave 2: %v", err)
	}
	if w2.WaveNum != 2 {
		t.Fatalf("expected wave 2, got %d", w2.WaveNum)
	}
}

func TestPauseCancelAndTerminalGuards(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "ledger.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	g1, err := s.CreateGoal(CreateGoalParams{Objective: "g1", Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("CreateGoal g1: %v", err)
	}
	paused, err := s.PauseGoal(g1.ID)
	if err != nil || paused.Status != StatusPaused {
		t.Fatalf("PauseGoal: got %+v, err %v", paused, err)
	}
	canceled, err := s.CancelGoal(g1.ID)
	if err != nil || canceled.Status != StatusCanceled {
		t.Fatalf("CancelGoal: got %+v, err %v", canceled, err)
	}
	if _, _, err := s.PrepareResume(g1.ID, ResumeOverrides{}); err == nil {
		t.Fatalf("expected error resuming canceled goal")
	}

	g2, err := s.CreateGoal(CreateGoalParams{Objective: "g2", Cwd: t.TempDir()})
	if err != nil {
		t.Fatalf("CreateGoal g2: %v", err)
	}
	if err := s.RecordVerifyPass(g2.ID, 0, "fp", "outer_verify_pass"); err != nil {
		t.Fatalf("RecordVerifyPass: %v", err)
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
