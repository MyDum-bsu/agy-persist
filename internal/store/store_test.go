package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestLedger(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "state", "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func newTestRun(t *testing.T, wallBudget int) (*Store, *Goal) {
	t.Helper()
	s := newTestLedger(t)
	g, err := s.CreateGoal(CreateGoalParams{Cwd: t.TempDir(), Objective: "test run", VerifyCmd: "true", WallBudgetSec: wallBudget})
	if err != nil {
		t.Fatal(err)
	}
	gen, _, err := s.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.StartWave(g.ID, gen); err != nil {
		t.Fatal(err)
	}
	g, err = s.GetGoal(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	return s, g
}

func legacyFixture(t *testing.T, version int) (*sql.DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state", "legacy.db")
	if err := CreateMissingDirs0700(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
	f, err := OpenPrivateFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", sqliteDSN(path, false))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	if _, err = db.Exec(`PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
		CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY,name TEXT NOT NULL,applied_at TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	for _, m := range migrations[:version] {
		if _, err = db.Exec(m.sql); err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(`INSERT INTO schema_migrations VALUES(?,?,?)`, m.version, m.name, nowUTC()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec(`INSERT INTO goals(id,objective,cwd,verify_cmd,created_at,updated_at) VALUES('old','legacy',?,?,?,?)`, t.TempDir(), `printf '"hi"'`, nowUTC(), nowUTC()); err != nil {
		t.Fatal(err)
	}
	tightenSidecarMode0600(path + "-wal")
	tightenSidecarMode0600(path + "-shm")
	return db, path
}

func TestV6LegacyWALMigrationAndBackup(t *testing.T) {
	for version := 1; version <= 5; version++ {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			raw, path := legacyFixture(t, version)
			if version == 5 {
				if _, err := raw.Exec(`INSERT INTO events(goal_id,event_type,created_at) VALUES('old','goal_armed','now');
					INSERT INTO stop_executions(goal_id,wave_num,run_gen,execution_num,decision,reason,created_at,owner_pid,owner_start_ticks,deadline_at,verify_pid,verify_pgid,verify_start_ticks)
					VALUES('old',1,3,0,'pending','r','at',21,'owner','until',42,42,'ticks'),('old',1,3,8,'continue','reason','at',1,'a','b',0,0,'')`); err != nil {
					t.Fatal(err)
				}
			}
			ro, err := OpenExistingForGoal(path, "old")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ro.GetGoal("old"); err != nil {
				t.Fatal(err)
			}
			ro.Close()
			if _, err := os.Lstat(path + ".v5.bak"); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("read-only snapshot touched source: %v", err)
			}
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			g, err := s.GetGoal("old")
			if err != nil || len(g.VerifyCmds) != 1 || g.VerifyCmds[0] != `printf '"hi"'` {
				t.Fatalf("backfill: %+v %v", g, err)
			}
			if version < 5 && (g.ExecutionMode != ModeSupervised || g.Status != StatusActive) {
				t.Fatalf("legacy mode/status: %+v", g)
			}
			if version == 5 {
				if g.ExecutionMode != ModeInSession || g.Status != StatusBudgetLimited || !strings.Contains(g.LastVerifySummary, "unverified wall lease") {
					t.Fatalf("v5 mode/lease: %+v", g)
				}
				var rows int
				if err := s.db.QueryRow(`SELECT COUNT(*) FROM stop_executions WHERE binding_id='' AND ((delivery_key='exec:8' AND reason='reason') OR (delivery_key LIKE 'legacy:0:%' AND owner_pid=21 AND verify_pid=42 AND verify_start_ticks='ticks'))`).Scan(&rows); err != nil || rows != 2 {
					t.Fatalf("lost migrated stops: %d %v", rows, err)
				}
			}
			for _, q := range []string{"PRAGMA user_version", "SELECT MAX(version) FROM schema_migrations"} {
				var got int
				if err := s.db.QueryRow(q).Scan(&got); err != nil || got != 6 {
					t.Fatalf("version: %d %v", got, err)
				}
			}
			if err := ValidatePrivateFile(path+".v5.bak", "legacy backup"); err != nil {
				t.Fatal(err)
			}
			bak, err := sql.Open("sqlite", sqliteReadOnlyDSN(path+".v5.bak"))
			if err != nil {
				t.Fatal(err)
			}
			defer bak.Close()
			var oldVersion int
			var objective string
			if err := bak.QueryRow(`SELECT (SELECT MAX(version) FROM schema_migrations),objective FROM goals WHERE id='old'`).Scan(&oldVersion, &objective); err != nil || oldVersion != version || objective != "legacy" {
				t.Fatalf("backup missed WAL: v%d objective=%q err=%v", oldVersion, objective, err)
			}
		})
	}
}

func TestV6PrivateWriterRequiredForEveryMutation(t *testing.T) {
	old, path := legacyFixture(t, 5)
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	raw, err := sql.Open("sqlite", sqliteDSN(path, false))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	for _, table := range []string{"goals", "waves", "events", "stop_executions", "wave_receipts", "schema_migrations"} {
		var n int
		if err := raw.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		for _, stmt := range []string{"INSERT INTO " + table + " SELECT * FROM " + table + " WHERE 0", "UPDATE " + table + " SET rowid=rowid WHERE 0", "DELETE FROM " + table + " WHERE 0"} {
			if _, err := raw.Exec(stmt); err == nil || !strings.Contains(err.Error(), "no such function: agy_v6_writer_ok") {
				t.Fatalf("unguarded raw mutation %q: %v", stmt, err)
			}
			if _, err := s.db.Exec(stmt); err != nil {
				t.Fatalf("private driver %q: %v", stmt, err)
			}
		}
	}
	if _, err := s.db.Exec(`UPDATE goals SET name='valid writer' WHERE id='old'`); err != nil {
		t.Fatal(err)
	}
	var name string
	if err := raw.QueryRow(`SELECT name FROM goals WHERE id='old'`).Scan(&name); err != nil || name != "valid writer" {
		t.Fatalf("read: %q %v", name, err)
	}
}

func TestV6RefusesFutureSchemaBeforeJournalWrites(t *testing.T) {
	for _, marker := range []string{`PRAGMA user_version=7`, `INSERT INTO schema_migrations VALUES(7,'future','now')`} {
		db, path := legacyFixture(t, 5)
		if _, err := db.Exec(`PRAGMA journal_mode=DELETE;` + marker); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		before, err := hashRegularNoFollow(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, open := range []func() (*Store, error){func() (*Store, error) { return Open(path) }, func() (*Store, error) { return OpenExisting(path) }, func() (*Store, error) { return OpenExistingForGoal(path, "old") }, func() (*Store, error) { return OpenExistingForGoalWrite(path, "old") }, func() (*Store, error) { return OpenExistingReadOnly(path, "") }} {
			st, err := open()
			if st != nil {
				st.Close()
			}
			if !errors.Is(err, ErrSchemaTooNew) {
				t.Fatalf("%s: %v", marker, err)
			}
		}
		after, err := hashRegularNoFollow(path)
		if err != nil || before != after {
			t.Fatalf("future DB changed: %v", err)
		}
		if _, err := os.Lstat(path + ".v5.bak"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("future backup: %v", err)
		}
	}
}

func TestV6BackupFailureAndAtomicRollback(t *testing.T) {
	for _, midway := range []bool{false, true} {
		db, path := legacyFixture(t, 5)
		if midway {
			if _, err := db.Exec(`CREATE TRIGGER fail_migration BEFORE INSERT ON schema_migrations WHEN NEW.version=6 BEGIN SELECT RAISE(ABORT,'injected failure'); END;`); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Mkdir(path+".v5.bak", 0o700); err != nil {
			t.Fatal(err)
		}
		if st, err := Open(path); err == nil {
			st.Close()
			t.Fatal("migration unexpectedly succeeded")
		} else if midway && !strings.Contains(err.Error(), "injected failure") {
			t.Fatal(err)
		}
		for _, q := range []string{`PRAGMA user_version`, `SELECT count(*) FROM pragma_table_info('goals') WHERE name='settlement_epoch'`, `SELECT count(*) FROM sqlite_master WHERE name LIKE 'agy_v6_%' OR name IN ('wave_receipts','stop_executions_v5')`, `SELECT count(*) FROM schema_migrations WHERE version=6`} {
			var n int
			if err := db.QueryRow(q).Scan(&n); err != nil || n != 0 {
				t.Fatalf("partial migration %q: n=%d err=%v", q, n, err)
			}
		}
		if _, err := db.Exec(`UPDATE goals SET name='v5 intact' WHERE id='old'`); err != nil {
			t.Fatal(err)
		}
	}
}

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
	if runtime.GOOS != "windows" {
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("expected dir perm 0700, got %o", perm)
		}
	}
	fileInfo, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat db: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := fileInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected db perm 0600, got %o", perm)
		}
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

func TestCrossPlatformProcessIdentityAndWorkspaceLock(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	selfPID := os.Getpid()
	ticks := ProcessStartTicks(selfPID)
	if ticks == "" {
		t.Fatalf("expected non-empty ProcessStartTicks for current process pid=%d", selfPID)
	}
	if !ProcessIdentityAlive(selfPID, ticks) {
		t.Fatalf("expected ProcessIdentityAlive(self, ticks) to be true")
	}
	if ProcessIdentityAlive(selfPID, "999999999999999") {
		t.Fatalf("expected ProcessIdentityAlive with mismatched ticks to be false")
	}
	if IsProcessConfirmedDead(selfPID, ticks) {
		t.Fatalf("expected current live process not to be confirmed dead")
	}
	if !IsProcessConfirmedDead(selfPID, "999999999999999") {
		t.Fatalf("expected mismatched ticks to confirm PID reuse / dead original owner")
	}

	cwd := t.TempDir()
	lock, err := AcquireWorkspaceLock(cwd)
	if err != nil {
		t.Fatalf("AcquireWorkspaceLock failed: %v", err)
	}
	defer func() { _ = lock.Release() }()
	if lock.Path() == "" {
		t.Fatalf("expected non-empty lock path")
	}
	if _, err := AcquireWorkspaceLock(cwd); !errors.Is(err, ErrWorkspaceLocked) {
		t.Fatalf("expected ErrWorkspaceLocked on concurrent acquire, got %v", err)
	}
	if err := lock.Release(); err != nil {
		t.Fatalf("Release failed: %v", err)
	}
	lock2, err := AcquireWorkspaceLock(cwd)
	if err != nil {
		t.Fatalf("re-acquire after Release failed: %v", err)
	}
	_ = lock2.Release()
}

func TestV02R2RemoveArmedSessionIfMatchProtectsNewerBinding(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "state")
	dbPath := filepath.Join(stateDir, "ledger.db")
	cwd := t.TempDir()

	if _, err := SaveArmedSession(stateDir, ArmedSession{
		GoalID:         "g-old",
		RunToken:       "tok-old-111",
		RunGen:         1,
		Wave:           1,
		DBPath:         dbPath,
		ConversationID: "conv-match",
		Cwd:            cwd,
		Mode:           ModeInSession,
	}); err != nil {
		t.Fatalf("SaveArmedSession old: %v", err)
	}
	// Replace with newer binding for the same conversation.
	if _, err := SaveArmedSession(stateDir, ArmedSession{
		GoalID:         "g-new",
		RunToken:       "tok-new-222",
		RunGen:         2,
		Wave:           1,
		DBPath:         dbPath,
		ConversationID: "conv-match",
		Cwd:            cwd,
		Mode:           ModeInSession,
	}); err != nil {
		t.Fatalf("SaveArmedSession new: %v", err)
	}

	// Late stale removals (wrong goal, wrong gen, or wrong token) MUST NOT remove the newer binding!
	for _, tc := range []struct {
		name   string
		goalID string
		runGen int64
		token  string
	}{
		{"old_goal_and_gen_and_token", "g-old", 1, "tok-old-111"},
		{"mismatched_goal", "g-other", 2, "tok-new-222"},
		{"mismatched_gen", "g-new", 1, "tok-new-222"},
		{"mismatched_token", "g-new", 2, "tok-wrong"},
	} {
		removed, err := RemoveArmedSessionIfMatch(stateDir, "conv-match", tc.goalID, tc.runGen, tc.token)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if removed {
			t.Fatalf("%s: stale RemoveArmedSessionIfMatch MUST NOT unlink newer armed binding", tc.name)
		}
		got, err := LoadArmedSession(stateDir, "conv-match")
		if err != nil || got.GoalID != "g-new" || got.RunToken != "tok-new-222" {
			t.Fatalf("%s: newer armed binding was corrupted/lost: got=%+v err=%v", tc.name, got, err)
		}
	}

	// Exact match removes cleanly.
	removed, err := RemoveArmedSessionIfMatch(stateDir, "conv-match", "g-new", 2, "tok-new-222")
	if err != nil || !removed {
		t.Fatalf("expected exact RemoveArmedSessionIfMatch to succeed, removed=%v err=%v", removed, err)
	}
	if _, err := LoadArmedSession(stateDir, "conv-match"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound after exact removal, got %v", err)
	}
}

func TestV02R2ReadOnlyInspectionNeverMutatesZeroByteOrLegacyDB(t *testing.T) {
	// 1. 0-byte private DB remains strictly 0 bytes with zero -wal/-shm sidecars.
	stateDir := filepath.Join(t.TempDir(), "private-state")
	if err := CreateMissingDirs0700(stateDir); err != nil {
		t.Fatalf("CreateMissingDirs0700: %v", err)
	}
	zeroDB := filepath.Join(stateDir, "ledger.db")
	f, err := OpenPrivateFile(zeroDB, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err != nil {
		t.Fatalf("create 0-byte db: %v", err)
	}
	_ = f.Close()

	st, err := OpenExistingForGoal(zeroDB, "")
	if err != nil {
		t.Fatalf("OpenExistingForGoal on 0-byte db failed: %v", err)
	}
	goals, err := st.ListGoals(20)
	if err != nil || len(goals) != 0 {
		st.Close()
		t.Fatalf("expected empty goals on 0-byte db, got goals=%+v err=%v", goals, err)
	}
	if _, err := st.LatestGoal(); !errors.Is(err, ErrNotFound) {
		st.Close()
		t.Fatalf("expected ErrNotFound from LatestGoal on 0-byte db, got %v", err)
	}
	if _, err := st.GetGoal("g-none"); !errors.Is(err, ErrNotFound) {
		st.Close()
		t.Fatalf("expected ErrNotFound from GetGoal on 0-byte db, got %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close read-only 0-byte store: %v", err)
	}

	if _, err := OpenExistingForGoal(zeroDB, "g-missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for specific goal on 0-byte db, got %v", err)
	}
	if _, err := OpenExistingReadOnly(zeroDB, "g-missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound from OpenExistingReadOnly for specific goal on 0-byte db, got %v", err)
	}

	info, err := os.Stat(zeroDB)
	if err != nil {
		t.Fatalf("stat zeroDB: %v", err)
	}
	if info.Size() != 0 {
		t.Fatalf("P1 REGRESSION: read-only inspection grew 0-byte DB to %d bytes!", info.Size())
	}
	for _, sc := range []string{zeroDB + "-wal", zeroDB + "-shm", zeroDB + "-journal"} {
		if _, err := os.Lstat(sc); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("P1 REGRESSION: read-only inspection created sidecar %s (err=%v)", sc, err)
		}
	}

	// 2. Legacy v1 schema DB can be inspected read-only WITHOUT migrating the source DB on disk!
	legacyDir := filepath.Join(t.TempDir(), "legacy-state")
	if err := CreateMissingDirs0700(legacyDir); err != nil {
		t.Fatalf("CreateMissingDirs0700 legacy: %v", err)
	}
	legacyDB := filepath.Join(legacyDir, "ledger.db")
	lf, err := OpenPrivateFile(legacyDB, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err != nil {
		t.Fatalf("create legacy db: %v", err)
	}
	_ = lf.Close()

	rawDB, err := sql.Open("sqlite", sqliteDSN(legacyDB, false))
	if err != nil {
		t.Fatalf("open raw legacy db: %v", err)
	}
	if _, err := rawDB.Exec(`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);`); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(migrations[0].sql); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	if _, err := rawDB.Exec(`INSERT INTO schema_migrations(version, name, applied_at) VALUES(1, 'init_goals_waves_events', '2026-01-01T00:00:00Z')`); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	extCwd := t.TempDir()
	if _, err := rawDB.Exec(`INSERT INTO goals(id, name, objective, cwd, verify_cmd, deliverables_json, created_at, updated_at) VALUES('g-v1', 'v1-goal', 'legacy objective', ?, 'exit 0', '[]', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`, extCwd); err != nil {
		rawDB.Close()
		t.Fatal(err)
	}
	_ = rawDB.Close()

	roLegacy, err := OpenExistingForGoal(legacyDB, "g-v1")
	if err != nil {
		t.Fatalf("OpenExistingForGoal on legacy v1 DB failed: %v", err)
	}
	gotLegacy, err := roLegacy.GetGoal("g-v1")
	_ = roLegacy.Close()
	if err != nil || gotLegacy.ID != "g-v1" || gotLegacy.Name != "v1-goal" {
		t.Fatalf("expected legacy v1 goal g-v1, got=%+v err=%v", gotLegacy, err)
	}
	// Verify source legacyDB was NEVER migrated past v1 on disk!
	checkRaw, err := sql.Open("sqlite", sqliteReadOnlyDSN(legacyDB))
	if err != nil {
		t.Fatal(err)
	}
	var maxVer int
	if err := checkRaw.QueryRow(`SELECT MAX(version) FROM schema_migrations`).Scan(&maxVer); err != nil {
		checkRaw.Close()
		t.Fatal(err)
	}
	_ = checkRaw.Close()
	if maxVer != 1 {
		t.Fatalf("P1 REGRESSION: read-only OpenExistingForGoal migrated legacy DB on disk to version %d (want 1)", maxVer)
	}

	// 3. WAL-aware read-only inspection sees uncheckpointed WAL frames without mutating source dir.
	walDir := filepath.Join(t.TempDir(), "wal-state")
	walDB := filepath.Join(walDir, "ledger.db")
	wSt, err := Open(walDB)
	if err != nil {
		t.Fatalf("Open walDB: %v", err)
	}
	defer wSt.Close()
	_, _ = wSt.db.Exec("PRAGMA wal_autocheckpoint=0;")
	walGoal, err := wSt.CreateGoal(CreateGoalParams{
		Name:      "uncheckpointed-wal",
		Objective: "visible via read-only WAL snapshot",
		Cwd:       t.TempDir(),
		VerifyCmd: "exit 0",
	})
	if err != nil {
		t.Fatalf("CreateGoal in walDB: %v", err)
	}
	roWal, err := OpenExistingForGoal(walDB, walGoal.ID)
	if err != nil {
		t.Fatalf("OpenExistingForGoal on active WAL DB failed: %v", err)
	}
	gotWal, err := roWal.GetGoal(walGoal.ID)
	_ = roWal.Close()
	if err != nil || gotWal.ID != walGoal.ID {
		t.Fatalf("expected WAL-aware read-only store to read uncheckpointed goal %s, got=%+v err=%v", walGoal.ID, gotWal, err)
	}
}

func TestV02R2WorkspaceIdentityCanonicalizationAndCasePolicy(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())

	// 1. Filesystem identity lock keying & containment across symlink alias.
	base := t.TempDir()
	realWS := filepath.Join(base, "real-ws")
	if err := os.MkdirAll(realWS, 0o755); err != nil {
		t.Fatal(err)
	}
	aliasWS := filepath.Join(base, "alias-ws")
	if err := os.Symlink(realWS, aliasWS); err == nil {
		idReal, ok1 := workspaceIdentityKey(realWS)
		idAlias, ok2 := workspaceIdentityKey(aliasWS)
		if !ok1 || !ok2 || idReal != idAlias {
			t.Fatalf("expected identical workspaceIdentityKey across alias: real=(%q,%v) alias=(%q,%v)", idReal, ok1, idAlias, ok2)
		}
		if !SameWorkspacePath(realWS, aliasWS) {
			t.Fatalf("expected SameWorkspacePath(realWS, aliasWS) == true")
		}
		if !PathWithinDir(filepath.Join(aliasWS, "sub", "ledger.db"), realWS) {
			t.Fatalf("expected non-existent leaf inside aliasWS to be detected within realWS")
		}
		lock, err := AcquireWorkspaceLock(realWS)
		if err != nil {
			t.Fatalf("AcquireWorkspaceLock(realWS): %v", err)
		}
		defer lock.Release()
		if _, err := AcquireWorkspaceLock(aliasWS); !errors.Is(err, ErrWorkspaceLocked) {
			t.Fatalf("expected AcquireWorkspaceLock(aliasWS) to collide on same lock, got %v", err)
		}
	}

	// 2. Case-insensitive path comparison & containment helper (macOS APFS/HFS+ and Windows semantics).
	if !sameNormalizedPath("/tmp/Foo", "/tmp/foo", true) {
		t.Fatalf("expected case-insensitive sameNormalizedPath(/tmp/Foo, /tmp/foo) == true")
	}
	if sameNormalizedPath("/tmp/Foo", "/tmp/foo", false) {
		t.Fatalf("expected case-sensitive sameNormalizedPath(/tmp/Foo, /tmp/foo) == false")
	}
	if !pathWithinNormalizedDir("/tmp/FOO/sub/ledger.db", "/tmp/foo", true) {
		t.Fatalf("expected /tmp/FOO/sub/ledger.db to be within /tmp/foo under case-insensitive policy")
	}
	if pathWithinNormalizedDir("/tmp/foobar/ledger.db", "/tmp/foo", true) {
		t.Fatalf("expected sibling /tmp/foobar/ledger.db NOT to be within /tmp/foo")
	}

	// 3. Windows strict trusted-SID allowlist & DACL policy checks (pure-Go, runs on all OSes).
	const curUserSID = "S-1-5-21-3623811015-3361044348-30300820-1001"
	const otherUserSID = "S-1-5-21-3623811015-3361044348-30300820-1005"
	const otherGroupSID = "S-1-5-21-3623811015-3361044348-30300820-2001"

	// Strict allowlist: ONLY {currentUserSID, S-1-5-18 (SYSTEM), S-1-5-32-544 (Administrators)} are trusted.
	for _, trusted := range []string{curUserSID, winSIDLocalSystem, winSIDBuiltinAdmins, "s-1-5-18"} {
		if !isTrustedWindowsSID(trusted, curUserSID) {
			t.Fatalf("expected %s to be trusted Windows SID", trusted)
		}
	}
	for _, untrusted := range []string{
		otherUserSID,
		otherGroupSID,
		"S-1-1-0",      // Everyone
		"S-1-5-7",      // Anonymous Logon
		"S-1-5-11",     // Authenticated Users
		"S-1-5-32-545", // Builtin Users
		"S-1-5-32-546", // Builtin Guests
		"S-1-3-0",      // Creator Owner
		"S-1-15-2-1",   // All Application Packages
		"",
	} {
		if isTrustedWindowsSID(untrusted, curUserSID) {
			t.Fatalf("expected %q NOT to be trusted Windows SID", untrusted)
		}
	}

	// Full DACL containing ONLY {currentUser, SYSTEM, Administrators} MUST be accepted.
	trustedDACL := []windowsACEEntry{
		{AceType: winACEAccessAllowed, Mask: 0x001F01FF, SID: curUserSID},
		{AceType: winACEAccessAllowed, Mask: 0x001F01FF, SID: winSIDLocalSystem},
		{AceType: winACEAccessAllowed, Mask: 0x001F01FF, SID: winSIDBuiltinAdmins},
	}
	if err := evaluateWindowsDACL(trustedDACL, curUserSID, true); err != nil {
		t.Fatalf("expected {currentUser, SYSTEM, Administrators} DACL to be accepted, got %v", err)
	}

	// Explicit read grant to ANOTHER ordinary user SID (S-1-5-21-...-1005) MUST be rejected under strictPrivate=true!
	otherUserReadDACL := []windowsACEEntry{
		{AceType: winACEAccessAllowed, Mask: 0x001F01FF, SID: curUserSID},
		{AceType: winACEAccessAllowed, Mask: 0x001F01FF, SID: winSIDLocalSystem},
		{AceType: winACEAccessAllowed, Mask: 0x00120089, SID: otherUserSID}, // FILE_GENERIC_READ
	}
	if err := evaluateWindowsDACL(otherUserReadDACL, curUserSID, true); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected explicit read grant to another ordinary user SID %s to be REJECTED with ErrInvalidPath, got %v", otherUserSID, err)
	}

	// Explicit read grant to an untrusted custom group or Creator Owner MUST also be rejected under strictPrivate=true.
	for _, sid := range []string{otherGroupSID, "S-1-1-0", "S-1-5-32-545", "S-1-5-11", "S-1-3-0", "S-1-15-2-1"} {
		err := evaluateWindowsACE(windowsACEEntry{AceType: winACEAccessAllowed, Mask: 0x00000001, SID: sid}, curUserSID, true)
		if !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected read grant to untrusted SID %s to be REJECTED with ErrInvalidPath, got %v", sid, err)
		}
	}

	// Under non-strict custom parent dir (strictPrivate=false): read-only for another user is allowed,
	// while ANY write/modify/ACL-mutation right is rejected!
	if err := evaluateWindowsDACL(otherUserReadDACL, curUserSID, false); err != nil {
		t.Fatalf("expected read-only grant on non-strict parent dir to be allowed, got %v", err)
	}
	for _, writeMask := range []uint32{0x00000002, 0x00040000, 0x10000000, 0x40000000, 0x02000000} {
		err := evaluateWindowsACE(windowsACEEntry{AceType: winACEAccessAllowed, Mask: writeMask, SID: otherUserSID}, curUserSID, false)
		if !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected write/modify mask 0x%x for %s to be REJECTED even on non-strict parent dir, got %v", writeMask, otherUserSID, err)
		}
	}

	// Deny ACEs do not grant access (accepted); unverifiable allow/unknown ACE types MUST fail closed!
	if err := evaluateWindowsACE(windowsACEEntry{AceType: winACEAccessDenied, Mask: 0x001F01FF, SID: otherUserSID}, curUserSID, true); err != nil {
		t.Fatalf("expected ACCESS_DENIED_ACE to be accepted, got %v", err)
	}
	for _, badType := range []uint8{winACEAccessAllowedCompound, winACEAccessAllowedObject, winACEAccessAllowedCallback, winACEAccessAllowedCallbackObject, 99} {
		err := evaluateWindowsACE(windowsACEEntry{AceType: badType, Mask: 0x00120089, SID: curUserSID}, curUserSID, true)
		if !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("expected unverifiable ACE type %d to fail closed with ErrInvalidPath, got %v", badType, err)
		}
	}
	if !isUnsupportedWindowsAllowACEType(winACEAccessAllowedCallback) || isUnsupportedWindowsAllowACEType(winACEAccessAllowed) {
		t.Fatalf("unexpected allow ACE type classification")
	}

	// Elevated Windows processes assign TokenOwner (S-1-5-32-544) to newly created files/dirs,
	// while standard non-elevated tokens have TokenOwner == TokenUser (so Admins-owned files stay rejected).
	if !isAcceptedWindowsOwnerSID(curUserSID, curUserSID, curUserSID) {
		t.Fatalf("expected TokenUser owner to be accepted")
	}
	if isAcceptedWindowsOwnerSID(winSIDBuiltinAdmins, curUserSID, curUserSID) {
		t.Fatalf("expected BUILTIN\\Administrators owner to be REJECTED for non-elevated token")
	}
	if !isAcceptedWindowsOwnerSID(winSIDBuiltinAdmins, curUserSID, winSIDBuiltinAdmins) {
		t.Fatalf("expected BUILTIN\\Administrators owner to be accepted when it matches elevated TokenOwner")
	}
	if isAcceptedWindowsOwnerSID(otherUserSID, curUserSID, winSIDBuiltinAdmins) {
		t.Fatalf("expected another ordinary user owner SID to be REJECTED even when elevated")
	}
}
