//go:build unix

package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestTerminateVerifyProcessFencesRecycledIdentityAndConfirmsExit(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	defer cmd.Process.Kill()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ticks := ProcessStartTicks(pid)
	if ticks == "" {
		t.Fatal("cannot identify verifier")
	}
	snap := ProcessSnapshot{VerifyPID: pid, VerifyPGID: pid, VerifyStartTicks: ticks + "0"}
	if err := TerminateVerifyProcess(ctx, snap); !errors.Is(err, ErrUnresolvedProcessOwnership) || !ProcessGroupAlive(pid) {
		t.Fatalf("signaled recycled identity: %v", err)
	}
	snap.VerifyStartTicks = ticks
	if err := TerminateVerifyProcess(ctx, snap); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("verifier did not exit")
	}
	if ProcessGroupAlive(pid) {
		t.Fatal("surviving verifier group")
	}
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

func TestLedgerEnvPrecedenceAndLockFallback(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	primary := filepath.Join(t.TempDir(), "ledger.db")
	legacy := filepath.Join(t.TempDir(), "ledger.db")
	t.Setenv("AGY_PERSIST_DB", legacy)
	for _, override := range []string{"", primary} {
		t.Setenv("AGY_PERSISTENT_DB", override)
		want := primary
		if override == "" {
			want = legacy
		}
		if got, err := DefaultDBPath(); err != nil || got != want {
			t.Fatalf("ledger: got %q, %v; want %q", got, err, want)
		}
		if got, _, err := resolveLockDir(); err != nil || got != filepath.Join(filepath.Dir(want), "locks") {
			t.Fatalf("lock directory does not match %q: got %q, %v", want, got, err)
		}
	}
	t.Setenv("AGY_PERSISTENT_DB", "invalid.db")
	if _, err := DefaultDBPath(); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("invalid primary must not fall through to legacy DB: %v", err)
	}
	t.Setenv("AGY_PERSISTENT_DB", "")
	t.Setenv("AGY_PERSIST_DB", "invalid.db")
	if _, err := DefaultDBPath(); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("relative legacy DB accepted: %v", err)
	}
}

func TestR2TrustBoundaryAbsoluteStateAndPrivatePermissions(t *testing.T) {
	cwd := t.TempDir()

	// 1. With HOME, XDG_STATE_HOME, and AGY_PERSISTENT_DB unset, fail closed and NEVER create .agy-persistent-state in cwd.
	t.Setenv("HOME", "")
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("AGY_PERSISTENT_DB", "")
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
	if _, err := os.Stat(filepath.Join(cwd, ".agy-persistent-state")); !os.IsNotExist(err) {
		t.Fatalf("expected NO .agy-persistent-state directory in cwd")
	}

	// 2. Relative XDG_STATE_HOME, HOME, and AGY_PERSISTENT_DB MUST be rejected.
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
	t.Setenv("AGY_PERSISTENT_DB", "relative/ledger.db")
	if _, err := DefaultDBPath(); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected relative AGY_PERSISTENT_DB rejected, got %v", err)
	}
	if _, err := ValidateDBPath("relative/ledger.db", false); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ValidateDBPath to reject relative path, got %v", err)
	}

	// 3. Locks directory inside workspace cwd MUST be rejected.
	t.Setenv("AGY_PERSISTENT_DB", "")
	t.Setenv("XDG_STATE_HOME", filepath.Join(cwd, "nested-state"))
	if _, err := AcquireWorkspaceLock(cwd); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected AcquireWorkspaceLock inside cwd to be rejected, got %v", err)
	}

	// 4. Default state directory with group/world access (0755) MUST be rejected.
	xdgRoot := t.TempDir()
	t.Setenv("XDG_STATE_HOME", xdgRoot)
	defaultState := filepath.Join(xdgRoot, "agy-persistent")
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
	assertLeaderGone(t, leaderPID)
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

	// Owner A dies after supersession. Its epoch cannot be reclaimed. The
	// orphan sweep must still terminate ONLY VA, leaving VB and VO intact.
	_ = ownerACmd.Process.Kill()
	_ = ownerACmd.Wait()

	reclaimResv, err := s.ReserveStopExecution(context.Background(), g.ID, w.WaveNum, gen, 1, os.Getpid(), ProcessStartTicks(os.Getpid()), dl)
	if !errors.Is(err, ErrStaleGeneration) || reclaimResv.Reserved {
		t.Fatalf("revoked A was reclaimable: resv=%+v err=%v", reclaimResv, err)
	}
	if err := s.CleanupDeadStopVerifiers(context.Background(), g.ID, w.WaveNum, gen); err != nil {
		t.Fatalf("clean up revoked A: %v", err)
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

func TestArmedSessionSymlinkPermissionsAndStaleCleanup(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "agy-persistent")
	cwd := t.TempDir()
	dbPath := filepath.Join(stateDir, "ledger.db")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	g, w, tok, err := st.CreateArmedInSessionGoal(CreateGoalParams{
		Objective: "test armed perms",
		Cwd:       cwd,
		VerifyCmd: "true",
	}, "conv-perm-1")
	if err != nil {
		st.Close()
		t.Fatal(err)
	}
	st.Close()

	armedPath, err := SaveArmedSession(stateDir, ArmedSession{
		GoalID:         g.ID,
		RunToken:       tok,
		RunGen:         g.RunGen,
		Wave:           w.WaveNum,
		DBPath:         dbPath,
		ConversationID: "conv-perm-1",
		Cwd:            cwd,
		Mode:           ModeInSession,
	})
	if err != nil {
		t.Fatalf("SaveArmedSession: %v", err)
	}

	// Verify 0700 armed dir and 0600 armed file.
	if dInfo, err := os.Lstat(ArmedDir(stateDir)); err != nil || dInfo.Mode().Perm() != 0o700 {
		t.Fatalf("expected armed dir mode 0700, got %v err=%v", dInfo, err)
	}
	if fInfo, err := os.Lstat(armedPath); err != nil || fInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected armed file mode 0600, got %v err=%v", fInfo, err)
	}

	// Unsafe 0644 armed file MUST fail closed with ErrInvalidPath.
	if err := os.Chmod(armedPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadArmedSession(stateDir, "conv-perm-1"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath for 0644 armed file, got %v", err)
	}
	if err := os.Chmod(armedPath, 0o600); err != nil {
		t.Fatal(err)
	}

	// Unsafe 0755 armed dir MUST fail closed with ErrInvalidPath.
	if err := os.Chmod(ArmedDir(stateDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadArmedSession(stateDir, "conv-perm-1"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath for 0755 armed dir, got %v", err)
	}
	if err := os.Chmod(ArmedDir(stateDir), 0o700); err != nil {
		t.Fatal(err)
	}

	// Symlinked armed file MUST fail closed with ErrInvalidPath.
	realCopy := filepath.Join(t.TempDir(), "real.json")
	raw, _ := os.ReadFile(armedPath)
	if err := os.WriteFile(realCopy, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(armedPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realCopy, armedPath); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadArmedSession(stateDir, "conv-perm-1"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath for symlinked armed file, got %v", err)
	}
	_ = os.Remove(armedPath)

	// Re-save valid armed file, cancel goal in SQLite, and verify CleanupStaleArmedSessions removes it!
	if _, err := SaveArmedSession(stateDir, ArmedSession{
		GoalID:         g.ID,
		RunToken:       tok,
		RunGen:         g.RunGen,
		Wave:           w.WaveNum,
		DBPath:         dbPath,
		ConversationID: "conv-perm-1",
		Cwd:            cwd,
		Mode:           ModeInSession,
	}); err != nil {
		t.Fatalf("re-save armed session: %v", err)
	}
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st2.CancelGoal(g.ID); err != nil {
		st2.Close()
		t.Fatal(err)
	}
	st2.Close()

	if removed := CleanupStaleArmedSessions(stateDir); removed != 1 {
		t.Fatalf("expected CleanupStaleArmedSessions to remove 1 stale file, got %d", removed)
	}
	if HasAnyArmedSessions(stateDir) {
		t.Fatalf("expected armed dir empty after stale cleanup")
	}

	// Symlinked armed directory MUST fail closed on Save and Load.
	symState := filepath.Join(t.TempDir(), "sym-state")
	if err := CreateMissingDirs0700(symState); err != nil {
		t.Fatal(err)
	}
	targetDir := t.TempDir()
	if err := os.Symlink(targetDir, ArmedDir(symState)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadArmedSession(symState, "conv-sym"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath for symlinked armed dir on Load, got %v", err)
	}
	if _, err := SaveArmedSession(symState, ArmedSession{
		GoalID:         g.ID,
		RunToken:       tok,
		RunGen:         1,
		Wave:           1,
		DBPath:         dbPath,
		ConversationID: "conv-sym",
		Cwd:            cwd,
		Mode:           ModeInSession,
	}); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ErrInvalidPath for symlinked armed dir on Save, got %v", err)
	}
}
