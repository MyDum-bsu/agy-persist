package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const admissionTTL = 30 * time.Second

var ErrAdmissionLost = errors.New("workspace admission intent lost or expired")

func newUUIDv4() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func admissionExpiry() string { return time.Now().UTC().Add(admissionTTL).Format(time.RFC3339Nano) }

// WorkspaceClaim lives in the shared state directory, not next to a custom
// ledger. The ledger is authoritative; neither mtime nor a missing PID proves
// a claim is stale (in-session runs don't have a supervisor).
type WorkspaceClaim struct {
	Cwd      string `json:"cwd"`
	GoalID   string `json:"goal_id"`
	DBPath   string `json:"db_path"`
	RunGen   int64  `json:"run_gen"`
	IntentID string `json:"admission_intent_id"`
}

func savePrivateJSON(path string, value any) error {
	payload, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return ErrInvalidPath
		}
		if err := checkFileOwnerAndMode(path, "state file", info); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp := filepath.Join(filepath.Dir(path), ".tmp-"+newUUIDv4())
	f, err := OpenPrivateFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	_, err = f.Write(append(payload, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readPrivateJSON(path string, value any, limit int64) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return ErrInvalidPath
	}
	if err := checkFileOwnerAndMode(path, "state file", info); err != nil {
		return err
	}
	f, err := openNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil {
		return err
	}
	if !actual.Mode().IsRegular() || !sameFileIdentity(info, actual) {
		return ErrInvalidPath
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return err
	}
	if int64(len(b)) > limit {
		return ErrInvalidPath
	}
	return json.Unmarshal(b, value)
}

func (l *WorkspaceLock) claimPath(cwd string) (string, error) {
	if l == nil || l.file == nil || l.cwd == "" || !SameWorkspacePath(l.cwd, cwd) {
		return "", ErrAdmissionLost
	}
	state := filepath.Dir(filepath.Dir(l.path))
	if PathWithinDir(filepath.Join(state, "claims"), l.cwd) {
		return "", ErrInvalidPath
	}
	dir, err := privateSubdir(state, "claims")
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, armedHashHex(l.cwd)+".json"), nil
}

func (c WorkspaceClaim) live() (bool, error) {
	if c.GoalID == "" || c.IntentID == "" || c.RunGen < 1 || !filepath.IsAbs(c.Cwd) || !filepath.IsAbs(c.DBPath) {
		return false, ErrInvalidPath
	}
	st, err := OpenExistingForGoal(c.DBPath, c.GoalID)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer st.Close()
	g, err := st.GetGoal(c.GoalID)
	if err != nil {
		return false, err
	}
	if !SameWorkspacePath(g.Cwd, c.Cwd) {
		return false, ErrInvalidPath
	}
	// A committed pause is not proof of successful verifier cleanup. Keep a
	// different writer out while any unresolved process identity remains.
	if err := ensureNoOtherVerifier(context.Background(), st.db, StopExecutionRecord{GoalID: g.ID, RunGen: -1}); err != nil {
		if errors.Is(err, ErrVerifySlotOccupied) {
			return true, nil
		}
		return false, err
	}
	switch g.Status {
	case StatusStarting:
		if g.AdmissionIntentID != c.IntentID {
			return false, nil
		}
		expires, err := time.Parse(time.RFC3339Nano, g.AdmissionExpiresAt)
		return time.Now().Before(expires), err
	case StatusActive, StatusUsageLimited:
		return true, nil
	default:
		return false, nil
	}
}

func (s *Store) claimWorkspace(l *WorkspaceLock, g *Goal) (string, error) {
	path, err := l.claimPath(g.Cwd)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(s.dbPath) || PathWithinDir(s.dbPath, g.Cwd) {
		return "", ErrInvalidPath
	}
	claim := WorkspaceClaim{Cwd: l.cwd, DBPath: s.dbPath, GoalID: g.ID, RunGen: g.AdmissionPrevGen + 1, IntentID: g.AdmissionIntentID}
	var prev WorkspaceClaim
	err = readPrivateJSON(path, &prev, maxArmedFileSize)
	if err == nil {
		if !SameWorkspacePath(prev.Cwd, l.cwd) {
			return "", ErrInvalidPath
		}
		if prev == claim {
			return path, nil
		}
		live, err := prev.live()
		if err != nil {
			return "", err
		}
		if live {
			return "", ErrWorkspaceLocked
		}
	} else if !errors.Is(err, ErrNotFound) {
		return "", err
	}
	if err := savePrivateJSON(path, claim); err != nil {
		return "", err
	}
	return path, nil
}

// ReleaseClaim only removes the caller's inactive generation, never a winner
// in another ledger (even when the user supplied an identical goal ID).
func (s *Store) ReleaseClaim(l *WorkspaceLock, goalID, intentID string) error {
	if l == nil {
		return ErrAdmissionLost
	}
	path, err := l.claimPath(l.cwd)
	if err != nil {
		return err
	}
	var c WorkspaceClaim
	if err := readPrivateJSON(path, &c, maxArmedFileSize); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	if c.GoalID != goalID || c.IntentID != intentID || !SameWorkspacePath(c.DBPath, s.dbPath) {
		return ErrAdmissionLost
	}
	live, err := c.live()
	if err != nil {
		return err
	}
	if live {
		return ErrWorkspaceLocked
	}
	return os.Remove(path)
}

// BeginAdmission creates a detached intent, not a runnable generation. The
// child carries the returned ID and previous generation across the handshake.
func (s *Store) BeginAdmission(ctx context.Context, p CreateGoalParams) (*Goal, error) {
	return s.beginNewAdmission(ctx, p, ModeSupervised)
}

func (s *Store) beginNewAdmission(ctx context.Context, p CreateGoalParams, mode ExecutionMode) (*Goal, error) {
	if !filepath.IsAbs(s.dbPath) || PathWithinDir(s.dbPath, p.Cwd) {
		return nil, ErrInvalidPath
	}
	if err := s.ExpireAdmissions(ctx, time.Now()); err != nil {
		return nil, err
	}
	return s.createGoal(ctx, p, mode, newUUIDv4())
}

// BeginResumeAdmission does not apply overrides until promotion. In particular
// a loser must not grant consent or reset the winner's budget or progress.
func (s *Store) BeginResumeAdmission(ctx context.Context, goalID string, prevGen int64, opts ResumeOverrides) (*Goal, error) {
	g, err := s.GetGoal(goalID)
	if err != nil {
		return nil, err
	}
	if g.ExecutionMode != ModeSupervised || g.ArmedBindingID != "" {
		return nil, ErrModeMismatch
	}
	if g.RunGen != prevGen {
		return nil, ErrAdmissionLost
	}
	if g.Yolo && !g.YoloExplicit && opts.Yolo == nil {
		return nil, errors.New("explicit --yolo consent required")
	}
	// In the promotion-to-attach window a missing PID is not evidence of a
	// dead owner. An abandoned unattached run can be explicitly paused first.
	if g.Status == StatusActive || g.Status == StatusUsageLimited {
		if (g.AdmissionIntentID != "" && g.SupervisorPID == 0) || !IsProcessConfirmedDead(g.SupervisorPID, g.SupervisorStartTicks) {
			return nil, ErrWorkspaceLocked
		}
	}
	return s.beginExistingAdmission(ctx, g)
}

func (s *Store) beginExistingAdmission(ctx context.Context, g *Goal) (*Goal, error) {
	if !filepath.IsAbs(s.dbPath) || PathWithinDir(s.dbPath, g.Cwd) {
		return nil, ErrInvalidPath
	}
	if g.Status == StatusComplete || g.Status == StatusCanceled || g.Status == StatusStarting {
		return nil, ErrAdmissionLost
	}
	if err := g.GatePlan().Validate(); err != nil {
		return nil, err
	}
	if g.ActiveLeaseStartedAt != "" {
		return nil, errors.New("reconcile active wall lease before admission")
	}
	intent := newUUIDv4()
	err := s.withWriteTxCtx(ctx, func(ctx context.Context, conn *sql.Conn) error {
		if g.ExecutionMode == ModeInSession {
			if err := ensureNoOtherVerifier(ctx, conn, StopExecutionRecord{GoalID: g.ID, RunGen: -1}); err != nil {
				return err
			}
		}
		res, err := conn.ExecContext(ctx, `UPDATE goals SET status='starting', admission_intent_id=?, admission_prev_gen=run_gen,
			admission_expires_at=?, updated_at=? WHERE id=? AND status=? AND run_gen=? AND execution_mode=? AND armed_binding_id=?
			AND admission_intent_id=? AND active_lease_started_at='' AND supervisor_pid=? AND supervisor_start_ticks=?`, intent, admissionExpiry(), nowUTC(), g.ID, g.Status, g.RunGen, g.ExecutionMode, g.ArmedBindingID, g.AdmissionIntentID, g.SupervisorPID, g.SupervisorStartTicks)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrAdmissionLost
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.pendingAdmission(g.ID, intent)
}

func (s *Store) pendingAdmission(goalID, intent string) (*Goal, error) {
	g, err := s.GetGoal(goalID)
	if err != nil {
		return nil, err
	}
	if intent == "" || g.Status != StatusStarting || g.AdmissionIntentID != intent || g.RunGen != g.AdmissionPrevGen {
		return nil, ErrAdmissionLost
	}
	expires, err := time.Parse(time.RFC3339Nano, g.AdmissionExpiresAt)
	if err != nil || !time.Now().Before(expires) {
		return nil, ErrAdmissionLost
	}
	return g, nil
}

// PromoteAdmission requires the live workspace handle. Keep that handle for
// the supervised run; the claim also excludes armed writers between hooks.
func (s *Store) PromoteAdmission(ctx context.Context, lock *WorkspaceLock, goalID, intentID string, overrides ...ResumeOverrides) (*Goal, error) {
	g, err := s.pendingAdmission(goalID, intentID)
	if err != nil {
		if errors.Is(err, ErrAdmissionLost) {
			_ = s.FailAdmission(ctx, goalID, intentID)
		}
		return nil, err
	}
	if g.ExecutionMode != ModeSupervised || g.ArmedBindingID != "" {
		return nil, ErrModeMismatch
	}
	var opts ResumeOverrides
	if len(overrides) > 0 {
		opts = overrides[0]
	}
	path, err := s.claimWorkspace(lock, g)
	if err != nil {
		return nil, errors.Join(err, s.FailAdmission(ctx, goalID, intentID))
	}
	token, err := generateRunToken()
	if err == nil {
		err = s.promote(ctx, g, ArmedSession{RunToken: token}, opts)
	}
	if err != nil {
		return nil, errors.Join(err, s.FailAdmission(ctx, goalID, intentID), os.Remove(path))
	}
	return s.GetGoal(goalID)
}

func (s *Store) promote(ctx context.Context, g *Goal, sess ArmedSession, opts ResumeOverrides) error {
	if g.Yolo && !g.YoloExplicit && opts.Yolo == nil {
		return errors.New("explicit --yolo consent required")
	}
	if opts.Yolo != nil {
		g.Yolo, g.YoloExplicit = *opts.Yolo, *opts.Yolo
	}
	if opts.AgyBin != "" {
		g.AgyBin = opts.AgyBin
	}
	if opts.MaxWaves > 0 {
		g.MaxWaves = opts.MaxWaves
	}
	if opts.QuotaBackoffMS > 0 {
		g.QuotaBackoffMS = opts.QuotaBackoffMS
	}
	if opts.VerifyTimeoutSec > 0 {
		g.VerifyTimeoutSec = opts.VerifyTimeoutSec
	}
	if opts.WaveTimeoutSec > 0 {
		g.WaveTimeoutSec = opts.WaveTimeoutSec
	}
	if opts.WallBudgetSec > 0 {
		g.WallBudgetSec = opts.WallBudgetSec
	}
	if opts.TokenBudget > 0 {
		g.TokenBudget = opts.TokenBudget
	}
	if g.WallBudgetSec > 0 && g.WallSeconds >= float64(g.WallBudgetSec) {
		return ErrWallBudgetExceeded
	}
	if g.TokenBudget > 0 && g.EffectiveTokens >= g.TokenBudget {
		return ErrTokenBudgetExceeded
	}
	wave := g.CurrentWave
	if g.ExecutionMode == ModeInSession {
		wave++
	}
	expires, err := time.Parse(time.RFC3339Nano, g.AdmissionExpiresAt)
	if err != nil {
		return ErrAdmissionLost
	}
	return s.withWriteTxCtx(ctx, func(ctx context.Context, conn *sql.Conn) error {
		if !time.Now().Before(expires) {
			return ErrAdmissionLost
		}
		if err := ensureNoOtherVerifier(ctx, conn, StopExecutionRecord{GoalID: g.ID, RunGen: -1}); err != nil {
			return err
		}
		now := nowUTC()
		res, err := conn.ExecContext(ctx, `UPDATE goals SET status='active',run_gen=admission_prev_gen+1,run_token=?,current_wave=?,
			armed_binding_id=?,armed_at_unix_ns=?,admission_expires_at='',supervisor_pid=0,supervisor_pgid=0,supervisor_start_ticks='',
			no_progress_streak=0,unknown_progress_streak=0,last_error_hash='',quota_waits=0,completed_at='',
			yolo=?,yolo_explicit=?,agy_bin=?,max_waves=?,quota_backoff_ms=?,verify_timeout_sec=?,wave_timeout_sec=?,wall_budget_sec=?,token_budget=?,updated_at=?
			WHERE id=? AND execution_mode=? AND status='starting' AND admission_intent_id=? AND admission_prev_gen=? AND run_gen=admission_prev_gen
			AND admission_expires_at=? AND armed_binding_id=?`, sess.RunToken, wave, sess.BindingID, sess.ArmedAtUnixNS,
			g.Yolo, g.YoloExplicit, g.AgyBin, g.MaxWaves, g.QuotaBackoffMS, g.VerifyTimeoutSec, g.WaveTimeoutSec, g.WallBudgetSec, g.TokenBudget, now,
			g.ID, g.ExecutionMode, g.AdmissionIntentID, g.AdmissionPrevGen, g.AdmissionExpiresAt, g.ArmedBindingID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrAdmissionLost
		}
		event := "admission_promoted"
		if g.ExecutionMode == ModeInSession {
			event = "goal_armed"
			if _, err := conn.ExecContext(ctx, `UPDATE waves SET status='interrupted',ended_at=?,handoff_reason='rearmed' WHERE goal_id=? AND status='active'`, now, g.ID); err != nil {
				return err
			}
			if _, err := conn.ExecContext(ctx, `INSERT INTO waves(goal_id,wave_num,run_gen,conversation_id,status,started_at) VALUES(?,?,?,?,?,?)`, g.ID, wave, sess.RunGen, sess.ConversationID, WaveActive, now); err != nil {
				return err
			}
		}
		_, err = conn.ExecContext(ctx, `INSERT INTO events(goal_id,wave_num,event_type,created_at) VALUES(?,?,?,?)`, g.ID, wave, event, now)
		return err
	})
}

// AttachSupervisor publishes ownership of an already-promoted generation
// without incrementing it a second time.
func (s *Store) AttachSupervisor(ctx context.Context, goalID, intent string, gen int64, pid, pgid int, ticks string) error {
	if pid <= 0 || intent == "" || gen < 1 {
		return ErrAdmissionLost
	}
	if ticks == "" {
		ticks = ProcessStartTicks(pid)
	}
	if ticks == "" {
		return ErrUnresolvedProcessOwnership
	}
	return s.withWriteTxCtx(ctx, func(ctx context.Context, conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `UPDATE goals SET supervisor_pid=?,supervisor_pgid=?,supervisor_start_ticks=?,updated_at=?
			WHERE id=? AND execution_mode='supervised' AND armed_binding_id='' AND status='active' AND admission_intent_id=? AND run_gen=? AND supervisor_pid=0`, pid, pgid, ticks, nowUTC(), goalID, intent, gen)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrAdmissionLost
		}
		_, err = conn.ExecContext(ctx, `INSERT INTO events(goal_id,wave_num,event_type,created_at) SELECT id,current_wave,'supervisor_started',? FROM goals WHERE id=?`, nowUTC(), goalID)
		return err
	})
}

// A failed new intent has no durable work. A failed resume preserves the old
// generation and its evidence but can never appear to have started a run.
func (s *Store) FailAdmission(ctx context.Context, goalID, intentID string) error {
	if intentID == "" {
		return ErrAdmissionLost
	}
	return s.withWriteTxCtx(ctx, func(ctx context.Context, conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, `DELETE FROM goals WHERE id=? AND status='starting' AND admission_intent_id=? AND run_gen=0 AND current_wave=0
			AND EXISTS(SELECT 1 FROM events WHERE goal_id=goals.id AND event_type='goal_created' AND json_valid(data_json) AND json_extract(data_json,'$.admission_intent_id')=goals.admission_intent_id)`, goalID, intentID); err != nil {
			return err
		}
		_, err := conn.ExecContext(ctx, `UPDATE goals SET status='paused',admission_intent_id='',admission_expires_at='',updated_at=? WHERE id=? AND status='starting' AND admission_intent_id=?`, nowUTC(), goalID, intentID)
		return err
	})
}

func (s *Store) ExpireAdmissions(ctx context.Context, now time.Time) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id,admission_intent_id,admission_expires_at FROM goals WHERE status='starting'`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var expired [][2]string
	for rows.Next() {
		var id, intent, expiry string
		if err := rows.Scan(&id, &intent, &expiry); err != nil {
			return err
		}
		until, err := time.Parse(time.RFC3339Nano, expiry)
		if err != nil {
			return err
		}
		if !now.Before(until) {
			expired = append(expired, [2]string{id, intent})
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, entry := range expired {
		if err := s.FailAdmission(ctx, entry[0], entry[1]); err != nil {
			return err
		}
	}
	return nil
}
