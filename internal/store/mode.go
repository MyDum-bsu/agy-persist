package store

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"os"
	"time"
)

type ExecutionMode string

const (
	ModeSupervised = "supervised"
	ModeInSession  = "in_session"
	ModeUnknown    = "unknown"
	StatusStarting = "starting"
)

var (
	ErrModeMismatch = errors.New("execution mode or armed binding mismatch")
	ErrArmedTimeout = errors.New("in-session verify_timeout must not exceed 150 seconds")
)

// ReconcileMode is explicit and one-way. It never changes permission consent.
func (s *Store) ReconcileMode(goalID string, targetMode ExecutionMode) error {
	if targetMode != ModeSupervised && targetMode != ModeInSession {
		return ErrModeMismatch
	}
	return s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `UPDATE goals SET execution_mode=?,updated_at=? WHERE id=? AND execution_mode='unknown' AND armed_binding_id=''`, targetMode, nowUTC(), goalID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrModeMismatch
		}
		_, err = conn.ExecContext(ctx, `INSERT INTO events(goal_id,wave_num,event_type,message,created_at) SELECT id,current_wave,'mode_reconciled',?,? FROM goals WHERE id=?`, targetMode, nowUTC(), goalID)
		return err
	})
}

func (s *Store) ValidateArmedBinding(g *Goal, sess *ArmedSession) error {
	if g == nil || sess == nil || g.ExecutionMode != ModeInSession || sess.Mode != ModeInSession ||
		g.ID != sess.GoalID || g.RunGen != sess.RunGen || g.CurrentWave != sess.Wave ||
		g.ArmedBindingID == "" || g.ArmedBindingID != sess.BindingID || g.ArmedAtUnixNS <= 0 || g.ArmedAtUnixNS != sess.ArmedAtUnixNS ||
		g.RunToken == "" || subtle.ConstantTimeCompare([]byte(g.RunToken), []byte(sess.RunToken)) != 1 ||
		!SameWorkspacePath(s.dbPath, sess.DBPath) || !SameWorkspacePath(g.Cwd, sess.Cwd) {
		return ErrModeMismatch
	}
	w, err := s.GetWave(g.ID, g.CurrentWave)
	if err != nil {
		return err
	}
	if w.RunGen != g.RunGen || w.ConversationID != sess.ConversationID || (g.Status == StatusActive && w.Status != WaveActive) {
		return ErrModeMismatch
	}
	return nil
}

// ArmGoal and RearmGoal use the same two-phase publication sequence. Hooks
// cannot authenticate the new registry file until the matching DB commit.
func (s *Store) ArmGoal(ctx context.Context, stateDir string, p CreateGoalParams, convID string) (*Goal, error) {
	if err := ValidateConversationID(convID); err != nil {
		return nil, err
	}
	if p.VerifyTimeoutSec > 150 {
		return nil, ErrArmedTimeout
	}
	if p.MaxWaves <= 0 {
		p.MaxWaves = 1
	}
	if p.MaxContinuationsPerWave <= 0 {
		p.MaxContinuationsPerWave = 15
	}
	p.Yolo, p.UseNativeGoal = false, false
	return s.arm(ctx, stateDir, convID, p, nil, ResumeOverrides{})
}

func (s *Store) RearmGoal(ctx context.Context, stateDir, goalID, convID string, opts ResumeOverrides) (*Goal, error) {
	if err := ValidateConversationID(convID); err != nil {
		return nil, err
	}
	g, err := s.GetGoal(goalID)
	if err != nil {
		return nil, err
	}
	if g.ExecutionMode != ModeInSession || g.Status != StatusPaused || opts.Yolo != nil {
		return nil, ErrModeMismatch
	}
	if opts.VerifyTimeoutSec > 150 || (opts.VerifyTimeoutSec <= 0 && g.VerifyTimeoutSec > 150) {
		return nil, ErrArmedTimeout
	}
	if g.CurrentWave > 0 {
		w, err := s.GetWave(g.ID, g.CurrentWave)
		if err != nil {
			return nil, err
		}
		if w.RunGen != g.RunGen || w.ConversationID != convID {
			return nil, ErrModeMismatch
		}
	}
	return s.arm(ctx, stateDir, convID, CreateGoalParams{Cwd: g.Cwd}, g, opts)
}

func (s *Store) arm(ctx context.Context, stateDir, convID string, p CreateGoalParams, previous *Goal, opts ResumeOverrides) (*Goal, error) {
	if PathWithinDir(stateDir, p.Cwd) || PathWithinDir(s.dbPath, p.Cwd) {
		return nil, ErrInvalidPath
	}
	workspace, err := AcquireWorkspaceLockContext(ctx, stateDir, p.Cwd)
	if err != nil {
		return nil, err
	}
	defer workspace.Release()
	armed, err := AcquireArmedLockContext(ctx, stateDir, convID)
	if err != nil {
		return nil, err
	}
	defer armed.Release()
	old, err := LoadArmedSession(stateDir, convID)
	if err == nil {
		if previous == nil || s.ValidateArmedBinding(previous, old) != nil {
			return nil, ErrModeMismatch
		}
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	var g *Goal
	if previous == nil {
		g, err = s.beginNewAdmission(ctx, p, ModeInSession)
	} else {
		g, err = s.beginExistingAdmission(ctx, previous)
	}
	if err != nil {
		return nil, err
	}
	claim, err := s.claimWorkspace(workspace, g)
	if err != nil {
		return nil, errors.Join(err, s.FailAdmission(ctx, g.ID, g.AdmissionIntentID))
	}
	now := time.Now().UTC()
	token, err := generateRunToken()
	sess := ArmedSession{GoalID: g.ID, RunGen: g.AdmissionPrevGen + 1, RunToken: token, Wave: g.CurrentWave + 1, Mode: ModeInSession,
		Cwd: g.Cwd, DBPath: s.dbPath, ConversationID: convID, BindingID: newUUIDv4(), ArmedAtUnixNS: now.UnixNano(), ArmedAt: now.Format(time.RFC3339Nano)}
	if err == nil {
		_, err = armed.Save(sess)
	}
	if err == nil {
		err = s.promote(ctx, g, sess, opts)
	}
	if err != nil {
		_, rmErr := armed.RemoveIfMatches(g.ID, sess.RunGen, sess.BindingID)
		return nil, errors.Join(err, rmErr, s.FailAdmission(ctx, g.ID, g.AdmissionIntentID), os.Remove(claim))
	}
	return s.GetGoal(g.ID)
}

// DisarmGoal pauses the bound chat, never the interactive agy process. Hold the
// gate until cleanup is confirmed. A failed kill leaves its durable evidence.
func (s *Store) DisarmGoal(ctx context.Context, stateDir, goalID, convID string) (*Goal, error) {
	g, err := s.GetGoal(goalID)
	if err != nil {
		return nil, err
	}
	if g.ExecutionMode != ModeInSession || g.Status != StatusActive {
		return nil, ErrModeMismatch
	}
	workspace, err := AcquireWorkspaceLockContext(ctx, stateDir, g.Cwd)
	if err != nil {
		return nil, err
	}
	defer workspace.Release()
	armed, err := acquireArmedLock(ctx, stateDir, convID, false)
	if err != nil {
		return nil, err
	}
	defer armed.Release()
	sess, err := LoadArmedSession(stateDir, convID)
	if err != nil {
		return nil, err
	}
	if err := s.ValidateArmedBinding(g, sess); err != nil {
		return nil, err
	}
	gate, err := AcquireVerifyGateLockContext(ctx, stateDir, g.ID)
	if err != nil {
		return nil, err
	}
	defer gate.Release()
	snaps, err := s.RevokeAndSnapshotVerifiers(ctx, g.ID, g.RunGen, g.ArmedBindingID, StatusPaused, "goal_disarmed")
	if err != nil {
		return nil, err
	}
	if err := s.TerminateVerifiers(ctx, snaps); err != nil {
		return nil, err
	}
	if removed, err := armed.RemoveIfMatches(g.ID, g.RunGen, g.ArmedBindingID); err != nil || !removed {
		return nil, errors.Join(ErrModeMismatch, err)
	}
	if g.AdmissionIntentID != "" {
		if err := s.ReleaseClaim(workspace, g.ID, g.AdmissionIntentID); err != nil {
			return nil, err
		}
	}
	return s.GetGoal(g.ID)
}
