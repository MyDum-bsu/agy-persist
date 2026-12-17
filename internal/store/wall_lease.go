package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var ErrInvalidWallLease = errors.New("invalid or already open wall lease")

// BeginWallLease snapshots the committed watermark, not an elapsed-time delta.
// A second begin must never reset the base of an unreconciled lease.
func (s *Store) BeginWallLease(goalID string, gen int64, now, deadline time.Time, bootID string) error {
	return s.BeginWallLeaseContext(context.Background(), goalID, gen, now, deadline, bootID)
}

func (s *Store) BeginWallLeaseContext(ctx context.Context, goalID string, gen int64, now, deadline time.Time, bootID string) error {
	if now.IsZero() || !deadline.After(now) || gen <= 0 || bootID == "" {
		return ErrInvalidWallLease
	}
	return s.withWriteTxCtx(ctx, func(ctx context.Context, conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `UPDATE goals SET active_lease_base_wall_sec=wall_seconds,
			active_lease_started_at=?,active_lease_deadline_at=?,active_lease_gen=run_gen,active_lease_boot_id=?,updated_at=?
			WHERE id=? AND run_gen=? AND status IN ('active','usage_limited') AND active_lease_started_at=''
			AND (wall_budget_sec<=0 OR wall_seconds<wall_budget_sec)`, now.UTC().Format(time.RFC3339Nano), deadline.UTC().Format(time.RFC3339Nano), bootID, nowUTC(), goalID, gen)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			var started string
			var exhausted bool
			if err := conn.QueryRowContext(ctx, `SELECT active_lease_started_at,wall_budget_sec>0 AND wall_seconds>=wall_budget_sec FROM goals WHERE id=? AND run_gen=?`, goalID, gen).Scan(&started, &exhausted); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if started != "" {
				return ErrInvalidWallLease
			}
			if exhausted {
				return ErrWallBudgetExceeded
			}
			return ErrStaleGeneration
		}
		return nil
	})
}

func (s *Store) SyncWallLease(goalID string, gen int64, elapsed time.Duration) error {
	return s.SyncWallLeaseContext(context.Background(), goalID, gen, elapsed)
}
func (s *Store) SyncWallLeaseContext(ctx context.Context, goalID string, gen int64, elapsed time.Duration) error {
	return s.updateWallLease(ctx, goalID, gen, elapsed, false)
}
func (s *Store) CloseWallLease(goalID string, gen int64, elapsed time.Duration) error {
	return s.CloseWallLeaseContext(context.Background(), goalID, gen, elapsed)
}
func (s *Store) CloseWallLeaseContext(ctx context.Context, goalID string, gen int64, elapsed time.Duration) error {
	return s.updateWallLease(ctx, goalID, gen, elapsed, true)
}

func (s *Store) updateWallLease(ctx context.Context, goalID string, gen int64, elapsed time.Duration, closeLease bool) error {
	if elapsed < 0 {
		return ErrInvalidWallLease
	}
	return s.withWriteTxCtx(ctx, func(ctx context.Context, conn *sql.Conn) error {
		return exactUpdate(ctx, conn, `UPDATE goals SET wall_seconds=MAX(wall_seconds,active_lease_base_wall_sec+?),
			active_lease_started_at=CASE WHEN ? THEN '' ELSE active_lease_started_at END,updated_at=?
			WHERE id=? AND run_gen=? AND active_lease_gen=? AND active_lease_started_at!=''`, elapsed.Seconds(), closeLease, nowUTC(), goalID, gen, gen)
	})
}

// ReconcileWallLease is called under the workspace lock before resuming a
// crashed generation. Never infer a start time from updated_at or usage rows.
func (s *Store) ReconcileWallLease(goalID string, now time.Time, currentBootID string) error {
	return s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		g, err := scanGoal(conn.QueryRowContext(ctx, `SELECT `+goalColumns+` FROM goals WHERE id=?`, goalID))
		if err != nil {
			return err
		}
		if g.ActiveLeaseStartedAt == "" {
			return nil
		}
		started, err := time.Parse(time.RFC3339Nano, g.ActiveLeaseStartedAt)
		if err != nil {
			return ErrInvalidWallLease
		}
		deadline, err := time.Parse(time.RFC3339Nano, g.ActiveLeaseDeadlineAt)
		if err != nil || !deadline.After(started) {
			return ErrInvalidWallLease
		}
		uncertain := currentBootID == "" || g.ActiveLeaseBootID == "" || g.ActiveLeaseBootID != currentBootID || now.Before(started) || g.ActiveLeaseGen != g.RunGen
		conservative := min(max(now.Sub(started), 0), deadline.Sub(started))
		if uncertain {
			conservative = deadline.Sub(started)
		}
		if err := exactUpdate(ctx, conn, `UPDATE goals SET wall_seconds=MAX(wall_seconds,active_lease_base_wall_sec+?),active_lease_started_at='',updated_at=? WHERE id=?`, conservative.Seconds(), nowUTC(), goalID); err != nil {
			return err
		}
		var exhausted bool
		if err := conn.QueryRowContext(ctx, `SELECT wall_budget_sec>0 AND wall_seconds>=wall_budget_sec FROM goals WHERE id=?`, goalID).Scan(&exhausted); err != nil {
			return err
		}
		if !uncertain && !exhausted {
			return nil
		}
		reason := "wall budget exhausted during lease recovery"
		if uncertain {
			reason = "wall lease uncertain after reboot or clock rollback"
		}
		if err := exactUpdate(ctx, conn, `UPDATE goals SET status=?,last_verify_summary=?,settlement_epoch=settlement_epoch+1 WHERE id=?`, StatusBudgetLimited, reason, goalID); err != nil {
			return err
		}
		if err := revokePending(ctx, conn, g.ID, g.RunGen, g.CurrentWave); err != nil {
			return err
		}
		_, err = conn.ExecContext(ctx, `INSERT INTO events(goal_id,wave_num,event_type,message,created_at) VALUES(?,?,'wall_lease_budget_limited',?,?)`, goalID, g.CurrentWave, reason, nowUTC())
		return err
	})
}
