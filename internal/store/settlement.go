package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"agy-persistent/internal/safety"
)

// DeterministicDeliveryKey uses an unambiguous tuple, not concatenation. The
// transcript key includes path, size and mtime_ns, or "none" if unreadable.
func DeterministicDeliveryKey(execNum int, terminationReason string, fullyIdle, continuationActive bool, errText, transcriptKey string) string {
	if execNum > 0 {
		return fmt.Sprintf("exec:%d", execNum)
	}
	b, _ := json.Marshal([]any{terminationReason, fullyIdle, continuationActive, errText, transcriptKey})
	return fmt.Sprintf("zero:%x", sha256.Sum256(b))
}

// This is the sole current-epoch predicate. Call it on the authoritative row
// and goal read in the SAME transaction, never on a cached reservation alone.
func isSettlementCurrent(goal *Goal, row *StopExecutionRecord) bool {
	return goal.RunGen == row.RunGen && goal.Status == StatusActive && goal.SettlementEpoch == row.SettlementEpoch && goal.ArmedBindingID == row.BindingID && !row.Revoked
}

const stopWhere = `goal_id=? AND run_gen=? AND wave_num=? AND binding_id=? AND delivery_key=?`
const stopColumns = `goal_id,run_gen,wave_num,binding_id,delivery_key,execution_num,settlement_epoch,revoked,attempt_id,
 decision,reason,owner_pid,owner_start_ticks,deadline_at,verify_pid,verify_pgid,verify_start_ticks,verify_job_name`

func (r StopExecutionRecord) key() []any {
	return []any{r.GoalID, r.RunGen, r.WaveNum, r.BindingID, r.DeliveryKey}
}
func (r StopExecutionRecord) process() ProcessIdentity {
	return ProcessIdentity{PID: r.VerifyPID, PGID: r.VerifyPGID, StartTicks: r.VerifyStartTicks, JobName: r.VerifyJobName}
}
func (r StopExecutionRecord) snapshot() ProcessSnapshot {
	return ProcessSnapshot{VerifyPID: r.VerifyPID, VerifyPGID: r.VerifyPGID, VerifyStartTicks: r.VerifyStartTicks, JobName: r.VerifyJobName, Slot: r}
}
func scanStop(scanner interface{ Scan(...any) error }) (StopExecutionRecord, error) {
	var r StopExecutionRecord
	err := scanner.Scan(&r.GoalID, &r.RunGen, &r.WaveNum, &r.BindingID, &r.DeliveryKey, &r.ExecutionNum, &r.SettlementEpoch, &r.Revoked, &r.AttemptID,
		&r.Decision, &r.Reason, &r.OwnerPID, &r.OwnerStartTicks, &r.DeadlineAt, &r.VerifyPID, &r.VerifyPGID, &r.VerifyStartTicks, &r.VerifyJobName)
	return r, err
}

func loadStop(ctx context.Context, q rowQuerier, ref StopExecutionRecord) (StopExecutionRecord, error) {
	return scanStop(q.QueryRowContext(ctx, `SELECT `+stopColumns+` FROM stop_executions WHERE `+stopWhere, ref.key()...))
}

func settlementHead(ctx context.Context, q rowQuerier, ref StopExecutionRecord) (*Goal, *Wave, error) {
	g, err := scanGoal(q.QueryRowContext(ctx, `SELECT `+goalColumns+` FROM goals WHERE id=?`, ref.GoalID))
	if err != nil {
		return nil, nil, err
	}
	if ref.RunGen < 1 || ref.WaveNum < 1 || g.CurrentWave != ref.WaveNum {
		return nil, nil, ErrStaleGeneration
	}
	w, err := scanWave(q.QueryRowContext(ctx, `SELECT `+waveColumns+` FROM waves WHERE goal_id=? AND wave_num=?`, ref.GoalID, ref.WaveNum))
	if errors.Is(err, ErrNotFound) {
		return nil, nil, ErrStaleGeneration
	}
	if err != nil {
		return nil, nil, err
	}
	if w.RunGen != ref.RunGen || w.Status != WaveActive {
		return nil, nil, ErrStaleGeneration
	}
	return g, w, nil
}

func (s *Store) HasExecutionNumInPriorBinding(ctx context.Context, goalID string, gen int64, bindingID string, execNum int) (bool, error) {
	if execNum <= 0 {
		return false, nil
	}
	var found bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM stop_executions WHERE goal_id=? AND execution_num=? AND (run_gen<? OR (run_gen=? AND binding_id!=?)))`, goalID, execNum, gen, gen, bindingID).Scan(&found)
	return found, err
}

func (s *Store) HasStopInCurrentBinding(ctx context.Context, goalID string, gen int64, bindingID string) (bool, error) {
	var found bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM stop_executions WHERE goal_id=? AND run_gen=? AND binding_id=?)`, goalID, gen, bindingID).Scan(&found)
	return found, err
}

func checkDeadline(deadline time.Time) error {
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return ErrStopDeadlineExceeded
	}
	return nil
}

func exactUpdate(ctx context.Context, conn *sql.Conn, stmt string, args ...any) error {
	res, err := conn.ExecContext(ctx, stmt, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrStaleGeneration
	}
	return nil
}

// Snapshot even previously revoked rows until confirmed cleanup has cleared
// their identities. Never discard unresolved evidence on a later supersession.
func verifierSnapshots(ctx context.Context, conn *sql.Conn, g *Goal) ([]ProcessSnapshot, error) {
	rows, err := conn.QueryContext(ctx, `SELECT `+stopColumns+` FROM stop_executions WHERE goal_id=? AND run_gen=? AND wave_num=?
	 AND (verify_pid!=0 OR verify_pgid!=0 OR verify_job_name!='')`, g.ID, g.RunGen, g.CurrentWave)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var snaps []ProcessSnapshot
	for rows.Next() {
		r, err := scanStop(rows)
		if err != nil {
			return nil, err
		}
		snaps = append(snaps, r.snapshot())
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	outer := OuterVerifySlot(g)
	err = conn.QueryRowContext(ctx, `SELECT verify_pid,verify_pgid,verify_start_ticks,verify_job_name FROM waves WHERE goal_id=? AND run_gen=? AND wave_num=?`, g.ID, g.RunGen, g.CurrentWave).Scan(&outer.VerifyPID, &outer.VerifyPGID, &outer.VerifyStartTicks, &outer.VerifyJobName)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if outer.process() != (ProcessIdentity{}) {
		snaps = append(snaps, outer.snapshot())
	}
	return snaps, nil
}

func revokePending(ctx context.Context, conn *sql.Conn, id string, gen int64, wave int) error {
	_, err := conn.ExecContext(ctx, `UPDATE stop_executions SET revoked=1 WHERE goal_id=? AND run_gen=? AND wave_num=? AND decision IN ('pending','') AND revoked=0`, id, gen, wave)
	return err
}

func newStop(ctx context.Context, conn *sql.Conn, g *Goal, ref StopExecutionRecord) (StopExecutionRecord, []ProcessSnapshot, error) {
	if ref.RunGen != g.RunGen || ref.BindingID != g.ArmedBindingID || g.Status != StatusActive || !matchesStopMode(g, ref.BindingID != "") {
		return ref, nil, ErrStaleGeneration
	}
	snaps, err := verifierSnapshots(ctx, conn, g)
	if err != nil {
		return ref, nil, err
	}
	if err := revokePending(ctx, conn, g.ID, g.RunGen, g.CurrentWave); err != nil {
		return ref, nil, err
	}
	if err := exactUpdate(ctx, conn, `UPDATE goals SET settlement_epoch=settlement_epoch+1 WHERE id=?`, g.ID); err != nil {
		return ref, nil, err
	}
	g.SettlementEpoch++
	r := StopExecutionRecord{GoalID: g.ID, RunGen: g.RunGen, WaveNum: g.CurrentWave, ExecutionNum: ref.ExecutionNum, BindingID: g.ArmedBindingID,
		DeliveryKey: ref.DeliveryKey, SettlementEpoch: g.SettlementEpoch, AttemptID: newUUIDv4(), Decision: "pending", OwnerPID: ref.OwnerPID, OwnerStartTicks: ref.OwnerStartTicks, DeadlineAt: ref.DeadlineAt}
	_, err = conn.ExecContext(ctx, `INSERT INTO stop_executions(goal_id,run_gen,wave_num,binding_id,delivery_key,execution_num,settlement_epoch,attempt_id,decision,owner_pid,owner_start_ticks,deadline_at,created_at)
		VALUES(?,?,?,?,?,?,?,?,'pending',?,?,?,?)`, r.GoalID, r.RunGen, r.WaveNum, r.BindingID, r.DeliveryKey, r.ExecutionNum, r.SettlementEpoch, r.AttemptID, r.OwnerPID, r.OwnerStartTicks, r.DeadlineAt, nowUTC())
	return r, snaps, err
}

func reservation(r StopExecutionRecord, owned bool, snaps []ProcessSnapshot) StopReservation {
	return StopReservation{Record: r, PriorVerifiers: snaps, Reserved: owned, Pending: !owned && r.Decision == "pending", Decision: r.Decision, Reason: r.Reason, OwnerPID: r.OwnerPID, OwnerStartTicks: r.OwnerStartTicks, DeadlineAt: r.DeadlineAt}
}

// ReserveStopDelivery is called under the gate lock. The caller must terminate
// PriorVerifiers before releasing the gate or launching a replacement. Reclaim
// observes liveness and waits for an orphan exclusively OUTSIDE SQLite.
func (s *Store) ReserveStopDelivery(ctx context.Context, ref StopExecutionRecord, deadline time.Time) (StopReservation, error) {
	if ref.DeliveryKey == "" || ref.ExecutionNum < 0 || (ref.ExecutionNum > 0 && ref.DeliveryKey != fmt.Sprintf("exec:%d", ref.ExecutionNum)) {
		return StopReservation{}, ErrStaleGeneration
	}
	if err := checkDeadline(deadline); err != nil {
		return StopReservation{}, err
	}
	if ref.OwnerPID <= 0 {
		return StopReservation{}, ErrStaleGeneration
	}
	if ref.OwnerStartTicks == "" {
		ref.OwnerStartTicks = ProcessStartTicks(ref.OwnerPID)
	}
	ref.DeadlineAt = ""
	if !deadline.IsZero() {
		ref.DeadlineAt = deadline.UTC().Format(time.RFC3339Nano)
	}
	var abandoned *StopExecutionRecord
	for range 4 {
		var result StopReservation
		err := s.withWriteTxCtx(ctx, func(ctx context.Context, conn *sql.Conn) error {
			if err := checkDeadline(deadline); err != nil {
				return err
			}
			g, _, err := settlementHead(ctx, conn, ref)
			if err != nil {
				return err
			}
			r, err := loadStop(ctx, conn, ref)
			if errors.Is(err, sql.ErrNoRows) {
				if abandoned != nil {
					return ErrStaleGeneration
				}
				r, snaps, err := newStop(ctx, conn, g, ref)
				if err != nil {
					return err
				}
				result = reservation(r, true, snaps)
				return checkDeadline(deadline)
			}
			if err != nil {
				return err
			}
			if !isSettlementCurrent(g, &r) || r.ExecutionNum != ref.ExecutionNum {
				return ErrStaleGeneration
			}
			if r.Decision != "pending" || abandoned == nil || r != *abandoned {
				result = reservation(r, false, nil)
				return nil
			}
			// Same owner, epoch and exact verifier as before our out-of-tx cleanup.
			args := append([]any{ref.OwnerPID, ref.OwnerStartTicks, ref.DeadlineAt, nowUTC()}, r.key()...)
			if err := exactUpdate(ctx, conn, `UPDATE stop_executions SET owner_pid=?,owner_start_ticks=?,deadline_at=?,created_at=?,verify_pid=0,verify_pgid=0,verify_start_ticks='',verify_job_name='' WHERE `+stopWhere, args...); err != nil {
				return err
			}
			r.OwnerPID, r.OwnerStartTicks, r.DeadlineAt = ref.OwnerPID, ref.OwnerStartTicks, ref.DeadlineAt
			r.VerifyPID, r.VerifyPGID, r.VerifyStartTicks, r.VerifyJobName = 0, 0, "", ""
			snaps, err := verifierSnapshots(ctx, conn, g)
			if err != nil {
				return err
			}
			result = reservation(r, true, snaps)
			return checkDeadline(deadline)
		})
		if err != nil {
			return StopReservation{}, err
		}
		if !result.Pending || !IsProcessConfirmedDead(result.OwnerPID, result.OwnerStartTicks) {
			return result, nil
		}
		abandoned = &result.Record
		if abandoned.process() != (ProcessIdentity{}) {
			if err := TerminateVerifyProcess(ctx, abandoned.snapshot()); err != nil {
				return StopReservation{}, err
			}
		}
	}
	return StopReservation{}, ErrStopInFlight
}

// GetStopDelivery returns noop rather than a stale continuation. Process fields
// remain visible for diagnostics, but a superseded row cannot be reclaimed.
func (s *Store) GetStopDelivery(ctx context.Context, ref StopExecutionRecord) (StopExecutionRecord, bool, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return StopExecutionRecord{}, false, err
	}
	defer tx.Rollback()
	r, err := loadStop(ctx, tx, ref)
	if errors.Is(err, sql.ErrNoRows) {
		return StopExecutionRecord{}, false, nil
	}
	if err != nil {
		return StopExecutionRecord{}, false, err
	}
	g, _, err := settlementHead(ctx, tx, r)
	if err != nil && !errors.Is(err, ErrStaleGeneration) {
		return StopExecutionRecord{}, false, err
	}
	if err != nil || !isSettlementCurrent(g, &r) || (ref.AttemptID != "" && ref.AttemptID != r.AttemptID) {
		r.Decision, r.Reason = "noop", ""
	}
	return r, true, nil
}

func (s *Store) ReleasePendingDelivery(ctx context.Context, ref StopExecutionRecord) error {
	return s.withWriteTxCtx(ctx, func(ctx context.Context, conn *sql.Conn) error {
		g, _, err := settlementHead(ctx, conn, ref)
		if err != nil {
			return err
		}
		r, err := loadStop(ctx, conn, ref)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if !isSettlementCurrent(g, &r) || !ownsPending(ref, r) || r.process() != (ProcessIdentity{}) {
			return ErrStaleGeneration
		}
		return exactUpdate(ctx, conn, `DELETE FROM stop_executions WHERE `+stopWhere, r.key()...)
	})
}

func ownsPending(ref, r StopExecutionRecord) bool {
	return r.Decision == "pending" && ref.OwnerPID == r.OwnerPID && ref.OwnerStartTicks == r.OwnerStartTicks &&
		(ref.AttemptID == "" || ref.AttemptID == r.AttemptID) && (ref.SettlementEpoch == 0 || ref.SettlementEpoch == r.SettlementEpoch)
}

// Binding, epoch and revocation are checked before either deduplication or
// mutation. Only the legacy ownerless synchronous API can create a row here.
func stopForCommit(ctx context.Context, conn *sql.Conn, g *Goal, ref StopExecutionRecord) (StopExecutionRecord, error) {
	r, err := loadStop(ctx, conn, ref)
	if errors.Is(err, sql.ErrNoRows) && g.ExecutionMode == ModeSupervised && ref.OwnerPID == 0 && ref.AttemptID == "" && ref.SettlementEpoch == 0 {
		var snaps []ProcessSnapshot
		r, snaps, err = newStop(ctx, conn, g, ref)
		if err == nil && len(snaps) > 0 {
			return r, ErrVerifySlotOccupied
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrStaleGeneration
	}
	if err != nil {
		return r, err
	}
	if !isSettlementCurrent(g, &r) || r.ExecutionNum != ref.ExecutionNum {
		return r, ErrStaleGeneration
	}
	if r.Decision == "pending" {
		if !ownsPending(ref, r) || r.process() != (ProcessIdentity{}) {
			return r, ErrStaleGeneration
		}
		if ref.AttemptID != "" {
			if err := ensureNoOtherVerifier(ctx, conn, r); err != nil {
				return r, err
			}
		}
		if err := stopDeadline(r); err != nil {
			return r, err
		}
	}
	return r, nil
}

func stopDeadline(r StopExecutionRecord) error {
	if r.DeadlineAt == "" {
		return nil
	}
	deadline, err := time.Parse(time.RFC3339Nano, r.DeadlineAt)
	if err != nil {
		return err
	}
	return checkDeadline(deadline)
}

func finishStop(ctx context.Context, conn *sql.Conn, r StopExecutionRecord, decision, reason, fp, hash string, turns int, deadline time.Time) error {
	if err := exactUpdate(ctx, conn, `UPDATE stop_executions SET decision=?,reason=? WHERE `+stopWhere, append([]any{decision, reason}, r.key()...)...); err != nil {
		return err
	}
	if err := exactUpdate(ctx, conn, `UPDATE waves SET last_stop_attempt_id=?,last_stop_turns=MAX(?,num_turns),last_stop_fp=?,last_stop_error_hash=? WHERE goal_id=? AND run_gen=? AND wave_num=?`, r.AttemptID, turns, fp, hash, r.GoalID, r.RunGen, r.WaveNum); err != nil {
		return err
	}
	if err := stopDeadline(r); err != nil {
		return err
	}
	return checkDeadline(deadline)
}

const clearLastErrorSQL = `last_error_hash='',last_error_tail='',no_progress_streak=0,unknown_progress_streak=0`

// OuterVerifySlot uses an empty delivery key to distinguish the supervised
// wave slot from a hook slot. Capture the epoch before launching the plan.
func OuterVerifySlot(g *Goal) StopExecutionRecord {
	return StopExecutionRecord{GoalID: g.ID, RunGen: g.RunGen, WaveNum: g.CurrentWave, SettlementEpoch: g.SettlementEpoch, BindingID: g.ArmedBindingID}
}

func checkVerifySlot(ctx context.Context, q rowQuerier, ref StopExecutionRecord) (ProcessIdentity, error) {
	g, w, err := settlementHead(ctx, q, ref)
	if err != nil {
		return ProcessIdentity{}, err
	}
	if ref.DeliveryKey == "" {
		if !matchesStopMode(g, false) || !isSettlementCurrent(g, &ref) {
			return ProcessIdentity{}, ErrStaleGeneration
		}
		return ProcessIdentity{PID: w.VerifyPID, PGID: w.VerifyPGID, StartTicks: w.VerifyStartTicks, JobName: w.VerifyJobName}, nil
	}
	r, err := loadStop(ctx, q, ref)
	if errors.Is(err, sql.ErrNoRows) {
		return ProcessIdentity{}, ErrStaleGeneration
	}
	if err != nil {
		return ProcessIdentity{}, err
	}
	if !isSettlementCurrent(g, &r) || !ownsPending(ref, r) {
		return ProcessIdentity{}, ErrStaleGeneration
	}
	if err := stopDeadline(r); err != nil {
		return ProcessIdentity{}, err
	}
	return r.process(), nil
}

// Any retained identity blocks a new launch, including a revoked verifier
// whose previous owner could not confirm termination. The command's own slot
// is excluded because confirmation happens after registration.
func ensureNoOtherVerifier(ctx context.Context, q rowQuerier, ref StopExecutionRecord) error {
	var occupied bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM stop_executions WHERE goal_id=?1 AND (verify_pid!=0 OR verify_pgid!=0 OR verify_job_name!='')
		AND NOT (run_gen=?2 AND wave_num=?3 AND binding_id=?4 AND delivery_key=?5)
		UNION ALL SELECT 1 FROM waves WHERE goal_id=?1 AND (verify_pid!=0 OR verify_pgid!=0 OR verify_job_name!='')
		AND NOT (run_gen=?2 AND wave_num=?3 AND ?5=''))`, ref.key()...).Scan(&occupied)
	if err != nil {
		return err
	}
	if occupied {
		return ErrVerifySlotOccupied
	}
	return nil
}

func (s *Store) verifyRead(ctx context.Context, ref StopExecutionRecord) (ProcessIdentity, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ProcessIdentity{}, err
	}
	defer tx.Rollback()
	cur, err := checkVerifySlot(ctx, tx, ref)
	if err != nil {
		return cur, err
	}
	return cur, ensureNoOtherVerifier(ctx, tx, ref)
}

// CheckVerifyCurrent runs before every spawn. ConfirmVerifyRelease runs after
// registration, inside the caller's per-goal gate lock, before OS release.
func (s *Store) CheckVerifyCurrent(ctx context.Context, ref StopExecutionRecord) error {
	cur, err := s.verifyRead(ctx, ref)
	if err != nil {
		return err
	}
	if cur != (ProcessIdentity{}) {
		return ErrVerifySlotOccupied
	}
	return nil
}

func (s *Store) ConfirmVerifyRelease(ctx context.Context, ref StopExecutionRecord, proc ProcessIdentity) error {
	cur, err := s.verifyRead(ctx, ref)
	if err != nil {
		return err
	}
	if cur == (ProcessIdentity{}) || cur != proc {
		return ErrStaleGeneration
	}
	return nil
}

func (s *Store) RegisterVerifyProcess(ctx context.Context, ref StopExecutionRecord, proc ProcessIdentity) error {
	return s.registerVerifyProcess(ctx, ref, proc, true)
}

func (s *Store) registerVerifyProcess(ctx context.Context, ref StopExecutionRecord, proc ProcessIdentity, requireExclusive bool) error {
	if proc.PID <= 1 || (proc.JobName == "" && (proc.PGID <= 1 || proc.StartTicks == "")) {
		return ErrUnresolvedProcessOwnership
	}
	return s.withWriteTxCtx(ctx, func(ctx context.Context, conn *sql.Conn) error {
		cur, err := checkVerifySlot(ctx, conn, ref)
		if err != nil {
			return err
		}
		if cur != (ProcessIdentity{}) && cur != proc {
			return ErrVerifySlotOccupied
		}
		if requireExclusive {
			if err := ensureNoOtherVerifier(ctx, conn, ref); err != nil {
				return err
			}
		}
		const set = ` SET verify_pid=?,verify_pgid=?,verify_start_ticks=?,verify_job_name=? WHERE `
		args := []any{proc.PID, proc.PGID, proc.StartTicks, proc.JobName}
		if ref.DeliveryKey == "" {
			return exactUpdate(ctx, conn, `UPDATE waves`+set+`goal_id=? AND run_gen=? AND wave_num=?`, append(args, ref.GoalID, ref.RunGen, ref.WaveNum)...)
		}
		return exactUpdate(ctx, conn, `UPDATE stop_executions`+set+stopWhere, append(args, ref.key()...)...)
	})
}

// ClearVerifySlot is intentionally allowed after revocation, but only for the
// exact registered owner and identity. Never clear an unconfirmed process.
func (s *Store) ClearVerifySlot(ctx context.Context, ref StopExecutionRecord, proc ProcessIdentity) error {
	return s.withWriteTxCtx(ctx, func(ctx context.Context, conn *sql.Conn) error {
		const clear = ` SET verify_pid=0,verify_pgid=0,verify_start_ticks='',verify_job_name='' WHERE verify_pid=? AND verify_pgid=? AND verify_start_ticks=? AND verify_job_name=? AND `
		args := []any{proc.PID, proc.PGID, proc.StartTicks, proc.JobName}
		if ref.DeliveryKey == "" {
			return exactUpdate(ctx, conn, `UPDATE waves`+clear+`goal_id=? AND run_gen=? AND wave_num=?`, append(args, ref.GoalID, ref.RunGen, ref.WaveNum)...)
		}
		args = append(args, ref.OwnerPID, ref.OwnerStartTicks)
		return exactUpdate(ctx, conn, `UPDATE stop_executions`+clear+`owner_pid=? AND owner_start_ticks=? AND `+stopWhere, append(args, ref.key()...)...)
	})
}

// RevokeAndSnapshotVerifiers is the transaction half of cancel/pause. The
// caller holds gate_lock through TerminateVerifiers, never through a child wait
// inside SQLite. Empty status fences an epoch without changing disposition.
func (s *Store) RevokeAndSnapshotVerifiers(ctx context.Context, id string, gen int64, binding, status, reason string) ([]ProcessSnapshot, error) {
	switch status {
	case "", StatusCanceled, StatusPaused, StatusBlocked, StatusUsageLimited, StatusBudgetLimited, StatusFailed:
	default:
		return nil, ErrGoalNotActive
	}
	var snaps []ProcessSnapshot
	err := s.withWriteTxCtx(ctx, func(ctx context.Context, conn *sql.Conn) error {
		g, err := scanGoal(conn.QueryRowContext(ctx, `SELECT `+goalColumns+` FROM goals WHERE id=?`, id))
		if err != nil {
			return err
		}
		if g.RunGen != gen || g.Status != StatusActive || g.ArmedBindingID != binding || !matchesStopMode(g, binding != "") {
			return ErrStaleGeneration
		}
		snaps, err = verifierSnapshots(ctx, conn, g)
		if err != nil {
			return err
		}
		if err := revokePending(ctx, conn, id, gen, g.CurrentWave); err != nil {
			return err
		}
		now := nowUTC()
		if err := exactUpdate(ctx, conn, `UPDATE goals SET settlement_epoch=settlement_epoch+1,status=COALESCE(NULLIF(?,''),status),updated_at=? WHERE id=?`, status, now, id); err != nil {
			return err
		}
		event := "settlement_revoked"
		if status != "" {
			event = "goal_" + status
		}
		if reason == "goal_disarmed" && binding != "" && status == StatusPaused {
			event = reason
		}
		if status != "" && binding != "" {
			if err := exactUpdate(ctx, conn, `UPDATE waves SET status='interrupted',handoff_reason=?,ended_at=? WHERE goal_id=? AND run_gen=? AND wave_num=? AND status='active'`, event, now, id, gen, g.CurrentWave); err != nil {
				return err
			}
		}
		_, err = conn.ExecContext(ctx, `INSERT INTO events(goal_id,wave_num,event_type,message,created_at) VALUES(?,?,?,?,?)`, id, g.CurrentWave, event, safety.SanitizeText(reason), now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return snaps, nil
}

// TerminateVerifiers attempts every snapshot; any unresolved identity aborts
// the next launch and keeps that slot in the ledger for explicit recovery.
func (s *Store) TerminateVerifiers(ctx context.Context, snaps []ProcessSnapshot) error {
	var result error
	for _, snap := range snaps {
		if err := TerminateVerifyProcess(ctx, snap); err != nil {
			result = errors.Join(result, err)
			continue
		}
		if err := s.ClearVerifySlot(ctx, snap.Slot, snap.Slot.process()); err != nil && !errors.Is(err, ErrStaleGeneration) {
			result = errors.Join(result, err)
		}
	}
	return result
}

func (s *Store) ClearLastError(ctx context.Context, ref StopExecutionRecord) error {
	return s.withWriteTxCtx(ctx, func(ctx context.Context, conn *sql.Conn) error {
		if _, err := checkVerifySlot(ctx, conn, ref); err != nil {
			return err
		}
		return exactUpdate(ctx, conn, `UPDATE goals SET `+clearLastErrorSQL+` WHERE id=?`, ref.GoalID)
	})
}

// CommitStopPass derives the disposition from the authoritative mode, not
// from a user-supplied flag. A supervised pass is strictly provisional.
func (s *Store) CommitStopPass(ctx context.Context, ref StopExecutionRecord, fp string, turns int, deadline time.Time) (bool, error) {
	if ref.DeliveryKey == "" || ref.AttemptID == "" || ref.OwnerPID <= 0 || ref.SettlementEpoch <= 0 {
		return false, ErrStaleGeneration
	}
	return s.commitStopPass(ctx, ref, fp, turns, deadline, ref.BindingID != "")
}

func (s *Store) commitStopPass(ctx context.Context, ref StopExecutionRecord, fp string, turns int, deadline time.Time, inSession bool) (bool, error) {
	if err := checkDeadline(deadline); err != nil {
		return false, err
	}
	var dedup bool
	err := s.withWriteTxCtx(ctx, func(ctx context.Context, conn *sql.Conn) error {
		if err := checkDeadline(deadline); err != nil {
			return err
		}
		g, _, err := settlementHead(ctx, conn, ref)
		if err != nil {
			return err
		}
		if !matchesStopMode(g, inSession) {
			return ErrModeMismatch
		}
		r, err := stopForCommit(ctx, conn, g, ref)
		if err != nil {
			return err
		}
		dedup = r.Decision != "pending"
		if dedup {
			return nil
		}
		now := nowUTC()
		decision, summary, verdict := "provisional_pass", "PROVISIONAL_PASS (awaiting outer verify)", "provisional_pass"
		if inSession {
			decision, summary, verdict = "complete", "PASS", "pass"
			if err := exactUpdate(ctx, conn, `UPDATE waves SET status='completed',handoff_reason='verified',verify_passed=1,ended_at=? WHERE goal_id=? AND wave_num=?`, now, g.ID, g.CurrentWave); err != nil {
				return err
			}
			if err := exactUpdate(ctx, conn, `UPDATE goals SET status='complete',completed_at=?,settlement_epoch=settlement_epoch+1 WHERE id=?`, now, g.ID); err != nil {
				return err
			}
		}
		if err := exactUpdate(ctx, conn, `UPDATE waves SET hook_verify_passed=1,termination_reason='NO_TOOL_CALL' WHERE goal_id=? AND wave_num=?`, g.ID, g.CurrentWave); err != nil {
			return err
		}
		if err := exactUpdate(ctx, conn, `UPDATE goals SET `+clearLastErrorSQL+`,last_workspace_fp=?,last_verify_status=?,last_verify_exit_code=0,last_verify_summary=?,updated_at=? WHERE id=?`, fp, verdict, summary, now, g.ID); err != nil {
			return err
		}
		if err := attemptEvent(ctx, conn, r, "stop_verify_pass", summary, nil); err != nil {
			return err
		}
		if inSession {
			if err := attemptEvent(ctx, conn, r, "goal_complete", "In-session goal verified complete", nil); err != nil {
				return err
			}
		}
		return finishStop(ctx, conn, r, decision, "", fp, "", turns, deadline)
	})
	return dedup, err
}

func matchesStopMode(g *Goal, inSession bool) bool {
	if inSession {
		return g.ExecutionMode == ModeInSession && g.ArmedBindingID != ""
	}
	return g.ExecutionMode == ModeSupervised && g.ArmedBindingID == ""
}

func attemptEvent(ctx context.Context, conn *sql.Conn, r StopExecutionRecord, event, message string, data map[string]any) error {
	if data == nil {
		data = make(map[string]any)
	}
	data["attempt_id"], data["run_gen"] = r.AttemptID, r.RunGen
	payload, err := json.Marshal(data)
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, `INSERT INTO events(goal_id,wave_num,event_type,message,data_json,created_at) VALUES(?,?,?,?,?,?)`, r.GoalID, r.WaveNum, event, message, string(payload), nowUTC())
	return err
}

func (s *Store) CommitStopFailure(ctx context.Context, ref StopExecutionRecord, p StopFailParams, deadline time.Time) (*StopFailOutcome, error) {
	if ref.DeliveryKey == "" || ref.AttemptID == "" || ref.OwnerPID <= 0 || ref.SettlementEpoch <= 0 {
		return nil, ErrStaleGeneration
	}
	p.GoalID, p.WaveNum, p.RunGen, p.ExecutionNum = ref.GoalID, ref.WaveNum, ref.RunGen, ref.ExecutionNum
	p.BindingID, p.DeliveryKey, p.SettlementEpoch, p.AttemptID = ref.BindingID, ref.DeliveryKey, ref.SettlementEpoch, ref.AttemptID
	p.OwnerPID, p.OwnerStartTicks, p.InSession = ref.OwnerPID, ref.OwnerStartTicks, ref.BindingID != ""
	return s.ProcessStopFailureContext(ctx, p, deadline)
}

// v0.2 adapters keep the historical signatures. The new Stop consumer supplies
// binding+delivery explicitly (notably for distinct executionNum==0 turns).
func legacyDeliveryKey(execNum int) string {
	return DeterministicDeliveryKey(execNum, "NO_TOOL_CALL", true, false, "", "none")
}

func (s *Store) legacyRef(ctx context.Context, id string, wave int, gen int64, execNum, pid int, ticks string) (StopExecutionRecord, error) {
	r := StopExecutionRecord{GoalID: id, WaveNum: wave, RunGen: gen, OwnerPID: pid, OwnerStartTicks: ticks, ExecutionNum: execNum, DeliveryKey: legacyDeliveryKey(execNum)}
	err := s.db.QueryRowContext(ctx, `SELECT armed_binding_id FROM goals WHERE id=? AND run_gen=?`, id, gen).Scan(&r.BindingID)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrStaleGeneration
	}
	return r, err
}

func (s *Store) ReserveStopExecution(ctx context.Context, id string, wave int, gen int64, execNum, pid int, ticks string, deadline time.Time) (StopReservation, error) {
	r, err := s.legacyRef(ctx, id, wave, gen, execNum, pid, ticks)
	if err != nil {
		return StopReservation{}, err
	}
	return s.ReserveStopDelivery(ctx, r, deadline)
}

func (s *Store) GetStopExecution(ctx context.Context, id string, wave int, gen int64, execNum int) (StopExecutionRecord, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	r, err := s.legacyRef(ctx, id, wave, gen, execNum, 0, "")
	if err != nil {
		return StopExecutionRecord{}, false, err
	}
	return s.GetStopDelivery(ctx, r)
}

func (s *Store) ReleasePendingStopExecution(ctx context.Context, id string, wave int, gen int64, execNum, pid int, ticks string) error {
	r, err := s.legacyRef(ctx, id, wave, gen, execNum, pid, ticks)
	if err != nil {
		return err
	}
	return s.ReleasePendingDelivery(ctx, r)
}

func (s *Store) SetStopExecutionVerifyProcessContext(ctx context.Context, id string, wave int, gen int64, execNum, owner int, ownerTicks string, pid, pgid int, ticks string) error {
	r, err := s.legacyRef(ctx, id, wave, gen, execNum, owner, ownerTicks)
	if err != nil {
		return err
	}
	if ticks == "" {
		ticks = ProcessStartTicks(pid)
	}
	return s.registerVerifyProcess(ctx, r, ProcessIdentity{PID: pid, PGID: pgid, StartTicks: ticks}, false)
}

func (s *Store) ClearStopExecutionVerifyProcessContext(ctx context.Context, id string, wave int, gen int64, execNum, owner int, ownerTicks string, pid, pgid int, ticks string) error {
	r, err := s.legacyRef(ctx, id, wave, gen, execNum, owner, ownerTicks)
	if err != nil {
		return err
	}
	return s.ClearVerifySlot(ctx, r, ProcessIdentity{PID: pid, PGID: pgid, StartTicks: ticks})
}

func (s *Store) legacyOuterRef(ctx context.Context, id string, wave int, gen int64) (StopExecutionRecord, error) {
	r := StopExecutionRecord{GoalID: id, RunGen: gen, WaveNum: wave}
	err := s.db.QueryRowContext(ctx, `SELECT settlement_epoch FROM goals WHERE id=?`, id).Scan(&r.SettlementEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	return r, err
}

func (s *Store) SetWaveVerifyProcessContext(ctx context.Context, id string, wave int, gen int64, pid, pgid int, ticks string) error {
	r, err := s.legacyOuterRef(ctx, id, wave, gen)
	if err != nil {
		return err
	}
	if ticks == "" {
		ticks = ProcessStartTicks(pid)
	}
	return s.registerVerifyProcess(ctx, r, ProcessIdentity{PID: pid, PGID: pgid, StartTicks: ticks}, false)
}

func (s *Store) SetWaveVerifyProcess(id string, wave int, gen int64, pid, pgid int, ticks string) error {
	return s.SetWaveVerifyProcessContext(context.Background(), id, wave, gen, pid, pgid, ticks)
}

func (s *Store) ClearWaveVerifyProcessContext(ctx context.Context, id string, wave int, gen int64, pid, pgid int, ticks string) error {
	return s.ClearVerifySlot(ctx, StopExecutionRecord{GoalID: id, RunGen: gen, WaveNum: wave}, ProcessIdentity{PID: pid, PGID: pgid, StartTicks: ticks})
}

func (s *Store) ClearWaveVerifyProcess(id string, wave int, gen int64, pid, pgid int, ticks string) error {
	return s.ClearWaveVerifyProcessContext(context.Background(), id, wave, gen, pid, pgid, ticks)
}

func (s *Store) RecordHookVerifyPass(id string, wave int, gen int64, execNum int, fp string) (bool, error) {
	return s.RecordHookVerifyPassOwned(id, wave, gen, execNum, 0, "", fp)
}

func (s *Store) RecordHookVerifyPassOwned(id string, wave int, gen int64, execNum, pid int, ticks, fp string) (bool, error) {
	return s.RecordHookVerifyPassOwnedContext(context.Background(), id, wave, gen, execNum, pid, ticks, fp, time.Time{})
}

func (s *Store) RecordHookVerifyPassOwnedContext(ctx context.Context, id string, wave int, gen int64, execNum, pid int, ticks, fp string, deadline time.Time) (bool, error) {
	r, err := s.legacyRef(ctx, id, wave, gen, execNum, pid, ticks)
	if err != nil {
		return false, err
	}
	return s.commitStopPass(ctx, r, fp, 0, deadline, false)
}

func (s *Store) CommitInSessionStopCompleteOwnedContext(ctx context.Context, id string, wave int, gen int64, execNum, pid int, ticks, fp string, deadline time.Time) (bool, error) {
	r, err := s.legacyRef(ctx, id, wave, gen, execNum, pid, ticks)
	if err != nil {
		return false, err
	}
	return s.commitStopPass(ctx, r, fp, 0, deadline, true)
}

func outerCommitHead(ctx context.Context, conn *sql.Conn, ref StopExecutionRecord) (*Goal, error) {
	g, w, err := settlementHead(ctx, conn, ref)
	if err != nil {
		return nil, err
	}
	if g.Status != StatusActive {
		return nil, ErrGoalNotActive
	}
	if ref.DeliveryKey != "" || !matchesStopMode(g, false) || !isSettlementCurrent(g, &ref) {
		return nil, ErrStaleGeneration
	}
	if w.VerifyPID != 0 || w.VerifyPGID != 0 || w.VerifyJobName != "" {
		return nil, ErrVerifySlotOccupied
	}
	if err := ensureNoOtherVerifier(ctx, conn, ref); err != nil {
		return nil, err
	}
	return g, nil
}

// NewAttemptID identifies an outer attempt that was not inherited from Stop.
func NewAttemptID() string { return newUUIDv4() }

// RecordOuterVerifyAttempt accepts either the inherited Stop attempt ID or a
// fresh outer attempt. The supervisor selects it using the observed turn count.
// Retry deduplication and breaker accounting commit with the attempt event.
func (s *Store) RecordOuterVerifyAttempt(ctx context.Context, ref StopExecutionRecord, p StopFailParams) (int, error) {
	if ref.AttemptID == "" {
		ref.AttemptID = p.AttemptID
	}
	if ref.AttemptID == "" {
		return 0, errors.New("outer attempt ID required")
	}
	return s.recordOuterFailure(ctx, ref, p, true)
}

func nextFailureStreaks(g *Goal, p StopFailParams) (known, unknown int) {
	if p.UnknownProgress {
		return g.NoProgressStreak, min(g.UnknownProgressStreak+1, max(g.MaxNoProgress, 3))
	}
	if g.LastErrorHash != "" && g.LastErrorHash == p.ErrorHash {
		return g.NoProgressStreak + 1, 0
	}
	return 1, 0
}

func (s *Store) recordOuterFailure(ctx context.Context, ref StopExecutionRecord, p StopFailParams, updateStreak bool) (int, error) {
	if ref.AttemptID == "" {
		ref.AttemptID = newUUIDv4()
	}
	var streak int
	err := s.withWriteTxCtx(ctx, func(ctx context.Context, conn *sql.Conn) error {
		g, err := outerCommitHead(ctx, conn, ref)
		if err != nil {
			return err
		}
		var recorded, inherited bool
		err = conn.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM events WHERE goal_id=?1 AND wave_num=?2
			AND event_type='outer_attempt_failed' AND json_valid(data_json) AND json_extract(data_json,'$.run_gen')=?3 AND json_extract(data_json,'$.attempt_id')=?4),
			EXISTS(SELECT 1 FROM stop_executions WHERE goal_id=?1 AND wave_num=?2 AND run_gen=?3 AND attempt_id=?4 AND decision IN ('wave_rotation','continue','blocked'))`, ref.GoalID, ref.WaveNum, ref.RunGen, ref.AttemptID).Scan(&recorded, &inherited)
		if err != nil {
			return err
		}
		streak = g.NoProgressStreak
		if recorded {
			return nil
		}
		unknown := g.UnknownProgressStreak
		if updateStreak && !inherited {
			streak, unknown = nextFailureStreaks(g, p)
		}
		if err := exactUpdate(ctx, conn, `UPDATE goals SET last_workspace_fp=?,last_error_hash=?,last_error_tail=?,last_verify_status='fail',
			last_verify_exit_code=?,last_verify_summary=?,no_progress_streak=?,unknown_progress_streak=?,completed_at='',updated_at=? WHERE id=?`,
			p.WorkspaceFP, p.ErrorHash, p.ErrorTail, p.ExitCode, p.Summary, streak, unknown, nowUTC(), g.ID); err != nil {
			return err
		}
		return attemptEvent(ctx, conn, ref, "outer_attempt_failed", safety.SanitizeText(p.Summary), map[string]any{"inherited": inherited, "streak": streak, "unknown_progress_streak": unknown})
	})
	return streak, err
}

func (s *Store) ProcessStopFailure(p StopFailParams) (*StopFailOutcome, error) {
	return s.ProcessStopFailureContext(context.Background(), p, time.Time{})
}

func (s *Store) ProcessStopFailureContext(ctx context.Context, p StopFailParams, deadline time.Time) (*StopFailOutcome, error) {
	if err := checkDeadline(deadline); err != nil {
		return nil, err
	}
	ref := StopExecutionRecord{GoalID: p.GoalID, RunGen: p.RunGen, WaveNum: p.WaveNum, ExecutionNum: p.ExecutionNum, OwnerPID: p.OwnerPID, OwnerStartTicks: p.OwnerStartTicks, BindingID: p.BindingID, DeliveryKey: p.DeliveryKey, AttemptID: p.AttemptID, SettlementEpoch: p.SettlementEpoch}
	var out StopFailOutcome
	err := s.withWriteTxCtx(ctx, func(ctx context.Context, conn *sql.Conn) error {
		if err := checkDeadline(deadline); err != nil {
			return err
		}
		g, w, err := settlementHead(ctx, conn, ref)
		if err != nil {
			return err
		}
		if !matchesStopMode(g, p.InSession) {
			return ErrModeMismatch
		}
		if ref.DeliveryKey == "" {
			ref.BindingID, ref.DeliveryKey = g.ArmedBindingID, legacyDeliveryKey(p.ExecutionNum)
		}
		r, err := stopForCommit(ctx, conn, g, ref)
		if err != nil {
			return err
		}
		out = StopFailOutcome{Decision: r.Decision, Reason: r.Reason, NewStreak: g.NoProgressStreak, ContinuationNum: w.HookContinuations, Deduplicated: r.Decision != "pending"}
		if out.Deduplicated {
			return nil
		}
		var unknown int
		out.NewStreak, unknown = nextFailureStreaks(g, p)
		status, waveStatus, handoff, ended := g.Status, w.Status, w.HandoffReason, w.EndedAt
		now := nowUTC()
		var event, message string
		switch {
		case out.NewStreak >= g.MaxNoProgress || unknown >= max(g.MaxNoProgress, 3):
			status, handoff, out.Decision, event = StatusBlocked, "blocked", "blocked", "stop_blocked"
			message = fmt.Sprintf("Circuit breaker tripped: identical failure %d/%d", out.NewStreak, g.MaxNoProgress)
			if p.UnknownProgress {
				message = fmt.Sprintf("Circuit breaker tripped: unknown progress %d/%d", unknown, max(g.MaxNoProgress, 3))
			}
			if p.InSession {
				waveStatus, ended = WaveCompleted, now
			}
		case w.HookContinuations >= g.MaxContinuationsPerWave:
			if p.InSession {
				status, waveStatus, handoff, ended = StatusPaused, WaveInterrupted, "max_continuations_reached", now
				out.Decision, event, message = "paused", "stop_paused_max_continuations", "In-session goal paused after reaching the continuation cap"
			} else {
				handoff, out.Decision, event, message = "wave_rotation", "wave_rotation", "stop_wave_rotation", "Stop continuation cap reached; requesting outer wave rotation"
			}
		default:
			out.ContinuationNum++
			out.Decision, event = "continue", "stop_continue"
			message = fmt.Sprintf("Intercepted premature stop (continuation %d/%d, streak %d/%d)", out.ContinuationNum, g.MaxContinuationsPerWave, out.NewStreak, g.MaxNoProgress)
			if p.BuildReason != nil {
				out.Reason = safety.SanitizeText(p.BuildReason(out.NewStreak, out.ContinuationNum))
			}
		}
		if err := exactUpdate(ctx, conn, `UPDATE goals SET status=?,last_workspace_fp=?,last_error_hash=?,last_error_tail=?,last_verify_status='fail',last_verify_exit_code=?,last_verify_summary=?,no_progress_streak=?,unknown_progress_streak=?,false_done_intercepts=false_done_intercepts+1,updated_at=?,settlement_epoch=settlement_epoch+? WHERE id=?`, status, p.WorkspaceFP, p.ErrorHash, p.ErrorTail, p.ExitCode, p.Summary, out.NewStreak, unknown, now, boolToInt(status != StatusActive), g.ID); err != nil {
			return err
		}
		if err := exactUpdate(ctx, conn, `UPDATE waves SET hook_verify_passed=0,status=?,handoff_reason=?,ended_at=?,hook_continuations=? WHERE goal_id=? AND wave_num=?`, waveStatus, handoff, ended, out.ContinuationNum, g.ID, w.WaveNum); err != nil {
			return err
		}
		if err := attemptEvent(ctx, conn, r, event, message, map[string]any{"error_hash": p.ErrorHash, "streak": out.NewStreak, "continuations": out.ContinuationNum, "cached": p.Cached}); err != nil {
			return err
		}
		return finishStop(ctx, conn, r, out.Decision, out.Reason, p.WorkspaceFP, p.ErrorHash, p.NumTurns, deadline)
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}
