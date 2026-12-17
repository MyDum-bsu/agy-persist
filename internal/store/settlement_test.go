package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func delivery(g *Goal, n int, turn string) StopExecutionRecord {
	return StopExecutionRecord{GoalID: g.ID, WaveNum: g.CurrentWave, RunGen: g.RunGen, BindingID: g.ArmedBindingID, ExecutionNum: n,
		DeliveryKey: DeterministicDeliveryKey(n, "NO_TOOL_CALL", true, false, "", turn), OwnerPID: os.Getpid(), OwnerStartTicks: ProcessStartTicks(os.Getpid())}
}

func reserve(t *testing.T, s *Store, ref StopExecutionRecord) StopReservation {
	t.Helper()
	r, err := s.ReserveStopDelivery(context.Background(), ref, time.Now().Add(time.Minute))
	if err != nil || !r.Reserved || r.Record.AttemptID == "" {
		t.Fatalf("reserve: %+v %v", r, err)
	}
	return r
}

func TestStaleArmedStopCannotOverwriteNewerFailure(t *testing.T) {
	s, g, state := newTestChat(t)
	ctx := context.Background()
	first := reserve(t, s, delivery(g, 1, "none")).Record
	second := reserve(t, s, delivery(g, 2, "none")).Record
	out, err := s.CommitStopFailure(ctx, second, StopFailParams{ErrorHash: "second", ErrorTail: "new failure", Summary: "failed", WorkspaceFP: "fp", NumTurns: 4}, time.Time{})
	if err != nil || out.Decision != "continue" {
		t.Fatalf("newer failure not recorded: %+v %v", out, err)
	}
	// The two rows have the same generation, binding, wave and owner. Only the
	// authoritative epoch/revocation predicate can fence the old pass.
	if _, err = s.CommitStopPass(ctx, first, "stale", 3, time.Time{}); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("stale armed Stop overwrote newer failure: %v", err)
	}
	if _, err = s.CommitStopFailure(ctx, first, StopFailParams{ErrorHash: "stale"}, time.Time{}); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("stale failure committed: %v", err)
	}
	after, err := s.GetGoal(g.ID)
	if err != nil || after.Status != StatusActive || after.LastErrorHash != "second" || after.LastErrorTail != "new failure" || after.FalseDoneIntercepts != 1 || after.SettlementEpoch != 2 {
		t.Fatalf("stale armed Stop overwrote newer failure: %+v %v", after, err)
	}
	w, err := s.GetWave(g.ID, g.CurrentWave)
	if err != nil || w.LastStopAttemptID != second.AttemptID || w.LastStopTurns != 4 || w.LastStopFP != "fp" || w.LastStopErrorHash != "second" || w.HookContinuations != 1 {
		t.Fatalf("attempt evidence: %+v %v", w, err)
	}
	if sess, err := LoadArmedSession(state, "chat"); err != nil || sess.BindingID != g.ArmedBindingID {
		t.Fatalf("binding changed: %v", err)
	}
	if rec, found, err := s.GetStopDelivery(ctx, first); err != nil || !found || !rec.Revoked || rec.Decision != "noop" || rec.Reason != "" {
		t.Fatalf("stale poll: %+v %v", rec, err)
	}
	if _, err = s.ReserveStopDelivery(ctx, first, time.Time{}); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("stale replay: %v", err)
	}
}

func TestZeroExecutionExactReplayAndDistinctTurn(t *testing.T) {
	s, g, _ := newTestChat(t)
	ctx := context.Background()
	one := delivery(g, 0, "transcript:41:100")
	first := reserve(t, s, one).Record
	if r, err := s.ReserveStopDelivery(ctx, one, time.Time{}); err != nil || !r.Pending || r.Reserved || r.Record.AttemptID != first.AttemptID {
		t.Fatalf("pending replay: %+v %v", r, err)
	}
	if _, err := s.CommitStopFailure(ctx, first, StopFailParams{ErrorHash: "hash", ErrorTail: "failed", BuildReason: func(int, int) string { return "retry" }}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if r, err := s.ReserveStopDelivery(ctx, one, time.Time{}); err != nil || r.Pending || r.Reserved || r.Decision != "continue" || r.Reason != "retry" || r.Record.SettlementEpoch != first.SettlementEpoch {
		t.Fatalf("exact delivery not replayed: %+v %v", r, err)
	}
	second := reserve(t, s, delivery(g, 0, "transcript:42:101")).Record
	if second.SettlementEpoch != first.SettlementEpoch+1 || second.AttemptID == first.AttemptID {
		t.Fatal("new turn treated as duplicate")
	}
	if r, err := s.ReserveStopDelivery(ctx, one, time.Time{}); !errors.Is(err, ErrStaleGeneration) || r.Decision == "continue" {
		t.Fatalf("stale continuation replayed: %+v %v", r, err)
	}
	if _, err := s.CommitStopPass(ctx, second, "fixed", 2, time.Time{}); err != nil {
		t.Fatal(err)
	}
	after, err := s.GetGoal(g.ID)
	if err != nil || after.Status != StatusComplete || after.LastErrorHash != "" || after.LastErrorTail != "" || after.FalseDoneIntercepts != 1 {
		t.Fatalf("pass did not clear failure: %+v %v", after, err)
	}
	var count int
	if err = s.db.QueryRow(`SELECT COUNT(*) FROM stop_executions WHERE goal_id=? AND execution_num=0`, g.ID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("zero delivery rows: %d %v", count, err)
	}
}

func TestSettlementRegistrationRevocationAndJobIdentity(t *testing.T) {
	s, g, state := newTestChat(t)
	ctx := context.Background()
	first := reserve(t, s, delivery(g, 15, "none")).Record
	proc := ProcessIdentity{PID: 400, StartTicks: "ticks", JobName: `Local\agy-persistent-job-` + newUUIDv4()}
	if err := s.CheckVerifyCurrent(ctx, first); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmVerifyRelease(ctx, first, proc); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("released without registration: %v", err)
	}
	if err := s.RegisterVerifyProcess(ctx, first, proc); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmVerifyRelease(ctx, first, proc); err != nil {
		t.Fatal(err)
	}
	gate, err := AcquireVerifyGateLockContext(ctx, state, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Release()
	second := reserve(t, s, delivery(g, 16, "none"))
	if len(second.PriorVerifiers) != 1 || second.PriorVerifiers[0].JobName != proc.JobName || second.PriorVerifiers[0].VerifyPID != proc.PID {
		t.Fatalf("lost prior verifier: %+v", second.PriorVerifiers)
	}
	if err := s.ConfirmVerifyRelease(ctx, first, proc); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("released after revoke: %v", err)
	}
	if err := s.RegisterVerifyProcess(ctx, first, proc); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("stale process registration: %v", err)
	}
	wrong := proc
	wrong.JobName += "x"
	if err := s.ClearVerifySlot(ctx, first, wrong); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("wrong job cleared: %v", err)
	}
	if err := s.CheckVerifyCurrent(ctx, second.Record); !errors.Is(err, ErrVerifySlotOccupied) {
		t.Fatalf("launch overlapped unresolved verifier: %v", err)
	}
	if err := s.RegisterVerifyProcess(ctx, second.Record, wrong); !errors.Is(err, ErrVerifySlotOccupied) {
		t.Fatalf("registered overlapping verifier: %v", err)
	}
	if err := s.ClearVerifySlot(ctx, first, proc); err != nil {
		t.Fatal(err)
	}
	if err := s.RegisterVerifyProcess(ctx, second.Record, wrong); err != nil {
		t.Fatal(err)
	}
	snaps, err := s.RevokeAndSnapshotVerifiers(ctx, g.ID, g.RunGen, g.ArmedBindingID, StatusCanceled, "USER_CANCELED")
	if err != nil || len(snaps) != 1 || snaps[0].JobName != wrong.JobName {
		t.Fatalf("cancel snapshot: %+v %v", snaps, err)
	}
	if err := s.ConfirmVerifyRelease(ctx, second.Record, wrong); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("released after cancel: %v", err)
	}
	if err := s.ClearVerifySlot(ctx, second.Record, wrong); err != nil {
		t.Fatal(err)
	}
}

func TestSettlementAcrossRearm(t *testing.T) {
	s, g, state := newTestChat(t)
	ctx := context.Background()
	old := reserve(t, s, delivery(g, 7, "none")).Record
	if ok, err := s.HasStopInCurrentBinding(ctx, g.ID, g.RunGen, g.ArmedBindingID); !ok || err != nil {
		t.Fatalf("missing current stop: %v", err)
	}
	if _, err := s.DisarmGoal(ctx, state, g.ID, "chat"); err != nil {
		t.Fatal(err)
	}
	next, err := s.RearmGoal(ctx, state, g.ID, "chat", ResumeOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.HasExecutionNumInPriorBinding(ctx, next.ID, next.RunGen, next.ArmedBindingID, 7); !ok || err != nil {
		t.Fatalf("prior execution lost: %v", err)
	}
	if ok, err := s.HasStopInCurrentBinding(ctx, next.ID, next.RunGen, next.ArmedBindingID); ok || err != nil {
		t.Fatalf("inherited old stop: %v", err)
	}
	if _, err := s.CommitStopPass(ctx, old, "stale", 0, time.Time{}); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("old binding committed: %v", err)
	}
}

func TestOuterAttemptDedupUnknownAndStaleFence(t *testing.T) {
	s, g := newTestRun(t, 0)
	ctx := context.Background()
	stale := OuterVerifySlot(g)
	stop := reserve(t, s, delivery(g, 1, "turn")).Record
	p := StopFailParams{ErrorHash: "failure", NumTurns: 1, WorkspaceFP: "fp"}
	if _, err := s.CommitStopFailure(ctx, stop, p, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := s.CommitOuterVerifyPass(ctx, stale, "", "", 0, time.Time{}); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("stale outer pass: %v", err)
	}
	stale.AttemptID = NewAttemptID()
	if _, err := s.RecordOuterVerifyAttempt(ctx, stale, p); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("stale outer failure: %v", err)
	}
	cur, err := s.GetGoal(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	ref := OuterVerifySlot(cur)
	ref.AttemptID = stop.AttemptID
	if streak, err := s.RecordOuterVerifyAttempt(ctx, ref, p); err != nil || streak != 1 {
		t.Fatalf("same attempt counted twice: %d %v", streak, err)
	}
	ref.AttemptID = NewAttemptID()
	for range 2 {
		if streak, err := s.RecordOuterVerifyAttempt(ctx, ref, p); err != nil || streak != 2 {
			t.Fatalf("outer attempt not charged exactly once: %d %v", streak, err)
		}
	}
	p.UnknownProgress = true
	for range 4 {
		ref.AttemptID = NewAttemptID()
		if _, err := s.RecordOuterVerifyAttempt(ctx, ref, p); err != nil {
			t.Fatal(err)
		}
	}
	after, err := s.GetGoal(g.ID)
	if err != nil || after.UnknownProgressStreak != 3 || after.NoProgressStreak != 2 {
		t.Fatalf("unknown and known progress mixed: %+v %v", after, err)
	}
	head, err := s.NewHandoffSnapshot(g.ID)
	if err != nil || head.AttemptID != ref.AttemptID {
		t.Fatalf("missing outer attempt in head: %+v %v", head, err)
	}
}

func TestOuterVerifySlotRejectsNewEpoch(t *testing.T) {
	s, g := newTestRun(t, 0)
	ctx := context.Background()
	slot := OuterVerifySlot(g)
	proc := ProcessIdentity{PID: 1234, PGID: 1234, StartTicks: "1"}
	if err := s.RegisterVerifyProcess(ctx, slot, proc); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmVerifyRelease(ctx, slot, proc); err != nil {
		t.Fatal(err)
	}
	next := reserve(t, s, delivery(g, 2, "none"))
	if len(next.PriorVerifiers) != 1 || next.PriorVerifiers[0].VerifyPID != proc.PID {
		t.Fatal("outer slot not snapshotted")
	}
	if err := s.ConfirmVerifyRelease(ctx, slot, proc); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("stale outer release: %v", err)
	}
	if err := s.ClearVerifySlot(ctx, slot, proc); err != nil {
		t.Fatal(err)
	}
}
