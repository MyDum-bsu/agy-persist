package store

import (
	"context"
	"errors"
	"os"
	"regexp"
	"testing"
)

var v4ID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestModeBackfillAndReconcileDoesNotGrantConsent(t *testing.T) {
	raw, path := legacyFixture(t, 5)
	if _, err := raw.Exec(`UPDATE goals SET yolo=1,yolo_explicit=0,status='paused';
		INSERT INTO goals(id,objective,cwd,verify_cmd,status,created_at,updated_at,supervisor_pid) VALUES
		('chat','one','/one','true','paused','now','now',0),('pid','two','/two','true','paused','now','now',42),
		('conflict','three','/three','true','paused','now','now',1),('wave','four','/four','true','paused','now','now',0);
		INSERT INTO events(goal_id,event_type,created_at) VALUES('chat','goal_disarmed','now'),('conflict','goal_armed','now'),('wave','stop_wave_rotation','now')`); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for id, want := range map[string]ExecutionMode{"old": ModeUnknown, "chat": ModeInSession, "pid": ModeSupervised, "wave": ModeSupervised, "conflict": ModeUnknown} {
		g, err := s.GetGoal(id)
		if err != nil || g.ExecutionMode != want {
			t.Fatalf("mode %s: %+v %v", id, g, err)
		}
	}
	if _, _, err := s.PrepareResume("old", ResumeOverrides{}); !errors.Is(err, ErrModeMismatch) {
		t.Fatalf("unknown resumed: %v", err)
	}
	if err := s.ReconcileMode("old", ModeSupervised); err != nil {
		t.Fatal(err)
	}
	if err := s.ReconcileMode("old", ModeInSession); !errors.Is(err, ErrModeMismatch) {
		t.Fatalf("changed typed mode: %v", err)
	}
	g, err := s.GetGoal("old")
	if err != nil || !g.Yolo || g.YoloExplicit {
		t.Fatalf("changed consent: %+v %v", g, err)
	}
	if _, _, err := s.PrepareResume("old", ResumeOverrides{}); err == nil {
		t.Fatal("ambiguous yolo accepted")
	}
	events, err := s.ListEvents(g.ID, 10)
	if err != nil || len(events) != 1 || events[0].EventType != "mode_reconciled" {
		t.Fatalf("missing audit event: %+v %v", events, err)
	}
}

func newTestChat(t *testing.T) (*Store, *Goal, string) {
	t.Helper()
	s := newTestLedger(t)
	state := s.StateDir()
	g, err := s.ArmGoal(context.Background(), state, CreateGoalParams{Objective: "chat", Cwd: t.TempDir(), VerifyCmds: []string{"true"}}, "chat")
	if err != nil {
		t.Fatal(err)
	}
	return s, g, state
}

func TestModeGuardsAndFreshRearm(t *testing.T) {
	s, g, state := newTestChat(t)
	ctx := context.Background()
	if _, _, err := s.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), ""); !errors.Is(err, ErrModeMismatch) {
		t.Fatalf("chat started as supervisor: %v", err)
	}
	if _, _, err := s.PrepareResume(g.ID, ResumeOverrides{}); !errors.Is(err, ErrModeMismatch) {
		t.Fatalf("chat resumed as supervised: %v", err)
	}
	if _, err := s.DisarmGoal(ctx, state, g.ID, "wrong"); err == nil {
		t.Fatal("wrong binding disarmed")
	}
	if _, err := s.RearmGoal(ctx, state, g.ID, "chat", ResumeOverrides{}); err == nil {
		t.Fatal("active goal rearmed")
	}
	first, err := LoadArmedSession(state, "chat")
	if err != nil || !v4ID.MatchString(first.BindingID) || s.ValidateArmedBinding(g, first) != nil {
		t.Fatalf("first binding invalid: %v", err)
	}
	if _, err := s.ArmGoal(ctx, state, CreateGoalParams{Cwd: t.TempDir(), Objective: "other", VerifyCmd: "true"}, "chat"); !errors.Is(err, ErrModeMismatch) {
		t.Fatalf("binding overwritten: %v", err)
	}
	if _, err := s.DisarmGoal(ctx, state, g.ID, "chat"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadArmedSession(state, "chat"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("binding retained: %v", err)
	}
	if _, err := s.RearmGoal(ctx, state, g.ID, "other", ResumeOverrides{}); !errors.Is(err, ErrModeMismatch) {
		t.Fatalf("rearmed other conversation: %v", err)
	}
	next, err := s.RearmGoal(ctx, state, g.ID, "chat", ResumeOverrides{VerifyTimeoutSec: 149})
	if err != nil {
		t.Fatal(err)
	}
	cur, err := LoadArmedSession(state, "chat")
	if err != nil || s.ValidateArmedBinding(next, cur) != nil || !v4ID.MatchString(cur.BindingID) || cur.BindingID == first.BindingID || cur.RunToken == first.RunToken || cur.RunGen != first.RunGen+1 || cur.ArmedAtUnixNS <= first.ArmedAtUnixNS || next.Status != StatusActive || next.VerifyTimeoutSec != 149 {
		t.Fatalf("rearm did not publish fresh identity: %v", err)
	}
	lock, err := AcquireArmedLockContext(ctx, state, "chat")
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	if ok, err := lock.RemoveIfMatches(g.ID, next.RunGen, first.BindingID); ok || err != nil {
		t.Fatalf("old binding removed new generation: %v %v", ok, err)
	}
	if _, err := LoadArmedSession(state, "chat"); err != nil {
		t.Fatal(err)
	}
}

func TestSupervisedCannotDisarm(t *testing.T) {
	s, g := newTestRun(t, 0)
	if _, err := s.DisarmGoal(context.Background(), s.StateDir(), g.ID, "other"); !errors.Is(err, ErrModeMismatch) {
		t.Fatal(err)
	}
	if _, err := s.RearmGoal(context.Background(), s.StateDir(), g.ID, "other", ResumeOverrides{}); !errors.Is(err, ErrModeMismatch) {
		t.Fatal(err)
	}
	after, err := s.GetGoal(g.ID)
	if err != nil || after.Status != StatusActive || after.RunGen != g.RunGen || after.UpdatedAt != g.UpdatedAt {
		t.Fatalf("mismatch mutated ledger: %v", err)
	}
}
