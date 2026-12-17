package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestBoundedLocksAndCanonicalAliases(t *testing.T) {
	state, cwd := filepath.Join(t.TempDir(), "state"), t.TempDir()
	ctx := context.Background()
	workspace, err := AcquireWorkspaceLockContext(ctx, state, cwd)
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Release()
	armed, err := AcquireArmedLockContext(ctx, state, "chat")
	if err != nil {
		t.Fatal(err)
	}
	defer armed.Release()
	gate, err := AcquireVerifyGateLockContext(ctx, state, "goal")
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Release()
	alias := cwd
	if runtime.GOOS != "windows" {
		alias = filepath.Join(t.TempDir(), "alias")
		if err := os.Symlink(cwd, alias); err != nil {
			t.Fatal(err)
		}
	}
	for _, attempt := range []func(context.Context) error{
		func(ctx context.Context) error { _, err := AcquireWorkspaceLockContext(ctx, state, alias); return err },
		func(ctx context.Context) error { _, err := AcquireArmedLockContext(ctx, state, "chat"); return err },
		func(ctx context.Context) error {
			_, err := AcquireVerifyGateLockContext(ctx, state, "goal")
			return err
		},
	} {
		bounded, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
		start := time.Now()
		err := attempt(bounded)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
			t.Fatalf("lock not bounded: %v", err)
		}
	}
}

func TestWorkspaceLockStableAcrossDirectoryCreation(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	cwd := filepath.Join(t.TempDir(), "missing")
	lock, err := AcquireWorkspaceLockContext(context.Background(), state, cwd)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	norm, err := NormalizeWorkspacePath(cwd)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(lock.Path()) != fmt.Sprintf("%x.lock", sha256.Sum256([]byte(norm))) {
		t.Fatal("lock and claim do not share their canonical path hash")
	}
	if err := os.Mkdir(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if other, err := AcquireWorkspaceLockContext(ctx, state, cwd); !errors.Is(err, context.DeadlineExceeded) {
		if other != nil {
			other.Release()
		}
		t.Fatalf("new directory bypassed existing lock: %v", err)
	}
}

func TestCrossDBAdmissionSymlinkAndIntentFence(t *testing.T) {
	a, b := newTestLedger(t), newTestLedger(t)
	ctx := context.Background()
	state, cwd := filepath.Join(t.TempDir(), "shared"), t.TempDir()
	alias := cwd
	if runtime.GOOS != "windows" {
		alias = filepath.Join(t.TempDir(), "alias")
		if err := os.Symlink(cwd, alias); err != nil {
			t.Fatal(err)
		}
	}
	p := CreateGoalParams{ID: "same-id", Objective: "writer", Cwd: cwd, VerifyCmd: "true"}
	winner, err := a.BeginAdmission(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := time.Parse(time.RFC3339Nano, winner.AdmissionExpiresAt)
	if err != nil || time.Until(bound) > 30*time.Second || time.Until(bound) < 25*time.Second || winner.RunGen != 0 || winner.Status != StatusStarting || !v4ID.MatchString(winner.AdmissionIntentID) {
		t.Fatalf("bad start intent: %+v", winner)
	}
	p.Cwd = alias
	loser, err := b.BeginAdmission(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := AcquireWorkspaceLockContext(ctx, state, cwd)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	if _, err := a.PromoteAdmission(ctx, lock, winner.ID, loser.AdmissionIntentID); !errors.Is(err, ErrAdmissionLost) {
		t.Fatalf("foreign intent accepted: %v", err)
	}
	g, err := a.PromoteAdmission(ctx, lock, winner.ID, winner.AdmissionIntentID)
	if err != nil || g.RunGen != 1 || g.Status != StatusActive || g.AdmissionIntentID != winner.AdmissionIntentID {
		t.Fatalf("promotion: %+v %v", g, err)
	}
	if _, err := a.BeginResumeAdmission(ctx, g.ID, g.RunGen, ResumeOverrides{}); !errors.Is(err, ErrWorkspaceLocked) {
		t.Fatalf("unattached winning intent stolen: %v", err)
	}
	if err := a.AttachSupervisor(ctx, g.ID, g.AdmissionIntentID, g.RunGen, os.Getpid(), os.Getpid(), ""); err != nil {
		t.Fatal(err)
	}
	if err := a.AttachSupervisor(ctx, g.ID, g.AdmissionIntentID, g.RunGen, os.Getpid(), os.Getpid(), ""); !errors.Is(err, ErrAdmissionLost) {
		t.Fatalf("second supervisor: %v", err)
	}
	path := filepath.Join(state, "claims", fmt.Sprintf("%x.json", sha256.Sum256([]byte(g.Cwd))))
	if err := ValidatePrivateFile(path, "workspace claim"); err != nil {
		t.Fatal(err)
	}
	if err := lock.Release(); err != nil {
		t.Fatal(err)
	}
	other, err := AcquireWorkspaceLockContext(ctx, state, alias)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Release()
	if _, err := b.PromoteAdmission(ctx, other, loser.ID, loser.AdmissionIntentID); !errors.Is(err, ErrWorkspaceLocked) {
		t.Fatalf("cross-DB writer admitted: %v", err)
	}
	if _, err := b.GetGoal(loser.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("phantom starting goal: %v", err)
	}
	if err := b.ReleaseClaim(other, loser.ID, loser.AdmissionIntentID); !errors.Is(err, ErrAdmissionLost) {
		t.Fatalf("loser removed claim: %v", err)
	}
	if _, err := a.PauseGoal(g.ID); err != nil {
		t.Fatal(err)
	}
	intent, err := a.BeginResumeAdmission(ctx, g.ID, g.RunGen, ResumeOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.FailAdmission(ctx, g.ID, winner.AdmissionIntentID); err != nil {
		t.Fatal(err)
	}
	resumed, err := a.PromoteAdmission(ctx, other, g.ID, intent.AdmissionIntentID)
	if err != nil || resumed.RunGen != 2 || resumed.AdmissionPrevGen != 1 || resumed.AdmissionIntentID == winner.AdmissionIntentID {
		t.Fatalf("resume intent: %+v %v", resumed, err)
	}
}

func TestExpireStartingAdmission(t *testing.T) {
	s := newTestLedger(t)
	g, err := s.BeginAdmission(context.Background(), CreateGoalParams{Objective: "expire", Cwd: t.TempDir(), VerifyCmd: "true"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ExpireAdmissions(context.Background(), time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetGoal(g.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired intent persisted: %v", err)
	}
}
