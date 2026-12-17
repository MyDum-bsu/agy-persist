package store

import (
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestSIGKILLNeverRefundsWallBudget(t *testing.T) {
	// Persist a committed live watermark in a child and kill it without a
	// cleanup path or SQLite Close. The rest of the lease is recovered via WAL.
	start := time.Unix(1700000000, 0).UTC()
	if path := os.Getenv("AGY_TEST_WALL_LEASE_CHILD"); path != "" {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		id := os.Getenv("AGY_TEST_WALL_GOAL")
		if err = s.BeginWallLease(id, 1, start, start.Add(10*time.Second), "boot"); err != nil {
			t.Fatal(err)
		}
		if err = s.SyncWallLease(id, 1, 2*time.Second); err != nil {
			t.Fatal(err)
		}
		self, err := os.FindProcess(os.Getpid())
		if err != nil {
			t.Fatal(err)
		}
		t.Fatal(self.Kill())
	}
	s, g := newTestRun(t, 10)
	cmd := exec.Command(os.Args[0], "-test.run=^TestSIGKILLNeverRefundsWallBudget$")
	cmd.Env = append(os.Environ(), "AGY_TEST_WALL_LEASE_CHILD="+s.DBPath(), "AGY_TEST_WALL_GOAL="+g.ID)
	if output, err := cmd.CombinedOutput(); err == nil || len(output) != 0 {
		t.Fatalf("lease process did not exit via kill: %s %v", output, err)
	}
	if err := s.ReconcileWallLease(g.ID, start.Add(time.Hour), "boot"); err != nil {
		t.Fatal(err)
	}
	after, err := s.GetGoal(g.ID)
	if err != nil || after.WallSeconds != 10 || after.Status != StatusBudgetLimited || after.ActiveLeaseStartedAt != "" {
		t.Fatalf("SIGKILL refunded wall budget: %+v %v", after, err)
	}
	if err = s.ReconcileWallLease(g.ID, start.Add(2*time.Hour), "boot"); err != nil {
		t.Fatal(err)
	}
	again, err := s.GetGoal(g.ID)
	if err != nil || again.WallSeconds != 10 {
		t.Fatalf("double charged after retry: %+v %v", again, err)
	}
}

func TestWallLeaseSingleWatermark(t *testing.T) {
	boot, err := CurrentBootID()
	if err != nil || boot == "" {
		t.Fatalf("boot identity: %q %v", boot, err)
	}
	s, g := newTestRun(t, 100)
	now := time.Now().UTC()
	if err = s.AddWallSeconds(g.ID, 5); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if err = s.BeginWallLease(g.ID, g.RunGen, now, now.Add(time.Minute), boot); err != nil {
			t.Fatal(err)
		}
		if err = s.BeginWallLease(g.ID, g.RunGen, now, now.Add(time.Minute), boot); !errors.Is(err, ErrInvalidWallLease) {
			t.Fatalf("lease reset: %v", err)
		}
		if err = s.SyncWallLease(g.ID, g.RunGen+1, time.Minute); !errors.Is(err, ErrStaleGeneration) {
			t.Fatalf("wrong generation charged: %v", err)
		}
		for _, n := range []time.Duration{2, 4, 4, 3} {
			if err = s.SyncWallLease(g.ID, g.RunGen, n*time.Second); err != nil {
				t.Fatal(err)
			}
		}
		if i == 0 {
			err = s.CloseWallLease(g.ID, g.RunGen, 6*time.Second)
		} else {
			err = s.ReconcileWallLease(g.ID, now.Add(6*time.Second), boot)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err = s.ReconcileWallLease(g.ID, now.Add(24*time.Hour), boot); err != nil {
			t.Fatal(err)
		}
		after, err := s.GetGoal(g.ID)
		if err != nil || after.WallSeconds != float64(5+(i+1)*6) || after.ActiveLeaseStartedAt != "" || after.Status != StatusActive {
			t.Fatalf("wall watermark double charged: %+v %v", after, err)
		}
	}
}

func TestUncertainWallLeaseFailsClosed(t *testing.T) {
	start := time.Now().UTC()
	for _, tc := range []struct {
		boot    string
		elapsed time.Duration
	}{{"other", time.Second}, {"", time.Second}, {"boot", -time.Second}} {
		s, g := newTestRun(t, 100)
		if err := s.BeginWallLease(g.ID, g.RunGen, start, start.Add(8*time.Second), "boot"); err != nil {
			t.Fatal(err)
		}
		if err := s.SyncWallLease(g.ID, g.RunGen, time.Second); err != nil {
			t.Fatal(err)
		}
		if err := s.ReconcileWallLease(g.ID, start.Add(tc.elapsed), tc.boot); err != nil {
			t.Fatal(err)
		}
		after, err := s.GetGoal(g.ID)
		if err != nil || after.Status != StatusBudgetLimited || after.WallSeconds != 8 || after.ActiveLeaseStartedAt != "" || after.LastVerifySummary != "wall lease uncertain after reboot or clock rollback" {
			t.Fatalf("uncertain wall recovery: %+v %v", after, err)
		}
	}
}
