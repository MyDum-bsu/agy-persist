//go:build linux

package store

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func assertLeaderGone(t *testing.T, leaderPID int) {
	t.Helper()
	if _, statErr := readProcStatErr(leaderPID); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected leader %d to be gone from /proc, got statErr=%v", leaderPID, statErr)
	}
}

func TestR3Group3LinuxProcUnavailableRefusesSignal(t *testing.T) {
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

	origProc := procFSRoot
	procFSRoot = filepath.Join(t.TempDir(), "no-proc")
	if sig, err := TerminateProcessGroup(pid, pid, realTicks, 100*time.Millisecond); !errors.Is(err, ErrUnresolvedProcessOwnership) || sig {
		procFSRoot = origProc
		t.Fatalf("expected (false, ErrUnresolvedProcessOwnership) when /proc unavailable, got sig=%v err=%v", sig, err)
	}
	procFSRoot = origProc
	if !ProcessGroupAlive(pid) {
		t.Fatalf("live group was signaled when /proc was unreadable!")
	}
}
