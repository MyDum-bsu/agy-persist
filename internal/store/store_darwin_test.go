//go:build darwin

package store

import (
	"errors"
	"os"
	"syscall"
	"testing"
)

func assertLeaderGone(t *testing.T, leaderPID int) {
	t.Helper()
	if _, kErr := readDarwinProcErr(leaderPID); !errors.Is(kErr, os.ErrNotExist) {
		t.Fatalf("expected leader %d to be gone from kinfo_proc, got err=%v", leaderPID, kErr)
	}
}

func TestDarwinKinfoProcIdentity(t *testing.T) {
	selfPID := os.Getpid()
	info, err := readDarwinProcErr(selfPID)
	if err != nil {
		t.Fatalf("readDarwinProcErr(%d): %v", selfPID, err)
	}
	if info.startTicks == "" {
		t.Fatalf("expected non-empty darwin startTicks")
	}
	if info.pgrp != syscall.Getpgrp() {
		t.Fatalf("expected pgrp=%d, got %d", syscall.Getpgrp(), info.pgrp)
	}
	if info.ppid != os.Getppid() {
		t.Fatalf("expected ppid=%d, got %d", os.Getppid(), info.ppid)
	}
}
