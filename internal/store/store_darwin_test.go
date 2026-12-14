//go:build darwin

package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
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

func TestDarwinCanonicalPathAndCaseInsensitiveAliases(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	base := t.TempDir()
	dir := filepath.Join(base, "MixedCaseWS")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := darwinGetPath(dir)
	if err != nil {
		t.Fatalf("darwinGetPath(%s): %v", dir, err)
	}
	if !filepath.IsAbs(got) || filepath.Base(got) != "MixedCaseWS" {
		t.Fatalf("unexpected darwinGetPath result: %q", got)
	}

	// If running on a case-insensitive APFS/HFS+ volume, verify lowercase alias resolves to exact canonical case,
	// shares the same lock key, and cannot bypass PathWithinDir containment!
	if isPathCaseInsensitive(dir) {
		lowerAlias := filepath.Join(base, strings.ToLower("MixedCaseWS"))
		normReal, err1 := NormalizeWorkspacePath(dir)
		normLower, err2 := NormalizeWorkspacePath(lowerAlias)
		if err1 != nil || err2 != nil {
			t.Fatalf("NormalizeWorkspacePath errors: %v / %v", err1, err2)
		}
		if normReal != normLower {
			t.Fatalf("expected identical canonical path on case-insensitive macOS volume: %q != %q", normReal, normLower)
		}
		if !PathWithinDir(filepath.Join(lowerAlias, "sub", "ledger.db"), dir) {
			t.Fatalf("expected lowercase alias leaf to be detected inside MixedCaseWS")
		}
		lock, err := AcquireWorkspaceLock(dir)
		if err != nil {
			t.Fatalf("AcquireWorkspaceLock(%s): %v", dir, err)
		}
		defer lock.Release()
		if _, err := AcquireWorkspaceLock(lowerAlias); !errors.Is(err, ErrWorkspaceLocked) {
			t.Fatalf("expected AcquireWorkspaceLock on lowercase alias to collide with ErrWorkspaceLocked, got %v", err)
		}
	}
}
