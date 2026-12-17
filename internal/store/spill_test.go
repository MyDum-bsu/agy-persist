package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestPrivateSpillRootedAndCrossDB(t *testing.T) {
	s, _, state := newTestChat(t)
	other := newTestLedger(t)
	work := t.TempDir()
	ctx := context.Background()
	g, err := other.BeginAdmission(ctx, CreateGoalParams{Objective: "other DB", Cwd: t.TempDir(), VerifyCmd: "true"})
	if err != nil {
		t.Fatal(err)
	}
	lock, err := AcquireWorkspaceLockContext(ctx, state, g.Cwd)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	if _, err = other.PromoteAdmission(ctx, lock, g.ID, g.AdmissionIntentID); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{filepath.Join(work, "logs"), filepath.Join(g.Cwd, "missing", "logs")} {
		if _, err := WritePrivateSpill(state, dir, work, "tool", []byte("data"), false); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("workspace spill allowed %q: %v", dir, err)
		}
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("unsafe directories created")
		}
	}
	if runtime.GOOS != "windows" {
		alias := filepath.Join(t.TempDir(), "alias")
		if err := os.Symlink(g.Cwd, alias); err != nil {
			t.Fatal(err)
		}
		if _, err := WritePrivateSpill(state, filepath.Join(alias, "new"), work, "tool", nil, false); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("followed alias into claim: %v", err)
		}
	}
	data := []byte("API_KEY=secretvalue123\nuseful")
	for _, raw := range []bool{false, true} {
		path, err := WritePrivateSpill(state, "", work, "../../untrusted", data, raw)
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Dir(path) != filepath.Join(s.StateDir(), "tool-logs") {
			t.Fatalf("spill escaped: %s", path)
		}
		if err := ValidatePrivateDir(filepath.Dir(path), true); err != nil {
			t.Fatal(err)
		}
		if err := ValidatePrivateFile(path, "spill"); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(b), "secretvalue123") != raw || !strings.Contains(string(b), "useful") {
			t.Fatalf("raw=%v: %q %v", raw, b, err)
		}
	}
}

func TestSpillQuotaPrunesOldestInsideRootOnly(t *testing.T) {
	state, cwd := filepath.Join(t.TempDir(), "state"), t.TempDir()
	dir, err := privateSubdir(state, "tool-logs")
	if err != nil {
		t.Fatal(err)
	}
	for i := range spillMaxFiles {
		path := filepath.Join(dir, fmt.Sprintf("spill-%03d.log", i))
		f, err := OpenPrivateFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
		if err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			if err := f.Truncate(spillMaxBytes); err != nil {
				t.Fatal(err)
			}
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		stamp := time.Unix(1700000000+int64(i), 0)
		if err := os.Chtimes(path, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := WritePrivateSpill(state, "", cwd, "tool", []byte("new"), false); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 199 {
		t.Fatalf("quota not enforced: %d %v", len(entries), err)
	}
	for _, name := range []string{"spill-000.log", "spill-001.log"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("oldest file not pruned: %s", name)
		}
	}
	if runtime.GOOS != "windows" {
		victim := filepath.Join(cwd, "victim")
		if err := os.WriteFile(victim, []byte("untouched"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, filepath.Join(dir, "spill-link.log")); err != nil {
			t.Fatal(err)
		}
		if _, err := WritePrivateSpill(state, "", cwd, "tool", nil, false); !errors.Is(err, ErrInvalidPath) {
			t.Fatalf("unsafe log accepted: %v", err)
		}
		if b, err := os.ReadFile(victim); err != nil || string(b) != "untouched" {
			t.Fatal("symlink target modified")
		}
	}
}
