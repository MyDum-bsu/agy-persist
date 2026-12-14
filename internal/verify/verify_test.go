package verify

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWorkspaceFingerprintGitAndNonGit(t *testing.T) {
	// Non-git directory fingerprint changes when file content changes, ignores .agy-persist.
	nonGitDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(nonGitDir, "a.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	fp1, err := WorkspaceFingerprint(nonGitDir)
	if err != nil {
		t.Fatalf("non-git fp1: %v", err)
	}
	// Adding .agy-persist/active.json must NOT alter workspace fingerprint.
	if err := os.MkdirAll(filepath.Join(nonGitDir, ".agy-persist"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nonGitDir, ".agy-persist", "active.json"), []byte(`{"goal_id":"g1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	fp1b, err := WorkspaceFingerprint(nonGitDir)
	if err != nil {
		t.Fatalf("non-git fp1b: %v", err)
	}
	if fp1 != fp1b {
		t.Fatalf("expected .agy-persist to be ignored in non-git fingerprint: %s != %s", fp1, fp1b)
	}
	// Modifying a.txt must alter fingerprint.
	if err := os.WriteFile(filepath.Join(nonGitDir, "a.txt"), []byte("world"), 0o600); err != nil {
		t.Fatal(err)
	}
	fp2, err := WorkspaceFingerprint(nonGitDir)
	if err != nil {
		t.Fatalf("non-git fp2: %v", err)
	}
	if fp1 == fp2 {
		t.Fatalf("expected non-git fingerprint to change after file edit")
	}

	// Git repository fingerprint.
	gitDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", gitDir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	runGit("init")
	if err := os.WriteFile(filepath.Join(gitDir, "tracked.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", "tracked.txt")
	runGit("commit", "-m", "init")

	gfp1, err := WorkspaceFingerprint(gitDir)
	if err != nil {
		t.Fatalf("git fp1: %v", err)
	}
	// Editing tracked file changes fp.
	if err := os.WriteFile(filepath.Join(gitDir, "tracked.txt"), []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gfp2, err := WorkspaceFingerprint(gitDir)
	if err != nil {
		t.Fatalf("git fp2: %v", err)
	}
	if gfp1 == gfp2 {
		t.Fatalf("expected git fingerprint to change after editing tracked file")
	}
	// Creating and then modifying an untracked file changes fp both times.
	if err := os.WriteFile(filepath.Join(gitDir, "new.txt"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	gfp3, err := WorkspaceFingerprint(gitDir)
	if err != nil {
		t.Fatalf("git fp3: %v", err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "new.txt"), []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}
	gfp4, err := WorkspaceFingerprint(gitDir)
	if err != nil {
		t.Fatalf("git fp4: %v", err)
	}
	if gfp2 == gfp3 || gfp3 == gfp4 {
		t.Fatalf("expected git fingerprint to track untracked file creation and edits")
	}
}

func TestRunDeliverablesAndVerifyCommand(t *testing.T) {
	dir := t.TempDir()

	// Missing deliverable fails even when verify_cmd succeeds.
	res := Run(context.Background(), Options{
		Cwd:          dir,
		VerifyCmd:    "echo ok",
		Deliverables: []string{"report.md"},
		Timeout:      10 * time.Second,
	})
	if res.Passed {
		t.Fatalf("expected failure when deliverable missing")
	}
	if len(res.MissingDeliverables) != 1 || res.MissingDeliverables[0] != "report.md" {
		t.Fatalf("expected missing report.md, got %v", res.MissingDeliverables)
	}

	// Empty deliverable fails.
	if err := os.WriteFile(filepath.Join(dir, "report.md"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res = Run(context.Background(), Options{
		Cwd:          dir,
		VerifyCmd:    "echo ok",
		Deliverables: []string{"report.md"},
		Timeout:      10 * time.Second,
	})
	if res.Passed || len(res.EmptyDeliverables) != 1 {
		t.Fatalf("expected empty deliverable failure, got %+v", res)
	}

	// Non-empty deliverable + exit 0 passes.
	if err := os.WriteFile(filepath.Join(dir, "report.md"), []byte("# Done\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res = Run(context.Background(), Options{
		Cwd:          dir,
		VerifyCmd:    "echo ok",
		Deliverables: []string{"report.md"},
		Timeout:      10 * time.Second,
	})
	if !res.Passed || res.ExitCode != 0 {
		t.Fatalf("expected pass, got %+v", res)
	}
}

func TestRunTimeoutKillsProcessGroup(t *testing.T) {
	dir := t.TempDir()
	start := time.Now()
	res := Run(context.Background(), Options{
		Cwd:       dir,
		VerifyCmd: "sh -c 'sleep 30' & wait",
		Timeout:   250 * time.Millisecond,
	})
	elapsed := time.Since(start)
	if res.Passed || !res.TimedOut || res.ExitCode != 124 {
		t.Fatalf("expected timeout result, got %+v", res)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("process group kill took too long: %s", elapsed)
	}
}

func TestNormalizeErrorTailDeterminism(t *testing.T) {
	a := "\x1b[31mFAIL\x1b[0m 2026-12-14T06:42:27Z TestFoo (0.123s) ptr=0x7f12ab34"
	b := "FAIL 2026-12-14T09:11:02.456Z TestFoo (1.987s) ptr=0xdeadbeef01"
	na := NormalizeErrorTail(a)
	nb := NormalizeErrorTail(b)
	if na != nb {
		t.Fatalf("expected identical normalized tails:\nA: %q\nB: %q", na, nb)
	}
	if ErrorHash("fp1", na) != ErrorHash("fp1", nb) {
		t.Fatalf("expected identical error hashes")
	}
	if strings.Contains(na, "0x") || strings.Contains(na, "2026") {
		t.Fatalf("unexpected unnormalized token in %q", na)
	}
}
