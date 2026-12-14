package verify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestWorkspaceFingerprintGitAndNonGit(t *testing.T) {
	// Non-git directory fingerprint changes when file content changes.
	nonGitDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(nonGitDir, "a.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	fp1, err := WorkspaceFingerprint(nonGitDir)
	if err != nil {
		t.Fatalf("non-git fp1: %v", err)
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

	// Git repository fingerprint (including binary diffs, quoted/spaced names, and gitignored deliverables).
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
	if err := os.WriteFile(filepath.Join(gitDir, ".gitignore"), []byte("ignored.bin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "tracked.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "data.bin"), []byte{0x00, 0x01, 0x02, 0xff}, 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".gitignore", "tracked.txt", "data.bin")
	runGit("commit", "-m", "init")

	gfp1, err := WorkspaceFingerprint(gitDir)
	if err != nil {
		t.Fatalf("git fp1: %v", err)
	}

	// Editing tracked binary file MUST alter fingerprint (P2 #3: binary-safe git diff --binary + content hash).
	if err := os.WriteFile(filepath.Join(gitDir, "data.bin"), []byte{0x00, 0x01, 0x03, 0xfe}, 0o600); err != nil {
		t.Fatal(err)
	}
	gfpBin1, err := WorkspaceFingerprint(gitDir)
	if err != nil {
		t.Fatalf("git fp bin1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "data.bin"), []byte{0x00, 0x01, 0x04, 0xfd}, 0o600); err != nil {
		t.Fatal(err)
	}
	gfpBin2, err := WorkspaceFingerprint(gitDir)
	if err != nil {
		t.Fatalf("git fp bin2: %v", err)
	}
	if gfp1 == gfpBin1 || gfpBin1 == gfpBin2 {
		t.Fatalf("expected binary file edits to change git fingerprint")
	}

	// Untracked file with spaces and quotes (P2 #3: git status -z without C-quoting corruption).
	oddName := `odd "quoted" name.txt`
	if err := os.WriteFile(filepath.Join(gitDir, oddName), []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	gfpOdd1, err := WorkspaceFingerprint(gitDir)
	if err != nil {
		t.Fatalf("git fp odd1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, oddName), []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	gfpOdd2, err := WorkspaceFingerprint(gitDir)
	if err != nil {
		t.Fatalf("git fp odd2: %v", err)
	}
	if gfpBin2 == gfpOdd1 || gfpOdd1 == gfpOdd2 {
		t.Fatalf("expected quoted/spaced untracked filename edits to alter fingerprint")
	}

	// Gitignored deliverable artifact changes MUST alter WorkspaceFingerprintWithDeliverables.
	dfp1, err := WorkspaceFingerprintWithDeliverables(gitDir, []string{"ignored.bin"})
	if err != nil {
		t.Fatalf("dfp1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "ignored.bin"), []byte("build-v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	dfp2, err := WorkspaceFingerprintWithDeliverables(gitDir, []string{"ignored.bin"})
	if err != nil {
		t.Fatalf("dfp2: %v", err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "ignored.bin"), []byte("build-v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	dfp3, err := WorkspaceFingerprintWithDeliverables(gitDir, []string{"ignored.bin"})
	if err != nil {
		t.Fatalf("dfp3: %v", err)
	}
	if dfp1 == dfp2 || dfp2 == dfp3 {
		t.Fatalf("expected gitignored deliverable changes to alter fingerprint")
	}
}

func TestRunDeliverablesRootedConfinementAndPostVerifyCheck(t *testing.T) {
	parent := t.TempDir()
	cwd := filepath.Join(parent, "work")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(parent, "sibling.txt")
	if err := os.WriteFile(outsideFile, []byte("secret outside"), 0o600); err != nil {
		t.Fatal(err)
	}

	// P1 #1: No verify_cmd and no deliverables MUST fail closed.
	noGate := Run(context.Background(), Options{Cwd: cwd, Timeout: 5 * time.Second})
	if noGate.Passed {
		t.Fatalf("expected gateless verify.Run to fail closed")
	}

	// P1 #2: Reject ../ sibling traversal even if sibling exists.
	res := Run(context.Background(), Options{
		Cwd:          cwd,
		VerifyCmd:    "true",
		Deliverables: []string{"../sibling.txt"},
		Timeout:      5 * time.Second,
	})
	if res.Passed {
		t.Fatalf("expected ../ deliverable escape to be rejected")
	}

	// P1 #2: Reject absolute path deliverables.
	res = Run(context.Background(), Options{
		Cwd:          cwd,
		VerifyCmd:    "true",
		Deliverables: []string{outsideFile},
		Timeout:      5 * time.Second,
	})
	if res.Passed {
		t.Fatalf("expected absolute deliverable path to be rejected")
	}

	// P1 #2: Reject empty / whitespace deliverable entries.
	for _, bad := range []string{"", "   ", "\t"} {
		res = Run(context.Background(), Options{
			Cwd:          cwd,
			VerifyCmd:    "true",
			Deliverables: []string{bad},
			Timeout:      5 * time.Second,
		})
		if res.Passed {
			t.Fatalf("expected whitespace/empty deliverable %q to be rejected", bad)
		}
	}

	// P1 #2: Reject symlink inside cwd escaping outside cwd (via os.OpenRoot).
	escapeLink := filepath.Join(cwd, "escape.txt")
	if err := os.Symlink(outsideFile, escapeLink); err != nil {
		t.Fatal(err)
	}
	res = Run(context.Background(), Options{
		Cwd:          cwd,
		VerifyCmd:    "true",
		Deliverables: []string{"escape.txt"},
		Timeout:      5 * time.Second,
	})
	if res.Passed {
		t.Fatalf("expected escaping symlink deliverable to be rejected, got %+v", res)
	}

	// P1 #2: Deliverables checked AFTER verify_cmd — if verify_cmd deletes the deliverable, it MUST fail!
	if err := os.WriteFile(filepath.Join(cwd, "vanish.txt"), []byte("present before verify"), 0o600); err != nil {
		t.Fatal(err)
	}
	res = Run(context.Background(), Options{
		Cwd:          cwd,
		VerifyCmd:    "rm -f vanish.txt",
		Deliverables: []string{"vanish.txt"},
		Timeout:      5 * time.Second,
	})
	if res.Passed || len(res.MissingDeliverables) != 1 || res.MissingDeliverables[0] != "vanish.txt" {
		t.Fatalf("expected post-verify check to catch deleted deliverable, got %+v", res)
	}

	// P1 #2: Deliverable created by verify_cmd passes post-verify check!
	res = Run(context.Background(), Options{
		Cwd:          cwd,
		VerifyCmd:    "echo built > created.txt",
		Deliverables: []string{"created.txt"},
		Timeout:      5 * time.Second,
	})
	if !res.Passed || res.ExitCode != 0 {
		t.Fatalf("expected post-verify created deliverable to pass, got %+v", res)
	}

	// Empty deliverable fails.
	if err := os.WriteFile(filepath.Join(cwd, "empty.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res = Run(context.Background(), Options{
		Cwd:          cwd,
		VerifyCmd:    "true",
		Deliverables: []string{"empty.txt"},
		Timeout:      5 * time.Second,
	})
	if res.Passed || len(res.EmptyDeliverables) != 1 {
		t.Fatalf("expected empty deliverable failure, got %+v", res)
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

func TestNormalizeErrorTailAndExitCodeErrorHash(t *testing.T) {
	a := "\x1b[31mFAIL\x1b[0m 2026-12-14T06:42:27Z TestFoo (0.123s) ptr=0x7f12ab34"
	b := "FAIL 2026-12-14T09:11:02.456Z TestFoo (1.987s) ptr=0xdeadbeef01"
	na := NormalizeErrorTail(a)
	nb := NormalizeErrorTail(b)
	if na != nb {
		t.Fatalf("expected identical normalized tails:\nA: %q\nB: %q", na, nb)
	}
	if ErrorHash("fp1", 1, na) != ErrorHash("fp1", 1, nb) {
		t.Fatalf("expected identical error hashes for same exit code")
	}
	// P2 #3: Distinct exit codes with identical (even silent empty) tail MUST NOT collide!
	if ErrorHash("fp1", 1, "") == ErrorHash("fp1", 2, "") {
		t.Fatalf("expected distinct error hashes for silent failures with exit 1 vs exit 2")
	}
	if strings.Contains(na, "0x") || strings.Contains(na, "2026") {
		t.Fatalf("unexpected unnormalized token in %q", na)
	}
}

func TestR2RecursiveDeliverableDirectoryFingerprintCatchesIgnoredNestedEdits(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join(gitDir, ".gitignore"), []byte("out/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".gitignore")
	runGit("commit", "-m", "init")

	if err := os.MkdirAll(filepath.Join(gitDir, "out", "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "out", "file"), []byte("bad"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "out", "nested", "deep.txt"), []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}

	fp1, err := WorkspaceFingerprintWithDeliverables(gitDir, []string{"out/"})
	if err != nil {
		t.Fatalf("fp1: %v", err)
	}

	// Same-length modification inside ignored deliverable directory out/ ("bad" -> "yes") MUST change fingerprint!
	if err := os.WriteFile(filepath.Join(gitDir, "out", "file"), []byte("yes"), 0o600); err != nil {
		t.Fatal(err)
	}
	fp2, err := WorkspaceFingerprintWithDeliverables(gitDir, []string{"out/"})
	if err != nil {
		t.Fatalf("fp2: %v", err)
	}
	if fp1 == fp2 {
		t.Fatalf("expected modifying ignored out/file from 'bad' to 'yes' to change deliverable directory fingerprint")
	}

	// Nested subdirectory file edit MUST also change fingerprint!
	if err := os.WriteFile(filepath.Join(gitDir, "out", "nested", "deep.txt"), []byte("v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	fp3, err := WorkspaceFingerprintWithDeliverables(gitDir, []string{"out/"})
	if err != nil {
		t.Fatalf("fp3: %v", err)
	}
	if fp2 == fp3 {
		t.Fatalf("expected modifying nested ignored out/nested/deep.txt to change deliverable directory fingerprint")
	}
}

func TestR2SingleDeadlineCoversGitFingerprintingAndVerifyCmd(t *testing.T) {
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not found")
	}

	gitDir := t.TempDir()
	cmd := exec.Command(realGit, "-C", gitDir, "init")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}

	// Put a slow git wrapper ahead on PATH that sleeps 0.45s before delegating to real git.
	fakeBin := t.TempDir()
	slowGit := filepath.Join(fakeBin, "git")
	script := "#!/bin/sh\nsleep 0.45\nexec " + realGit + " \"$@\"\n"
	if err := os.WriteFile(slowGit, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	start := time.Now()
	res := Run(context.Background(), Options{
		Cwd:       gitDir,
		VerifyCmd: "sleep 0.5",
		Timeout:   600 * time.Millisecond,
	})
	elapsed := time.Since(start)
	if res.Passed || !res.TimedOut || res.ExitCode != 124 {
		t.Fatalf("expected unified deadline timeout (timed_out=true exit=124), got %+v", res)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("unified verify deadline took too long: %s", elapsed)
	}
}

func TestR3Group3DetachedBackgroundChildKilledAndGatedOnRegistration(t *testing.T) {
	// 1. Exact L2_VERDICT_R3 repro: passing shell spawns detached sleep 3 with redirected descriptors and exits immediately.
	//    verify.Run MUST terminate & confirm ESRCH on -pgid before returning!
	t.Run("detached_background_child_killed_on_normal_exit", func(t *testing.T) {
		dir := t.TempDir()
		childPIDFile := filepath.Join(dir, "bg.pid")
		var verifyPGID int
		res := Run(context.Background(), Options{
			Cwd: dir,
			VerifyCmd: fmt.Sprintf(
				`sh -c 'echo $$ > %q; exec sleep 5' </dev/null >/dev/null 2>&1 & sleep 0.08; exit 0`,
				childPIDFile,
			),
			Timeout: 5 * time.Second,
			OnProcessStart: func(_ context.Context, _, pgid int) error {
				verifyPGID = pgid
				return nil
			},
		})
		if !res.Passed || res.CleanupErr != nil {
			t.Fatalf("expected passing verify with clean PGID teardown, got %+v", res)
		}
		if verifyPGID <= 1 {
			t.Fatalf("expected OnProcessStart to observe verify pgid")
		}
		if err := syscall.Kill(-verifyPGID, 0); !errors.Is(err, syscall.ESRCH) {
			_ = syscall.Kill(-verifyPGID, syscall.SIGKILL)
			t.Fatalf("verifier PGID %d survived normal shell exit! kill -0 err=%v", verifyPGID, err)
		}
		b, err := os.ReadFile(childPIDFile)
		if err != nil {
			t.Fatalf("read bg.pid: %v", err)
		}
		var childPID int
		if _, err := fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &childPID); err != nil || childPID <= 1 {
			t.Fatalf("invalid bg.pid %q", string(b))
		}
		if err := syscall.Kill(childPID, 0); !errors.Is(err, syscall.ESRCH) {
			_ = syscall.Kill(childPID, syscall.SIGKILL)
			t.Fatalf("detached background child pid %d survived verify.Run! err=%v", childPID, err)
		}
	})

	// 2. Detached background child that traps SIGTERM MUST still be killed via SIGKILL escalation before verify.Run returns!
	t.Run("sigterm_ignoring_detached_child_escalated_to_sigkill", func(t *testing.T) {
		dir := t.TempDir()
		childPIDFile := filepath.Join(dir, "trap.pid")
		var verifyPGID int
		res := Run(context.Background(), Options{
			Cwd: dir,
			VerifyCmd: fmt.Sprintf(
				`(trap '' TERM; echo $$ > %q; sleep 10) </dev/null >/dev/null 2>&1 & sleep 0.08; exit 0`,
				childPIDFile,
			),
			Timeout: 5 * time.Second,
			OnProcessStart: func(_ context.Context, _, pgid int) error {
				verifyPGID = pgid
				return nil
			},
		})
		if !res.Passed || res.CleanupErr != nil {
			t.Fatalf("expected clean SIGKILL escalation on detached child, got %+v", res)
		}
		if err := syscall.Kill(-verifyPGID, 0); !errors.Is(err, syscall.ESRCH) {
			_ = syscall.Kill(-verifyPGID, syscall.SIGKILL)
			t.Fatalf("SIGTERM-ignoring detached group %d survived verify.Run! err=%v", verifyPGID, err)
		}
	})

	// 3. Execution is strictly gated on OnProcessStart registration: if registration fails, verify_cmd MUST NEVER execute!
	t.Run("execution_gated_on_registration", func(t *testing.T) {
		dir := t.TempDir()
		ranMarker := filepath.Join(dir, "ran.marker")
		res := Run(context.Background(), Options{
			Cwd:       dir,
			VerifyCmd: fmt.Sprintf("touch %q", ranMarker),
			Timeout:   5 * time.Second,
			OnProcessStart: func(_ context.Context, _, _ int) error {
				time.Sleep(100 * time.Millisecond)
				return errors.New("simulated registration failure")
			},
		})
		if res.Passed || res.RegisterErr == nil {
			t.Fatalf("expected registration error failure, got %+v", res)
		}
		if _, err := os.Stat(ranMarker); !os.IsNotExist(err) {
			t.Fatalf("verify_cmd executed BEFORE OnProcessStart registration succeeded!")
		}
	})
}

func TestR3Group7RootedDirSymlinkTraversalCycleAndEscape(t *testing.T) {
	parent := t.TempDir()
	gitDir := filepath.Join(parent, "repo")
	outsideDir := filepath.Join(parent, "outside")
	if err := os.MkdirAll(gitDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "secret.txt"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}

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
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init")
	if err := os.WriteFile(filepath.Join(gitDir, ".gitignore"), []byte("out/\ndata/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".gitignore")
	runGit("commit", "-m", "init")

	if err := os.MkdirAll(filepath.Join(gitDir, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(gitDir, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "data", "file"), []byte("bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../data", filepath.Join(gitDir, "out", "current")); err != nil {
		t.Fatal(err)
	}

	// 1. Modifying data/file behind internal directory symlink out/current -> ../data MUST change fingerprint!
	fp1, err := WorkspaceFingerprintWithDeliverables(gitDir, []string{"out/"})
	if err != nil {
		t.Fatalf("fp1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "data", "file"), []byte("yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fp2, err := WorkspaceFingerprintWithDeliverables(gitDir, []string{"out/"})
	if err != nil {
		t.Fatalf("fp2: %v", err)
	}
	if fp1 == fp2 {
		t.Fatalf("expected editing data/file behind out/current -> ../data to change fingerprint")
	}

	// 2. Directory symlink cycle (data/back -> ../out) MUST terminate cleanly via (dev, ino) tracking!
	if err := os.Symlink("../out", filepath.Join(gitDir, "data", "back")); err != nil {
		t.Fatal(err)
	}
	fpCycle1, err := WorkspaceFingerprintWithDeliverables(gitDir, []string{"out/"})
	if err != nil {
		t.Fatalf("fpCycle1 failed on symlink cycle: %v", err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "data", "file"), []byte("v3!\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fpCycle2, err := WorkspaceFingerprintWithDeliverables(gitDir, []string{"out/"})
	if err != nil {
		t.Fatalf("fpCycle2 failed on symlink cycle: %v", err)
	}
	if fpCycle1 == fpCycle2 {
		t.Fatalf("expected edits inside cyclic symlink graph to still change fingerprint")
	}

	// 3. Escaping directory symlink (out/escape -> ../outside) MUST be rejected/flagged with error!
	if err := os.Symlink(outsideDir, filepath.Join(gitDir, "out", "escape")); err != nil {
		t.Fatal(err)
	}
	if _, err := WorkspaceFingerprintWithDeliverables(gitDir, []string{"out/"}); err == nil {
		t.Fatalf("expected escaping symlink inside deliverable directory to fail fingerprinting")
	}
}
