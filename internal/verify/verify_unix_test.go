//go:build unix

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

func TestCancelAfterRegisterBeforeRelease(t *testing.T) {
	for _, inside := range []bool{false, true} {
		name := "after_register_before_lock"
		if inside {
			name = "after_confirm_inside_lock"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cwd := t.TempDir()
			gate := make(chan struct{}, 1)
			lock := func(ctx context.Context) (func(), error) {
				select {
				case gate <- struct{}{}:
					return func() { <-gate }, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			paused, proceed := make(chan struct{}), make(chan struct{})
			barrier := func() {
				close(paused)
				select {
				case <-proceed:
				case <-ctx.Done():
				}
			}
			var proc ProcIdentity
			var revoked, confirmed, finished bool
			hooks := GateHooks{
				OnProcessStart:  func(_ context.Context, _ int, p ProcIdentity) error { proc = p; return nil },
				AcquireGateLock: lock,
				ConfirmRelease: func(context.Context, int) error {
					if revoked {
						return ErrCanceled
					}
					confirmed = true
					return nil
				},
				OnCommandFinish: func(_ context.Context, _ int, cleanupErr error) error { finished = true; return cleanupErr },
			}
			command := "echo leaked > marker"
			if inside {
				hooks.beforeRelease = barrier
				// The marker is possible only after the canceler has killed
				// the group and supplied the post-cancel permit.
				command = "echo started > started; while [ ! -e permit ]; do :; done; echo leaked > marker"
			} else {
				hooks.afterRegister = barrier
			}
			done := make(chan Result, 1)
			go func() {
				done <- RunPlan(ctx, PlanOptions{Cwd: cwd, Plan: GatePlan{VerifyCmds: []string{command}}, Hooks: hooks})
			}()
			select {
			case <-paused:
			case <-ctx.Done():
				t.Fatal("gate barrier not reached")
			}
			if proc.PID <= 1 || proc.PGID != proc.PID || proc.StartTicks == "" || confirmed != inside {
				t.Fatalf("wrong gate boundary: %+v confirmed=%t", proc, confirmed)
			}
			if _, err := os.Stat(filepath.Join(cwd, "started")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("child ran before physical gate release")
			}
			if !inside {
				// Commit revocation before the runner acquires the gate. The
				// stale runner must kill its own suspended process, never release.
				unlock, err := lock(ctx)
				if err != nil {
					t.Fatal(err)
				}
				revoked = true
				unlock()
				close(proceed)
			} else {
				blocked := make(chan bool, 1)
				killed := make(chan error, 1)
				go func() {
					// A nonblocking attempt proves exclusion without sleeps.
					select {
					case gate <- struct{}{}:
						<-gate
						blocked <- false
						return
					default:
						blocked <- true
					}
					unlock, err := lock(ctx)
					if err != nil {
						killed <- err
						return
					}
					defer unlock()
					// Release won the race. Observe a real running child before
					// committing cancel and killing the registered identity.
					for {
						if _, err := os.Stat(filepath.Join(cwd, "started")); err == nil {
							break
						}
						if ctx.Err() != nil {
							killed <- ctx.Err()
							return
						}
						time.Sleep(time.Millisecond)
					}
					revoked = true
					if err := syscall.Kill(-proc.PGID, syscall.SIGKILL); err != nil {
						killed <- err
						return
					}
					for !errors.Is(syscall.Kill(-proc.PGID, 0), syscall.ESRCH) {
						if ctx.Err() != nil {
							killed <- ctx.Err()
							return
						}
						time.Sleep(time.Millisecond)
					}
					killed <- os.WriteFile(filepath.Join(cwd, "permit"), nil, 0o600)
				}()
				if !<-blocked {
					t.Fatal("cancel acquired gate between ConfirmRelease and physical release")
				}
				close(proceed)
				if err := <-killed; err != nil {
					t.Fatalf("serialized cancel failed: %v", err)
				}
			}
			var res Result
			select {
			case res = <-done:
			case <-ctx.Done():
				t.Fatal("verification did not settle after cancel")
			}
			if !revoked || res.Passed || !finished || res.CleanupErr != nil || res.FailedCmdIndex != 0 || !inside && !errors.Is(res.RegisterErr, ErrCanceled) {
				t.Fatalf("bad cancellation result: %+v", res)
			}
			if _, err := os.Stat(filepath.Join(cwd, "marker")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("post-cancel marker written: %v", err)
			}
			if err := syscall.Kill(-proc.PGID, 0); !errors.Is(err, syscall.ESRCH) {
				t.Fatalf("canceled verifier group survived: %v", err)
			}
		})
	}
}

func TestRootedArtifactAliasesAndRejections(t *testing.T) {
	cwd := t.TempDir()
	for _, dir := range []string{"out", "data"} {
		if err := os.Mkdir(filepath.Join(cwd, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(cwd, "data", "valid"), []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"a": "../data", "b": "../data", "c": "../data/valid",
		"abs-dir": filepath.Join(cwd, "data"), "abs-file": filepath.Join(cwd, "data", "valid"),
	} {
		if err := os.Symlink(target, filepath.Join(cwd, "out", name)); err != nil {
			t.Fatal(err)
		}
	}
	inspect := func() ArtifactReport { return InspectDeliverables(context.Background(), cwd, []string{"out"}) }
	first := inspect()
	if !first.Passed || first.ArtifactDigests["out"] == "" || inspect().ArtifactDigests["out"] != first.ArtifactDigests["out"] {
		t.Fatalf("legitimate aliases must pass: %+v", first)
	}
	if err := os.WriteFile(filepath.Join(cwd, "data", "valid"), []byte("def"), 0o600); err != nil {
		t.Fatal(err)
	}
	if inspect().ArtifactDigests["out"] == first.ArtifactDigests["out"] {
		t.Fatal("directory digest missed alias content")
	}
	bad := filepath.Join(cwd, "out", "z-bad")
	for _, tc := range []struct{ kind, target string }{
		{"cycle", "."}, {"cycle", "z-bad"}, {"dangling", "missing"}, {"escape", "../../outside"},
		{"escape", cwd + "/out/../data/valid"}, {"special", ""},
	} {
		var err error
		if tc.kind == "special" {
			err = syscall.Mkfifo(bad, 0o600)
		} else {
			err = os.Symlink(tc.target, bad)
		}
		if err != nil {
			t.Fatal(err)
		}
		if got := inspect(); got.Passed || len(got.Issues) != 1 || got.Issues[0].Kind != tc.kind {
			t.Fatalf("expected %s: %+v", tc.kind, got)
		}
		if err := os.Remove(bad); err != nil {
			t.Fatal(err)
		}
	}
	if os.Geteuid() != 0 {
		if err := os.Mkdir(bad, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(bad, 0o700)
		if got := inspect(); got.Passed || len(got.Issues) != 1 || got.Issues[0].Kind != "unreadable" {
			t.Fatalf("unreadable directory accepted: %+v", got)
		}
	}
}

func TestPostCommandNestedEscape(t *testing.T) {
	cwd := t.TempDir()
	if err := os.Mkdir(filepath.Join(cwd, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), Options{Cwd: cwd, VerifyCmd: "echo ok > out/good; ln -s / out/escape", Deliverables: []string{"out"}})
	if res.Passed || !res.PreFPComplete || res.PostFPComplete || len(res.ArtifactReport.Issues) != 1 || res.ArtifactReport.Issues[0].Kind != "escape" {
		t.Fatalf("post-command nested escape accepted: %+v", res)
	}
}

func TestVerifierAndGitEnvironmentAndGitByteLimit(t *testing.T) {
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	cwd, bin := t.TempDir(), t.TempDir()
	if out, err := exec.Command(realGit, "-C", cwd, "init").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	t.Setenv("AGY_PERSISTENT_TOKEN", "control-canary")
	t.Setenv("AGY_PERSIST_TOKEN", "legacy-canary")
	t.Setenv("OpenAI_custom", "provider-canary")
	t.Setenv("FOO_PRIVATE_KEY", "key-canary")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	guard := `test -z "${AGY_PERSISTENT_TOKEN+x}${AGY_PERSIST_TOKEN+x}${OpenAI_custom+x}${FOO_PRIVATE_KEY+x}" || exit 78`
	script := "#!/bin/sh\n" + guard + "\nexec " + realGit + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	res := Run(context.Background(), Options{Cwd: cwd, VerifyCmd: guard + "; echo ok > good", Deliverables: []string{"good"}})
	if !res.Passed || !res.PreFPComplete || !res.PostFPComplete {
		t.Fatalf("verifier or git inherited a control credential: %+v", res)
	}
	if os.Getenv("AGY_PERSISTENT_TOKEN") != "control-canary" || os.Getenv("AGY_PERSIST_TOKEN") != "legacy-canary" {
		t.Fatal("host environment mutated")
	}
	script = "#!/bin/sh\n" + guard + "\ncase \"$3\" in diff) exec head -c 4194305 /dev/zero;; esac\nexec " + realGit + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	fp := ComputeFingerprint(context.Background(), cwd, nil)
	if fp.Complete || !errors.Is(fp.Err, errGitLimit) {
		t.Fatalf("unbounded git probe: %+v", fp)
	}
	res = Run(context.Background(), Options{Cwd: cwd, Deliverables: []string{"good"}})
	if !res.Passed || res.PreFPComplete || res.PostFPComplete {
		t.Fatalf("git byte cap corrupted artifact gate: %+v", res)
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
