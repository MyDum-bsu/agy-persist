package verify

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testTrueCmd() string {
	if runtime.GOOS == "windows" {
		return "exit /b 0"
	}
	return "true"
}

func testDeleteFileCmd(name string) string {
	if runtime.GOOS == "windows" {
		return "del /f /q " + name
	}
	return "rm -f " + name
}

func TestGatePlanValidationAndDigest(t *testing.T) {
	for _, plan := range []GatePlan{
		{}, {VerifyCmds: []string{"ok", " \t"}}, {VerifyCmds: []string{""}, Deliverables: []string{"out"}},
		{VerifyCmds: []string{"ok"}, Deliverables: []string{"../out"}}, {Deliverables: []string{`a\..\out`}},
	} {
		if err := plan.Validate(); err == nil {
			t.Fatalf("invalid gate accepted: %+v", plan)
		}
	}
	plan := GatePlan{Deliverables: []string{"out"}}
	want := fmt.Sprintf("%x", sha256.Sum256([]byte(`{"verify_cmds":[],"deliverables":["out"]}`)))
	if plan.Validate() != nil || plan.ContractDigest() != want {
		t.Fatalf("deliverables-only contract: %s, want %s", plan.ContractDigest(), want)
	}
	plan.VerifyCmds = []string{"first", "second"}
	one := plan.ContractDigest()
	plan.VerifyCmds[0], plan.VerifyCmds[1] = plan.VerifyCmds[1], plan.VerifyCmds[0]
	if one == plan.ContractDigest() || plan.ContractDigest() == want {
		t.Fatal("contract digest lost command order")
	}
}

func TestVerifyMissingDeliverable(t *testing.T) {
	res := Run(context.Background(), Options{Cwd: t.TempDir(), VerifyCmd: testTrueCmd(), Deliverables: []string{"missing.txt"}})
	if res.Passed || res.ArtifactReport.Passed || len(res.MissingDeliverables) != 1 || res.MissingDeliverables[0] != "missing.txt" || res.FailedCmdIndex != -1 || res.ExitCode == 0 {
		t.Fatalf("missing deliverable must fail verification after a successful command: %+v", res)
	}
}

func TestOrderedVerifyStopsOnFirstFailure(t *testing.T) {
	fail := "exit 17"
	if runtime.GOOS == "windows" {
		fail = "exit /b 17"
	}
	for _, index := range []int{0, 1} {
		cwd := t.TempDir()
		cmds := []string{fail, "echo should-not-run > late.marker"}
		if index == 1 {
			cmds = append([]string{"echo first"}, cmds...)
		}
		res := Run(context.Background(), Options{Cwd: cwd, VerifyCmds: cmds})
		if res.Passed || res.FailedCmdIndex != index || res.ExitCode != 17 || len(res.CommandOutputs) != index+1 {
			t.Fatalf("first failing command must stop ordered verification: %+v", res)
		}
		if _, err := os.Stat(filepath.Join(cwd, "late.marker")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("first failing command must stop ordered verification: late marker, err=%v", err)
		}
	}
}

func TestPlanOrderHooksAndFinalArtifact(t *testing.T) {
	cwd := t.TempDir()
	var events []string
	var deadline time.Time
	record := func(ctx context.Context, name string, index int) {
		d, ok := ctx.Deadline()
		if !ok || !deadline.IsZero() && !d.Equal(deadline) {
			t.Fatalf("per-command deadline reset: %s vs %s", d, deadline)
		}
		deadline = d
		events = append(events, fmt.Sprintf("%s%d", name, index))
	}
	locked := false
	plan := GatePlan{VerifyCmds: []string{"echo built > out", "echo again >> out"}, Deliverables: []string{"out"}}
	res := RunPlan(context.Background(), PlanOptions{Cwd: cwd, Plan: plan, Hooks: GateHooks{
		BeforeCommandStart: func(ctx context.Context, i int) error { record(ctx, "before", i); return nil },
		OnProcessStart: func(ctx context.Context, i int, proc ProcIdentity) error {
			if locked || proc.PID <= 1 || proc.StartTicks == "" {
				t.Fatalf("invalid registration %+v", proc)
			}
			if ticks, err := processStartTicks(proc.PID); err != nil || ticks != proc.StartTicks {
				t.Fatalf("process identity mismatch: %s, %v", ticks, err)
			}
			record(ctx, "start", i)
			return nil
		},
		AcquireGateLock: func(ctx context.Context) (func(), error) {
			if locked {
				t.Fatal("gate already held")
			}
			locked = true
			events = append(events, "lock")
			return func() { locked = false; events = append(events, "unlock") }, nil
		},
		ConfirmRelease: func(ctx context.Context, i int) error {
			if !locked {
				t.Fatal("confirm outside gate")
			}
			record(ctx, "confirm", i)
			return nil
		},
		OnCommandFinish: func(ctx context.Context, i int, cleanupErr error) error {
			if locked || cleanupErr != nil {
				t.Fatalf("finish before clean unlock: %v", cleanupErr)
			}
			record(ctx, "finish", i)
			return nil
		},
	}})
	want := "before0 start0 lock confirm0 unlock finish0 before1 start1 lock confirm1 unlock finish1"
	if !res.Passed || res.FailedCmdIndex != -1 || !res.PreFPComplete || !res.PostFPComplete || res.PreWorkspaceFP == res.PostWorkspaceFP || strings.Join(events, " ") != want {
		t.Fatalf("ordered gate protocol: events=%v, result=%+v", events, res)
	}
	content, err := os.ReadFile(filepath.Join(cwd, "out"))
	if err != nil || !strings.Contains(string(content), "built") || !strings.Contains(string(content), "again") || res.ArtifactReport.ArtifactDigests["out"] != fmt.Sprintf("%x", sha256.Sum256(content)) {
		t.Fatalf("artifact digest does not cover final bytes: %v %+v", err, res.ArtifactReport)
	}
	only := RunPlan(context.Background(), PlanOptions{Cwd: cwd, Plan: GatePlan{Deliverables: plan.Deliverables}})
	if !only.Passed || only.ArtifactReport.ArtifactDigests["out"] != res.ArtifactReport.ArtifactDigests["out"] || len(only.CommandOutputs) != 0 {
		t.Fatalf("deliverables-only gate failed: %+v", only)
	}
}

func TestGateErrorsStopSubsequentCommands(t *testing.T) {
	failure := errors.New("synthetic hook failure")
	for _, tc := range []struct {
		name  string
		hooks GateHooks
		ran   bool
	}{
		{"before", GateHooks{BeforeCommandStart: func(context.Context, int) error { return failure }}, false},
		{"start", GateHooks{OnProcessStart: func(context.Context, int, ProcIdentity) error { return failure }}, false},
		{"lock", GateHooks{AcquireGateLock: func(context.Context) (func(), error) { return nil, failure }}, false},
		{"confirm", GateHooks{ConfirmRelease: func(context.Context, int) error { return failure }}, false},
		{"finish", GateHooks{OnCommandFinish: func(context.Context, int, error) error { return failure }}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cwd := t.TempDir()
			res := RunPlan(context.Background(), PlanOptions{Cwd: cwd, Plan: GatePlan{VerifyCmds: []string{"echo first > first", "echo second > second"}}, Hooks: tc.hooks})
			if res.Passed || res.FailedCmdIndex != 0 || !errors.Is(errors.Join(res.RegisterErr, res.CleanupErr), failure) {
				t.Fatalf("hook error ignored: %+v", res)
			}
			if _, err := os.Stat(filepath.Join(cwd, "first")); (err == nil) != tc.ran {
				t.Fatalf("first command ran=%t, want %t", err == nil, tc.ran)
			}
			if _, err := os.Stat(filepath.Join(cwd, "second")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("ran after hook error: %v", err)
			}
		})
	}
}

func TestDeliverableDirGoodSiblingPlusEscapingLink(t *testing.T) {
	cwd := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("not an artifact"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(cwd, "out")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a-good"), []byte("valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "z-escape")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlinks unavailable: %v", err)
		}
		t.Fatal(err)
	}
	res := Run(context.Background(), Options{Cwd: cwd, VerifyCmd: testTrueCmd(), Deliverables: []string{"out"}})
	if res.Passed || res.ArtifactReport.Passed || len(res.ArtifactReport.Issues) != 1 || res.ArtifactReport.Issues[0].Kind != "escape" {
		t.Fatalf("escaping sibling after a good file must fail the artifact audit: %+v", res)
	}
}

func TestArtifactEntryAndNonemptyBoundaries(t *testing.T) {
	cwd := t.TempDir()
	dir := filepath.Join(cwd, "out")
	if err := os.MkdirAll(filepath.Join(dir, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 257; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("file-%03d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	empty := InspectDeliverables(ctx, cwd, []string{"out"})
	if empty.Passed || len(empty.EmptyDeliverables) != 1 || empty.Entries != 259 {
		t.Fatalf("zero-byte-only directory: %+v", empty)
	}
	if err := os.WriteFile(filepath.Join(dir, "nested", "value"), []byte("present"), 0o600); err != nil {
		t.Fatal(err)
	}
	good := InspectDeliverables(ctx, cwd, []string{"out"})
	if !good.Passed || good.Entries != 260 {
		t.Fatalf("nonempty nested artifact: %+v", good)
	}
	root, err := os.OpenRoot(cwd)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	w := newTreeReader(ctx, root, maxArtifactEntries)
	w.entries = maxArtifactEntries - 257
	if _, _, err := w.digest("out"); !errors.Is(err, errEntryLimit) {
		t.Fatalf("artifact budget did not fail closed: %v", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if report := InspectDeliverables(canceled, cwd, []string{"out"}); report.Passed || !errors.Is(report.Err, context.Canceled) {
		t.Fatalf("canceled audit: %+v", report)
	}
}

func TestFingerprintEntryLimitDoesNotFailArtifact(t *testing.T) {
	cwd := t.TempDir()
	if err := os.WriteFile(filepath.Join(cwd, "artifact"), []byte("valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 19_999; i++ {
		if err := os.WriteFile(filepath.Join(cwd, fmt.Sprintf("item-%05d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if fp := ComputeFingerprint(context.Background(), cwd, []string{"artifact"}); !fp.Complete {
		t.Fatalf("20,000 entries should still have a complete fingerprint: %+v", fp)
	}
	if err := os.WriteFile(filepath.Join(cwd, "one-too-many"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res := RunPlan(context.Background(), PlanOptions{Cwd: cwd, Plan: GatePlan{Deliverables: []string{"artifact"}}})
	if !res.Passed || !res.ArtifactReport.Passed || res.PreFPComplete || res.PostFPComplete || res.PreWorkspaceFP != "" || res.PostWorkspaceFP != "" {
		t.Fatalf("20,001 entries must invalidate only the auxiliary fingerprint: %+v", res)
	}
}

func TestFingerprintFileLimitAndNestedRepo(t *testing.T) {
	cwd := t.TempDir()
	ctx := context.Background()
	large := filepath.Join(cwd, "large")
	if err := os.WriteFile(large, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(large, maxFingerprintFileBytes+1); err != nil {
		t.Fatal(err)
	}
	fp := ComputeFingerprint(ctx, cwd, nil)
	if fp.Complete || !errors.Is(fp.Err, errFileLimit) {
		t.Fatalf("oversize file: %+v", fp)
	}
	if report := InspectDeliverables(ctx, cwd, []string{"large"}); !report.Passed {
		t.Fatalf("fingerprint file cap leaked into audit: %+v", report)
	}
	if err := os.Truncate(large, 1); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", cwd, "init").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	if err := os.MkdirAll(filepath.Join(cwd, "nested", ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, ".gitignore"), []byte("nested/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := RunPlan(ctx, PlanOptions{Cwd: cwd, Plan: GatePlan{Deliverables: []string{"large"}}})
	if !res.Passed || !res.HasNestedRepo || res.PreFPComplete || res.PostFPComplete {
		t.Fatalf("nested .git not detected: %+v", res)
	}
}

func TestRunPlanLargeMultilineSecret(t *testing.T) {
	cwd := t.TempDir()
	data := "safe-before\nAPI_KEY=\"first-canary\n" + strings.Repeat("secret-canary\n", 82_000) + "last-canary\"\nsafe-after\n"
	if len(data) <= maxCapturedBytes {
		t.Fatal("fixture must exceed the capture ceiling")
	}
	if err := os.WriteFile(filepath.Join(cwd, "output"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	command := "cat output; exit 3"
	if runtime.GOOS == "windows" {
		command = "type output & exit /b 3"
	}
	res := RunPlan(context.Background(), PlanOptions{Cwd: cwd, Plan: GatePlan{VerifyCmds: []string{command}}})
	if res.Passed || res.ExitCode != 3 || len(res.CommandOutputs) != 1 {
		t.Fatalf("unexpected command result: %s", res.Summary)
	}
	for _, s := range []string{res.Output, res.CommandOutputs[0], res.Tail, res.NormalizedTail} {
		if strings.Contains(s, "canary") || !strings.Contains(s, "safe-after") || !strings.Contains(s, "safe-before") || !strings.Contains(s, "[REDACTED_TRUNCATED]") || len(s) > maxCapturedBytes {
			t.Fatalf("unsafe or incomplete verifier output: %q", s[max(0, len(s)-120):])
		}
	}
}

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
	if runtime.GOOS == "windows" {
		oddName = `odd 'quoted' name.txt`
	}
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
		VerifyCmd:    testTrueCmd(),
		Deliverables: []string{"../sibling.txt"},
		Timeout:      5 * time.Second,
	})
	if res.Passed {
		t.Fatalf("expected ../ deliverable escape to be rejected")
	}

	// P1 #2: Reject absolute path deliverables.
	res = Run(context.Background(), Options{
		Cwd:          cwd,
		VerifyCmd:    testTrueCmd(),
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
			VerifyCmd:    testTrueCmd(),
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
		if runtime.GOOS != "windows" {
			t.Fatal(err)
		}
	} else {
		res = Run(context.Background(), Options{
			Cwd:          cwd,
			VerifyCmd:    testTrueCmd(),
			Deliverables: []string{"escape.txt"},
			Timeout:      5 * time.Second,
		})
		if res.Passed {
			t.Fatalf("expected escaping symlink deliverable to be rejected, got %+v", res)
		}
	}

	// P1 #2: Deliverables checked AFTER verify_cmd — if verify_cmd deletes the deliverable, it MUST fail!
	if err := os.WriteFile(filepath.Join(cwd, "vanish.txt"), []byte("present before verify"), 0o600); err != nil {
		t.Fatal(err)
	}
	res = Run(context.Background(), Options{
		Cwd:          cwd,
		VerifyCmd:    testDeleteFileCmd("vanish.txt"),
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
		VerifyCmd:    testTrueCmd(),
		Deliverables: []string{"empty.txt"},
		Timeout:      5 * time.Second,
	})
	if res.Passed || len(res.EmptyDeliverables) != 1 {
		t.Fatalf("expected empty deliverable failure, got %+v", res)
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
