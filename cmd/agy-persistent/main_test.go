package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"agy-persistent/internal/hooks"
	"agy-persistent/internal/mcp"
	"agy-persistent/internal/store"
	"agy-persistent/internal/supervisor"
)

// TestHelperHookProcess lets integration tests invoke the real CLI hook commands
// as a subprocess from a fake `agy` script without relying on a prebuilt binary.
func TestHelperHookProcess(t *testing.T) {
	if os.Getenv("AGY_PERSISTENT_TEST_HELPER") != "1" && os.Getenv("MCP_CLI_TEST_HELPER") != "1" {
		return
	}
	var hookArgs []string
	for i, a := range os.Args {
		if a == "--" && i+1 < len(os.Args) {
			hookArgs = os.Args[i+1:]
			break
		}
	}
	code := runCLI(context.Background(), hookArgs, os.Stdin, os.Stdout, os.Stderr)
	os.Exit(code)
}

func clearTestEnv(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv(hooks.LegacyEnvGoalID, "")
	t.Setenv("AGY_PERSIST_DB", "")
	t.Setenv(hooks.EnvGoalID, "")
	t.Setenv(hooks.EnvDBPath, "")
	t.Setenv(hooks.EnvWave, "")
	t.Setenv(hooks.EnvGen, "")
	t.Setenv(hooks.EnvToken, "")
}

func TestRunAdmittedUsesAttachedGeneration(t *testing.T) {
	clearTestEnv(t)
	t.Setenv("LOCALAPPDATA", t.TempDir())
	ctx := context.Background()
	stateDir, err := store.ResolveStateDir()
	if err != nil {
		t.Fatal(err)
	}
	bootID, err := store.CurrentBootID()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(stateDir, "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pending, err := st.BeginAdmission(ctx, store.CreateGoalParams{Objective: "admitted owner", Cwd: t.TempDir(), VerifyCmd: "exit 0"})
	if err != nil {
		t.Fatal(err)
	}
	lock, err := store.AcquireWorkspaceLockContext(ctx, stateDir, pending.Cwd)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	g, err := st.PromoteAdmission(ctx, lock, pending.ID, pending.AdmissionIntentID)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AttachSupervisor(ctx, g.ID, g.AdmissionIntentID, g.RunGen, os.Getpid(), 0, ""); err != nil {
		t.Fatal(err)
	}
	sup := supervisor.New(st, nil)
	// Cancellation at the attach boundary must reach the existing drive loop
	// without launching a wave, reacquiring the lock or bumping run_gen.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := sup.RunAdmitted(canceled, g.ID, stateDir, bootID, "wrong-token", g.RunGen); !errors.Is(err, store.ErrAdmissionLost) {
		t.Fatalf("foreign token accepted: %v", err)
	}
	if _, err := sup.RunAdmitted(canceled, g.ID, stateDir, bootID, g.RunToken, g.RunGen+1); !errors.Is(err, store.ErrAdmissionLost) {
		t.Fatalf("foreign generation accepted: %v", err)
	}
	final, err := sup.RunAdmitted(canceled, g.ID, stateDir, bootID, g.RunToken, g.RunGen)
	if err != nil {
		t.Fatal(err)
	}
	if final.Status != store.StatusPaused || final.CurrentWave != 0 || final.RunGen != g.RunGen || final.AdmissionIntentID != g.AdmissionIntentID || final.SupervisorPID != 0 {
		t.Fatalf("incorrect cleanup: status=%s wave=%d gen=%d pid=%d", final.Status, final.CurrentWave, final.RunGen, final.SupervisorPID)
	}
	if err := st.ReleaseClaim(lock, g.ID, g.AdmissionIntentID); err != nil {
		t.Fatal(err)
	}
}

func TestStrictCLIArityAndGateAdmissionHaveNoSideEffects(t *testing.T) {
	clearTestEnv(t)
	root, cwd := t.TempDir(), t.TempDir()
	t.Setenv("XDG_STATE_HOME", root)
	t.Setenv("LOCALAPPDATA", root)
	db := filepath.Join(root, "db", "ledger.db")
	t.Setenv(hooks.EnvDBPath, db)
	cases := [][]string{
		{"run", "--db", db, "--goal", "extra", "--cwd", cwd, "--verify", "true", "stray"},
		{"run", "--db", db, "--goal", "blank", "--cwd", cwd, "--verify", "true", "--verify", " \t "},
		{"run", "--goal-file", "must-not-read", "--verify", "", "--deliverable", "a"},
		{"run", "--goal-file", "must-not-read", "--verify", "true", "extra"},
		{"run", "--goal", "gate", "--verify", "true", "--expected-prev-gen", "0"},
		{"list", "--json", "extra"}, {"hook"}, {"hook", "stop", "extra"}, {"mcp", "extra"}, {"version", "extra"},
		{"status", "one", "--json", "two"}, {"status", "--", "one", "--json"},
	}
	for _, command := range []string{"resume", "pause", "cancel", "report"} {
		cases = append(cases, []string{command, "--db", db}, []string{command, "id", "--db", db, "extra"})
	}
	for _, args := range cases {
		var out, diag bytes.Buffer
		code := runCLI(context.Background(), args, strings.NewReader(""), &out, &diag)
		if code != 1 || strings.Contains(diag.String(), "opening ledger") || strings.Contains(diag.String(), "reading --goal-file") || strings.Contains(diag.String(), "no goal found") {
			t.Fatalf("not rejected at parsing boundary: %v: code=%d stderr=%s", args, code, diag.String())
		}
		if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
			t.Fatalf("%v had side effects: %v %v", args, entries, err)
		}
	}
}

func TestCLISanitizesLegacyRowsAndReportsReadErrors(t *testing.T) {
	clearTestEnv(t)
	db := filepath.Join(t.TempDir(), "state", "ledger.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const secret = "API_KEY=LegacyCliCanary"
	g, err := st.CreateGoal(store.CreateGoalParams{Cwd: t.TempDir(), Objective: secret, Name: secret, Model: secret, Effort: secret, VerifyCmds: []string{"echo privateCommandCanary", "echo ignored"}, Deliverables: []string{secret}})
	if err != nil {
		t.Fatal(err)
	}
	gen, tok, err := st.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}
	w, err := st.StartWave(g.ID, gen)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`UPDATE goals SET last_verify_summary=?,last_error_tail=?,last_verify_status=? WHERE id=?`, secret, tok, secret, g.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`UPDATE waves SET conversation_id=?,handoff_reason=?,error=? WHERE id=?`, secret, secret, tok, w.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.LogEvent(g.ID, w.WaveNum, secret, "old check: echo privateCommandCanary; "+secret, map[string]any{"verify_cmd": "privateCommandCanary"}); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordWaveReceipt(store.WaveReceipt{GoalID: g.ID, RunGen: gen, WaveNum: w.WaveNum, ExecutionOutcome: secret, ResetReason: secret}); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"status", g.ID, "--json"}, {"list", "--json"}, {"status", g.ID}, {"list"}, {"report", g.ID}, {"pause", g.ID, "--json"}, {"cancel", g.ID, "--json"}} {
		var out, diag bytes.Buffer
		code := runCLI(context.Background(), append(args, "--db", db), strings.NewReader(""), &out, &diag)
		if code != 0 || !strings.Contains(out.String(), "[REDACTED]") {
			t.Fatalf("%v: code=%d no sanitized output; %s", args, code, diag.String())
		}
		for _, bad := range []string{"LegacyCliCanary", "privateCommandCanary", "verify_cmd", "run_token", tok} {
			if strings.Contains(out.String()+diag.String(), bad) {
				t.Fatalf("%v leaked protected data", args)
			}
		}
	}
	for _, table := range []string{"wave_receipts", "events", "waves"} {
		if _, err := st.DB().Exec(`ALTER TABLE ` + table + ` RENAME TO missing_` + table); err != nil {
			t.Fatal(err)
		}
		var out, diag bytes.Buffer
		code := runCLI(context.Background(), []string{"report", g.ID, "--db", db}, strings.NewReader(""), &out, &diag)
		if code == 0 || out.Len() != 0 || !strings.Contains(diag.String(), table) {
			t.Fatalf("read fault hidden: %s code=%d stderr=%s", table, code, diag.String())
		}
	}
}

func TestCLIIntentFenceAndWorkspaceContention(t *testing.T) {
	clearTestEnv(t)
	ctx := context.Background()
	cwd := t.TempDir()
	db := filepath.Join(t.TempDir(), "state", "ledger.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	g, err := st.BeginAdmission(ctx, store.CreateGoalParams{Objective: "intent owner", Cwd: cwd, VerifyCmd: "exit 0"})
	if err != nil {
		t.Fatal(err)
	}
	for _, mismatch := range [][2]string{{store.NewAttemptID(), "0"}, {g.AdmissionIntentID, "1"}} {
		var out, diag bytes.Buffer
		args := []string{"resume", g.ID, "--db", db, "--intent-id", mismatch[0], "--expected-prev-gen", mismatch[1]}
		if code := runCLI(ctx, args, strings.NewReader(""), &out, &diag); code != 1 || !strings.Contains(diag.String(), store.ErrAdmissionLost.Error()) {
			t.Fatalf("mismatched intent not rejected: %d %s", code, diag.String())
		}
		check, err := st.GetGoal(g.ID)
		if err != nil || check.Status != store.StatusStarting || check.AdmissionIntentID != g.AdmissionIntentID {
			t.Fatalf("mismatched child mutated winner: %v", err)
		}
	}
	lock, err := store.AcquireWorkspaceLock(cwd)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	var out, diag bytes.Buffer
	if code := runCLI(ctx, []string{"run", "--db", db, "--goal-id", g.ID, "--intent-id", g.AdmissionIntentID, "--expected-prev-gen", "0"}, strings.NewReader(""), &out, &diag); code != 1 {
		t.Fatalf("contending run was admitted: code=%d", code)
	}
	if _, err := st.GetGoal(g.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("failed admission left a phantom row: %v", err)
	}
}

func TestCLICrossPlatformCoreCommands(t *testing.T) {
	clearTestEnv(t)

	// 1. version & help
	var out, errBuf bytes.Buffer
	if code := runCLI(context.Background(), []string{"version"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("version failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "agy-persistent 0.3.0") {
		t.Fatalf("unexpected version output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"help"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("help failed: code=%d stderr=%s", code, errBuf.String())
	}

	// 2. list on missing ledger returns empty JSON array cleanly
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"list", "--db", dbPath, "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("list missing failed: code=%d stderr=%s", code, errBuf.String())
	}
	if strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("expected [], got %q", out.String())
	}

	// 3. Seed goal in SQLite ledger and exercise status, list, report, pause, cancel
	cwd := t.TempDir()
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	g, err := st.CreateGoal(store.CreateGoalParams{
		Name:      "cross-platform-smoke",
		Objective: "verify cross-platform CLI commands",
		Cwd:       cwd,
		VerifyCmd: "exit 0",
	})
	if err != nil {
		st.Close()
		t.Fatal(err)
	}
	st.Close()

	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"status", g.ID, "--db", dbPath, "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("status failed: code=%d stderr=%s", code, errBuf.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("status invalid json: %v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "run_token") {
		t.Fatalf("security leak: run_token in status json")
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"report", g.ID, "--db", dbPath}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("report failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "# `agy-persistent` Telemetry Report:") {
		t.Fatalf("unexpected report output: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"pause", g.ID, "--db", dbPath}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("pause failed: code=%d stderr=%s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"cancel", g.ID, "--db", dbPath}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("cancel failed: code=%d stderr=%s", code, errBuf.String())
	}

	// 4. Hook no-op fast path
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"hook", "stop"}, strings.NewReader(`{}`), &out, &errBuf); code != 0 {
		t.Fatalf("hook stop failed: code=%d stderr=%s", code, errBuf.String())
	}
	if strings.TrimSpace(out.String()) != "{}" {
		t.Fatalf("expected {}, got %q", out.String())
	}

	// 5. Validation rejections: gateless, escaping deliverable, retired model
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"run", "--goal", "no gate", "--cwd", cwd, "--db", dbPath}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("expected gateless run rejected")
	}
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"run", "--goal", "escape", "--deliverable", "../escape.txt", "--cwd", cwd, "--db", dbPath}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("expected escaping deliverable rejected")
	}
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"run", "--goal", "retired", "--verify", "exit 0", "--model", "gemini-4-argon", "--cwd", cwd, "--db", dbPath}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("expected retired model rejected")
	}

	// 6. Native MCP stdio server subcommand smoke check
	out.Reset()
	errBuf.Reset()
	mcpReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n"
	if code := runCLI(context.Background(), []string{"mcp"}, strings.NewReader(mcpReq), &out, &errBuf); code != 0 {
		t.Fatalf("mcp subcommand failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"persist_start"`) || !strings.Contains(out.String(), `"persist_cancel"`) {
		t.Fatalf("unexpected mcp tools/list output: %s", out.String())
	}
}

func TestListStatusFromHomeDirAllowedWhileGoalCwdStillConfined(t *testing.T) {
	// Simulate default ledger under $HOME/.local/state/agy-persistent/ledger.db while shell cwd IS $HOME.
	fakeHome := t.TempDir()
	xdgState := filepath.Join(fakeHome, ".local", "state")
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("LOCALAPPDATA", xdgState)
	t.Setenv("XDG_STATE_HOME", xdgState)
	t.Setenv("AGY_PERSIST_DB", "")
	t.Setenv(hooks.EnvGoalID, "")
	t.Setenv(hooks.EnvDBPath, "")
	t.Setenv(hooks.EnvWave, "")
	t.Setenv(hooks.EnvGen, "")
	t.Setenv(hooks.EnvToken, "")

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// Register restore BEFORE Chdir (and after t.TempDir()) so Windows can remove fakeHome cleanly.
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	projDir := filepath.Join(fakeHome, "projects", "demo-app")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	defaultDB, err := store.DefaultDBPath()
	if err != nil {
		t.Fatalf("DefaultDBPath: %v", err)
	}
	if !store.PathWithinDir(defaultDB, fakeHome) {
		t.Fatalf("expected default DB %q to reside inside fakeHome %q", defaultDB, fakeHome)
	}

	verifyOK := "exit 0"
	if runtime.GOOS == "windows" {
		verifyOK = "exit /b 0"
	}

	// Seed a goal whose goal.Cwd is projDir (outside defaultDB).
	st, err := store.Open(defaultDB)
	if err != nil {
		t.Fatalf("open default db: %v", err)
	}
	g, err := st.CreateGoal(store.CreateGoalParams{
		Name:      "home-ergonomics",
		Objective: "test list/status/report/pause/cancel from $HOME",
		Cwd:       projDir,
		VerifyCmd: verifyOK,
	})
	if err != nil {
		st.Close()
		t.Fatal(err)
	}
	st.Close()

	// Now chdir to fakeHome (ancestor of defaultDB!).
	if err := os.Chdir(fakeHome); err != nil {
		t.Fatal(err)
	}

	// 1. CLI list, status (with & without goal-id), report, pause, cancel MUST ALL WORK from $HOME!
	var out, errBuf bytes.Buffer
	if code := runCLI(context.Background(), []string{"list", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("list from $HOME failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), g.ID) {
		t.Fatalf("list from $HOME missing goal %s: %s", g.ID, out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"status", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("status (no id, no --cwd) from $HOME failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), g.ID) {
		t.Fatalf("status (no id) from $HOME did not resolve latest goal %s: %s", g.ID, out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"status", g.ID, "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("status <id> from $HOME failed: code=%d stderr=%s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"report", g.ID}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("report <id> from $HOME failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), g.ID) {
		t.Fatalf("report from $HOME missing goal %s: %s", g.ID, out.String())
	}

	// 2. MCP persist_list & persist_status (without cwd) MUST WORK from $HOME!
	srv := mcp.NewServer("0.2.0", nil)
	mcpBatch := fmt.Sprintf(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"persist_list","arguments":{}}}`+"\n"+
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"persist_status","arguments":{}}}`+"\n"+
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"persist_status","arguments":{"goal_id":%q}}}`+"\n"+
			`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"persist_status","arguments":{"cwd":%q}}}`+"\n",
		g.ID, fakeHome,
	)
	out.Reset()
	if err := srv.Serve(context.Background(), strings.NewReader(mcpBatch), &out); err != nil {
		t.Fatalf("mcp serve from $HOME failed: %v", err)
	}
	mcpLines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(mcpLines) != 4 {
		t.Fatalf("expected 4 MCP responses, got %d:\n%s", len(mcpLines), out.String())
	}
	for i := 0; i < 3; i++ {
		if strings.Contains(mcpLines[i], `"isError":true`) || !strings.Contains(mcpLines[i], g.ID) {
			t.Fatalf("MCP call %d from $HOME failed: %s", i+1, mcpLines[i])
		}
	}
	// Call 4 passed explicit cwd=$HOME -> MUST STILL BE REJECTED!
	if !strings.Contains(mcpLines[3], `"isError":true`) || !strings.Contains(mcpLines[3], "outside workspace") {
		t.Fatalf("expected MCP persist_status with explicit cwd=$HOME to be rejected, got: %s", mcpLines[3])
	}

	// 3. CLI pause & cancel by ID from $HOME MUST WORK!
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"pause", g.ID}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("pause <id> from $HOME failed: code=%d stderr=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"cancel", g.ID}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("cancel <id> from $HOME failed: code=%d stderr=%s", code, errBuf.String())
	}

	// 4. STRICT CONFINEMENT STILL ENFORCED:
	// 4a. `run --cwd $HOME` MUST STILL BE REJECTED!
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{
		"run", "--goal", "bad home run", "--verify", verifyOK, "--cwd", fakeHome,
	}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("SECURITY REGRESSION: run --cwd $HOME was accepted!")
	}
	// 4b. `status --cwd $HOME` MUST STILL BE REJECTED!
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{
		"status", "--cwd", fakeHome,
	}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("SECURITY REGRESSION: status --cwd $HOME was accepted!")
	}
	// 4c. DB path containing '..' MUST BE REJECTED!
	sep := string(filepath.Separator)
	dotDotDB := filepath.Join(xdgState, "agy-persistent") + sep + ".." + sep + "agy-persistent" + sep + "ledger.db"
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{
		"list", "--db", dotDotDB,
	}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("SECURITY REGRESSION: list --db with '..' segment was accepted!")
	}
	// 4d. DB residing inside its own recorded goal.Cwd MUST STILL BE REJECTED by list/status/report/pause/cancel AND OpenExistingForGoal!
	evilRepo := filepath.Join(fakeHome, "evil-repo")
	evilDB := filepath.Join(evilRepo, "state", "ledger.db")
	stEvil, err := store.Open(evilDB)
	if err != nil {
		t.Fatal(err)
	}
	gEvil, err := stEvil.CreateGoal(store.CreateGoalParams{
		Objective: "db inside recorded goal cwd",
		Cwd:       evilRepo,
		VerifyCmd: verifyOK,
	})
	if err != nil {
		stEvil.Close()
		t.Fatal(err)
	}
	stEvil.Close()

	if _, err := store.OpenExistingForGoal(evilDB, gEvil.ID); !errors.Is(err, store.ErrInvalidPath) {
		t.Fatalf("expected OpenExistingForGoal to reject DB inside recorded goal.Cwd, got %v", err)
	}
	for _, cmdArgs := range [][]string{
		{"list", "--db", evilDB},
		{"status", gEvil.ID, "--db", evilDB},
		{"report", gEvil.ID, "--db", evilDB},
		{"pause", gEvil.ID, "--db", evilDB},
		{"cancel", gEvil.ID, "--db", evilDB},
	} {
		out.Reset()
		errBuf.Reset()
		if code := runCLI(context.Background(), cmdArgs, strings.NewReader(""), &out, &errBuf); code == 0 {
			t.Fatalf("SECURITY REGRESSION: %v accepted DB inside recorded goal.Cwd!", cmdArgs)
		}
	}
}

func TestV02R2CLIReadOnlyInspectionKeepsZeroByteDBUntouched(t *testing.T) {
	fakeHome := t.TempDir()
	stateRoot := filepath.Join(fakeHome, ".local", "state")
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("LOCALAPPDATA", stateRoot)
	t.Setenv("XDG_STATE_HOME", stateRoot)
	t.Setenv("AGY_PERSIST_DB", "")
	t.Setenv(hooks.EnvGoalID, "")
	t.Setenv(hooks.EnvDBPath, "")

	stateDir, err := store.ResolveStateDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateMissingDirs0700(stateDir); err != nil {
		t.Fatal(err)
	}
	zeroDB := filepath.Join(stateDir, "ledger.db")
	f, err := store.OpenPrivateFile(zeroDB, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	// Run CLI list, list --json, status, status <id>, report <id> from fakeHome!
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	if err := os.Chdir(fakeHome); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := runCLI(context.Background(), []string{"list"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("list on 0-byte DB failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "No goals recorded.") {
		t.Fatalf("expected 'No goals recorded.' on 0-byte DB, got %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"list", "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("list --json on 0-byte DB failed: code=%d stderr=%s", code, errBuf.String())
	}
	if strings.TrimSpace(out.String()) != "[]" {
		t.Fatalf("expected [] from list --json on 0-byte DB, got %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"status"}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("expected status on 0-byte DB to exit non-zero")
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"status", "g-missing"}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("expected status g-missing on 0-byte DB to exit non-zero")
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"report", "g-missing"}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("expected report g-missing on 0-byte DB to exit non-zero")
	}

	info, err := os.Stat(zeroDB)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatalf("P1 REGRESSION: CLI list/status/report grew 0-byte DB to %d bytes!", info.Size())
	}
	for _, sc := range []string{zeroDB + "-wal", zeroDB + "-shm", zeroDB + "-journal"} {
		if _, err := os.Lstat(sc); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("P1 REGRESSION: CLI inspection created sidecar %s", sc)
		}
	}
}
