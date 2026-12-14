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

	"agy-persist/internal/hooks"
	"agy-persist/internal/mcp"
	"agy-persist/internal/store"
)

// TestHelperHookProcess lets integration tests invoke the real CLI hook commands
// as a subprocess from a fake `agy` script without relying on a prebuilt binary.
func TestHelperHookProcess(t *testing.T) {
	if os.Getenv("AGY_PERSIST_TEST_HELPER") != "1" {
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
	t.Setenv(hooks.EnvGoalID, "")
	t.Setenv(hooks.EnvDBPath, "")
	t.Setenv(hooks.EnvWave, "")
	t.Setenv(hooks.EnvGen, "")
	t.Setenv(hooks.EnvToken, "")
}

func TestCLICrossPlatformCoreCommands(t *testing.T) {
	clearTestEnv(t)

	// 1. version & help
	var out, errBuf bytes.Buffer
	if code := runCLI(context.Background(), []string{"version"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("version failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "agy-persist") {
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
	if !strings.Contains(out.String(), "# `agy-persist` Telemetry Report:") {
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
	// Simulate default ledger under $HOME/.local/state/agy-persist/ledger.db while shell cwd IS $HOME.
	fakeHome := t.TempDir()
	xdgState := filepath.Join(fakeHome, ".local", "state")
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("LOCALAPPDATA", xdgState)
	t.Setenv("XDG_STATE_HOME", xdgState)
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
	dotDotDB := filepath.Join(xdgState, "agy-persist") + sep + ".." + sep + "agy-persist" + sep + "ledger.db"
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
	f, err := os.OpenFile(zeroDB, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_ = store.ApplyPrivateFileACL(f)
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
