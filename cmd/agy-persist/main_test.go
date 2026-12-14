package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agy-persist/internal/hooks"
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
