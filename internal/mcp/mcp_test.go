package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"agy-persist/internal/hooks"
	"agy-persist/internal/store"
)

// TestHelperDetachedSupervisor acts as a cross-platform stand-in for `agy-persist run|resume`
// when launched detached by persist_start / persist_resume during unit tests (works on Linux,
// macOS, and Windows without relying on POSIX shell scripts).
func TestHelperDetachedSupervisor(t *testing.T) {
	if os.Getenv("MCP_DETACHED_HELPER") != "1" {
		return
	}
	var args []string
	for i, a := range os.Args {
		if a == "--" && i+1 < len(os.Args) {
			args = os.Args[i+1:]
			break
		}
	}
	if len(args) == 0 {
		os.Exit(2)
	}

	flagVal := func(name string) string {
		for i := 0; i < len(args); i++ {
			if args[i] == name && i+1 < len(args) {
				return args[i+1]
			}
			if strings.HasPrefix(args[i], name+"=") {
				return strings.TrimPrefix(args[i], name+"=")
			}
		}
		return ""
	}
	hasFlag := func(name string) bool {
		for _, a := range args {
			if a == name || strings.HasPrefix(a, name+"=") {
				return true
			}
		}
		return false
	}

	switch args[0] {
	case "run":
		dbPath := flagVal("--db")
		goalID := flagVal("--goal-id")
		goalText := flagVal("--goal")
		cwd := flagVal("--cwd")
		verifyCmd := flagVal("--verify")
		name := flagVal("--name")
		yolo := hasFlag("--yolo")

		fmt.Fprintf(os.Stdout, "[helper] starting detached run goal_id=%s yolo=%v\n", goalID, yolo)
		st, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[helper] open db error: %v\n", err)
			os.Exit(1)
		}
		g, err := st.CreateGoal(store.CreateGoalParams{
			ID:        goalID,
			Name:      name,
			Objective: goalText,
			Cwd:       cwd,
			VerifyCmd: verifyCmd,
			Yolo:      yolo,
		})
		if err != nil {
			_ = st.Close()
			fmt.Fprintf(os.Stderr, "[helper] create goal error: %v\n", err)
			os.Exit(1)
		}
		gen, _, err := st.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), store.ProcessStartTicks(os.Getpid()))
		if err != nil {
			_ = st.Close()
			os.Exit(1)
		}
		w, err := st.StartWave(g.ID, gen)
		if err != nil {
			_ = st.Close()
			os.Exit(1)
		}
		_ = st.UpdateWaveUsage(g.ID, w.WaveNum, gen, store.TokenUsage{
			InputTokens:     1000,
			OutputTokens:    200,
			ThinkingTokens:  100,
			CacheReadTokens: 1000,
			TotalTokens:     1300,
		}, 2, 1.5)
		_ = st.RecordToolMask(g.ID, w.WaveNum, gen, 4096, "run_command", filepath.Join(filepath.Dir(dbPath), "tool-logs", "sample.log"))
		_ = st.Close()

		// Stay briefly alive so pause/cancel tests can inspect the active goal cleanly, then exit.
		time.Sleep(150 * time.Millisecond)
		os.Exit(0)

	case "resume":
		if len(args) < 2 {
			os.Exit(2)
		}
		goalID := args[1]
		dbPath := flagVal("--db")
		fmt.Fprintf(os.Stdout, "[helper] resuming goal_id=%s\n", goalID)
		st, err := store.Open(dbPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[helper] open db error: %v\n", err)
			os.Exit(1)
		}
		_, _, err = st.PrepareResume(goalID, store.ResumeOverrides{})
		_ = st.Close()
		if err != nil {
			fmt.Fprintf(os.Stderr, "[helper] prepare resume error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)

	default:
		os.Exit(2)
	}
}

func runRPCRequests(t *testing.T, srv *Server, input string) []map[string]any {
	t.Helper()
	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	var resps []map[string]any
	sc := bufio.NewScanner(&out)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("invalid response JSON %q: %v", line, err)
		}
		resps = append(resps, m)
	}
	return resps
}

func callToolJSON(t *testing.T, srv *Server, toolName string, args map[string]any) (resultMap map[string]any, isError bool) {
	t.Helper()
	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      toolName,
			"arguments": args,
		},
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	resps := runRPCRequests(t, srv, string(raw)+"\n")
	if len(resps) != 1 {
		t.Fatalf("expected 1 response for %s, got %d: %+v", toolName, len(resps), resps)
	}
	if resps[0]["error"] != nil {
		t.Fatalf("unexpected protocol error for %s: %+v", toolName, resps[0]["error"])
	}
	res, ok := resps[0]["result"].(map[string]any)
	if !ok {
		t.Fatalf("missing result object for %s: %+v", toolName, resps[0])
	}
	if ie, ok := res["isError"].(bool); ok {
		isError = ie
	}
	content, ok := res["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("missing content array for %s: %+v", toolName, res)
	}
	first, _ := content[0].(map[string]any)
	text, _ := first["text"].(string)
	if err := json.Unmarshal([]byte(text), &resultMap); err != nil {
		t.Fatalf("tool %s text is not JSON (%v): %s", toolName, err, text)
	}
	return resultMap, isError
}

func TestInitializeFramingAndToolsList(t *testing.T) {
	var stderr bytes.Buffer
	srv := NewServer("0.2.0", &stderr)

	// Mix newline-delimited JSON, Content-Length framing, notifications, ping, and tools/list!
	init2024 := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"test","version":"1.0"}}}`
	notif := `{"jsonrpc":"2.0","method":"notifications/initialized"}`
	init2025 := `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"test","version":"1.0"}}}`
	pingReq := `{"jsonrpc":"2.0","id":3,"method":"ping"}`
	listReq := `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`

	input := fmt.Sprintf("Content-Length: %d\r\nContent-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n%s%s\n%s\nContent-Length: %d\r\n\r\n%s%s\n",
		len(init2024), init2024,
		notif,
		init2025,
		len(pingReq), pingReq,
		listReq,
	)

	resps := runRPCRequests(t, srv, input)
	if len(resps) != 4 {
		t.Fatalf("expected 4 responses (notification produces none), got %d: %+v", len(resps), resps)
	}

	// Verify protocolVersion negotiation for both 2024-11-05 and 2025-03-26.
	r1 := resps[0]["result"].(map[string]any)
	if r1["protocolVersion"] != "2024-11-05" {
		t.Fatalf("expected negotiated protocolVersion 2024-11-05, got %v", r1["protocolVersion"])
	}
	r2 := resps[1]["result"].(map[string]any)
	if r2["protocolVersion"] != "2025-03-26" {
		t.Fatalf("expected negotiated protocolVersion 2025-03-26, got %v", r2["protocolVersion"])
	}
	info := r2["serverInfo"].(map[string]any)
	if info["name"] != "agy-persist" || info["version"] != "0.2.0" {
		t.Fatalf("unexpected serverInfo: %+v", info)
	}

	// Verify ping returned empty object.
	if _, ok := resps[2]["result"].(map[string]any); !ok {
		t.Fatalf("expected ping result map, got %+v", resps[2])
	}

	// Verify all 8 native tools are registered.
	rList := resps[3]["result"].(map[string]any)
	toolsRaw, ok := rList["tools"].([]any)
	if !ok || len(toolsRaw) != 8 {
		t.Fatalf("expected 8 MCP tools, got %d: %+v", len(toolsRaw), rList)
	}
	wantTools := map[string]bool{
		"persist_arm":    true,
		"persist_disarm": true,
		"persist_start":  true,
		"persist_status": true,
		"persist_list":   true,
		"persist_resume": true,
		"persist_pause":  true,
		"persist_cancel": true,
	}
	for _, item := range toolsRaw {
		tm := item.(map[string]any)
		name, _ := tm["name"].(string)
		if !wantTools[name] {
			t.Fatalf("unexpected tool name %q", name)
		}
		delete(wantTools, name)
		schema, _ := tm["inputSchema"].(map[string]any)
		if schema["type"] != "object" {
			t.Fatalf("tool %s missing object inputSchema: %+v", name, schema)
		}
	}
	if len(wantTools) != 0 {
		t.Fatalf("missing expected MCP tools: %+v", wantTools)
	}
}

func TestPersistStartValidationAndAntiRecursion(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

	// 1. Anti-recursion guardrail MUST block persist_start and persist_resume when AGY_PERSIST_GOAL_ID is set!
	nestedSrv := NewServer("0.2.0", nil)
	nestedSrv.Getenv = func(k string) string {
		if k == hooks.EnvGoalID {
			return "g-active-outer-wave"
		}
		return os.Getenv(k)
	}

	res, isErr := callToolJSON(t, nestedSrv, "persist_start", map[string]any{
		"goal":   "nested goal",
		"cwd":    cwd,
		"verify": "exit 0",
		"db":     dbPath,
	})
	if !isErr || !strings.Contains(fmt.Sprint(res["error"]), "cannot start a nested agy-persist goal") {
		t.Fatalf("expected anti-recursion error from persist_start, got isErr=%v res=%+v", isErr, res)
	}

	res, isErr = callToolJSON(t, nestedSrv, "persist_resume", map[string]any{
		"goal_id": "g-other",
		"db":      dbPath,
	})
	if !isErr || !strings.Contains(fmt.Sprint(res["error"]), "active agy-persist wave") {
		t.Fatalf("expected anti-recursion error from persist_resume, got isErr=%v res=%+v", isErr, res)
	}

	// 2. Strict input validations on persist_start (when NOT nested).
	srv := NewServer("0.2.0", nil)
	srv.Getenv = func(k string) string {
		if k == hooks.EnvGoalID {
			return ""
		}
		return os.Getenv(k)
	}

	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{
			name: "missing_goal",
			args: map[string]any{"cwd": cwd, "verify": "exit 0", "db": dbPath},
			want: "goal is required",
		},
		{
			name: "missing_verify_and_deliverables",
			args: map[string]any{"goal": "no gate", "cwd": cwd, "db": dbPath},
			want: "at least one verification gate",
		},
		{
			name: "escaping_deliverable",
			args: map[string]any{"goal": "bad deliv", "cwd": cwd, "deliverables": []string{"../escape.txt"}, "db": dbPath},
			want: "invalid deliverables",
		},
		{
			name: "retired_model",
			args: map[string]any{"goal": "bad model", "cwd": cwd, "verify": "exit 0", "model": "gemini-4-argon", "db": dbPath},
			want: "retired",
		},
		{
			name: "relative_db_rejected",
			args: map[string]any{"goal": "rel db", "cwd": cwd, "verify": "exit 0", "db": "relative/ledger.db"},
			want: "must be absolute",
		},
		{
			name: "db_inside_cwd_rejected",
			args: map[string]any{"goal": "db in cwd", "cwd": cwd, "verify": "exit 0", "db": filepath.Join(cwd, "ledger.db")},
			want: "must be outside workspace",
		},
		{
			name: "subsecond_wall_budget_rejected",
			args: map[string]any{"goal": "subsec", "cwd": cwd, "verify": "exit 0", "wall_budget": "500ms", "db": dbPath},
			want: "at least 1s",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, isErr := callToolJSON(t, srv, "persist_start", tc.args)
			if !isErr {
				t.Fatalf("expected error for %s, got success: %+v", tc.name, out)
			}
			if !strings.Contains(strings.ToLower(fmt.Sprint(out["error"])), strings.ToLower(tc.want)) {
				t.Fatalf("expected error containing %q for %s, got %+v", tc.want, tc.name, out)
			}
		})
	}
}

func TestDetachedStartStatusListPauseResumeCancelLifecycle(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("MCP_DETACHED_HELPER", "1")
	t.Setenv(hooks.EnvGoalID, "")

	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

	srv := NewServer("0.2.0", nil)
	srv.SelfBin = os.Args[0]
	srv.SelfPrefixArgs = []string{"-test.run=^TestHelperDetachedSupervisor$", "--"}
	srv.Getenv = func(k string) string {
		if k == hooks.EnvGoalID {
			return ""
		}
		return os.Getenv(k)
	}

	// 1. persist_list on non-existent ledger returns empty list cleanly.
	listEmpty, isErr := callToolJSON(t, srv, "persist_list", map[string]any{"db": dbPath})
	if isErr {
		t.Fatalf("persist_list empty failed: %+v", listEmpty)
	}
	if int(listEmpty["count"].(float64)) != 0 {
		t.Fatalf("expected count=0 on empty ledger, got %+v", listEmpty)
	}

	// 2. persist_start spawns detached helper, persists goal, writes private log, returns goal_id + pid + log_path.
	started, isErr := callToolJSON(t, srv, "persist_start", map[string]any{
		"name":   "mcp-lifecycle",
		"goal":   "exercise detached mcp lifecycle",
		"cwd":    cwd,
		"verify": "exit 0",
		"db":     dbPath,
	})
	if isErr {
		t.Fatalf("persist_start failed: %+v", started)
	}
	goalID, _ := started["goal_id"].(string)
	logPath, _ := started["log_path"].(string)
	pidFloat, _ := started["pid"].(float64)
	if goalID == "" || logPath == "" || int(pidFloat) <= 0 {
		t.Fatalf("unexpected persist_start payload: %+v", started)
	}
	if yoloVal, _ := started["yolo"].(bool); yoloVal {
		t.Fatalf("expected default yolo=false (fail-closed), got true")
	}

	// Verify log file was created inside <stateDir>/runs/ and captured supervisor stdout.
	logDeadline := time.Now().Add(2 * time.Second)
	var logBytes []byte
	for time.Now().Before(logDeadline) {
		if b, err := os.ReadFile(logPath); err == nil && strings.Contains(string(b), goalID) {
			logBytes = b
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(string(logBytes), goalID) {
		t.Fatalf("expected detached log %s to contain goal_id %s, got %q", logPath, goalID, string(logBytes))
	}

	// Wait briefly for helper wave usage update to commit.
	var statusResp map[string]any
	statusDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(statusDeadline) {
		var sErr bool
		statusResp, sErr = callToolJSON(t, srv, "persist_status", map[string]any{
			"goal_id": goalID,
			"db":      dbPath,
		})
		if !sErr {
			tel, _ := statusResp["telemetry"].(map[string]any)
			if masked, _ := tel["masked_bytes_saved"].(float64); masked >= 4096 {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 3. persist_status returns full telemetry (tokens, cache_hit_pct, masked_bytes_saved, waves, events) and NO run_token.
	rawStatusBytes, _ := json.Marshal(statusResp)
	if strings.Contains(string(rawStatusBytes), "run_token") {
		t.Fatalf("security leak: run_token exposed in persist_status output: %s", string(rawStatusBytes))
	}
	tel := statusResp["telemetry"].(map[string]any)
	if int64(tel["masked_bytes_saved"].(float64)) != 4096 {
		t.Fatalf("expected masked_bytes_saved=4096, got %+v", tel)
	}
	if pct := tel["cache_hit_pct"].(float64); pct < 49.9 || pct > 50.1 {
		t.Fatalf("expected cache_hit_pct=50.0, got %v", pct)
	}

	// 4. persist_list returns the created goal.
	listResp, isErr := callToolJSON(t, srv, "persist_list", map[string]any{
		"limit": 10,
		"db":    dbPath,
	})
	if isErr || int(listResp["count"].(float64)) != 1 {
		t.Fatalf("persist_list expected 1 goal, got isErr=%v resp=%+v", isErr, listResp)
	}

	// 5. persist_pause pauses the active goal cleanly.
	paused, isErr := callToolJSON(t, srv, "persist_pause", map[string]any{
		"goal_id": goalID,
		"db":      dbPath,
	})
	if isErr || paused["status"] != store.StatusPaused {
		t.Fatalf("persist_pause failed: isErr=%v resp=%+v", isErr, paused)
	}

	// 6. persist_resume launches detached resume helper for paused goal and transitions back to active.
	resumed, isErr := callToolJSON(t, srv, "persist_resume", map[string]any{
		"goal_id":     goalID,
		"max_waves":   12,
		"wall_budget": "2h",
		"db":          dbPath,
	})
	if isErr || resumed["status"] != "resuming" {
		t.Fatalf("persist_resume failed: isErr=%v resp=%+v", isErr, resumed)
	}

	resumeDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(resumeDeadline) {
		stResp, sErr := callToolJSON(t, srv, "persist_status", map[string]any{"goal_id": goalID, "db": dbPath})
		if !sErr {
			tel := stResp["telemetry"].(map[string]any)
			if tel["status"] == store.StatusActive {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}

	// 7. persist_cancel cancels the resumed active goal cleanly.
	canceled, isErr := callToolJSON(t, srv, "persist_cancel", map[string]any{
		"goal_id": goalID,
		"db":      dbPath,
	})
	if isErr || canceled["status"] != store.StatusCanceled {
		t.Fatalf("persist_cancel failed: isErr=%v resp=%+v", isErr, canceled)
	}

	// 8. persist_resume MUST reject a terminal canceled goal!
	_, isErr = callToolJSON(t, srv, "persist_resume", map[string]any{
		"goal_id": goalID,
		"db":      dbPath,
	})
	if !isErr {
		t.Fatalf("expected persist_resume on canceled goal to fail closed")
	}
}

type panicOnReadReader struct {
	t *testing.T
}

func (p panicOnReadReader) Read(_ []byte) (int, error) {
	p.t.Fatalf("stdin MUST NOT be read on unarmed zero-overhead fast path")
	return 0, errors.New("unexpected read")
}

func platformPassCmd() string {
	if runtime.GOOS == "windows" {
		return "exit /b 0"
	}
	return "exit 0"
}

func platformFailCmd() string {
	if runtime.GOOS == "windows" {
		return "echo broken_check 1>&2 && exit /b 1"
	}
	return "echo broken_check >&2; exit 1"
}

func TestPersistArmDisarmInSessionLifecycle(t *testing.T) {
	stateRoot := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateRoot)
	t.Setenv(hooks.EnvGoalID, "")
	t.Setenv(hooks.EnvToken, "")
	t.Setenv(hooks.EnvGen, "")
	t.Setenv(hooks.EnvWave, "")
	t.Setenv(hooks.EnvDBPath, "")

	stateDir, err := store.ResolveStateDir()
	if err != nil {
		t.Fatalf("ResolveStateDir: %v", err)
	}
	dbPath := filepath.Join(stateDir, "ledger.db")
	cwdA := t.TempDir()
	cwdB := t.TempDir()

	// 1. Zero-overhead fast path when unarmed: 1 MiB stdin & panicOnReadReader MUST NOT read stdin or open SQLite!
	oneMiB := `{"conversationId":"conv-unarmed","toolCall":{"id":"t1","name":"run_command"},"stepIdx":1,"result":"` + strings.Repeat("Z", 1<<20) + `"}`
	for _, hookName := range []string{"session-start", "post-tool-use", "stop"} {
		var out bytes.Buffer
		start := time.Now()
		if err := hooks.Dispatch(context.Background(), hookName, strings.NewReader(oneMiB), &out); err != nil {
			t.Fatalf("unarmed %s 1MiB error: %v", hookName, err)
		}
		if strings.TrimSpace(out.String()) != "{}" {
			t.Fatalf("unarmed %s expected {}, got %q", hookName, out.String())
		}
		if elapsed := time.Since(start); elapsed >= 15*time.Millisecond {
			t.Fatalf("unarmed %s 1MiB took %s (expected sub-ms)", hookName, elapsed)
		}

		out.Reset()
		if err := hooks.Dispatch(context.Background(), hookName, panicOnReadReader{t: t}, &out); err != nil {
			t.Fatalf("unarmed %s panicOnRead error: %v", hookName, err)
		}
		if strings.TrimSpace(out.String()) != "{}" {
			t.Fatalf("unarmed %s expected {}, got %q", hookName, out.String())
		}
	}
	if _, err := os.Stat(dbPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unarmed fast path MUST NOT create/open SQLite ledger")
	}

	// 2. Anti-recursion guardrail MUST block persist_arm when AGY_PERSIST_GOAL_ID is set!
	nestedSrv := NewServer("0.2.0", nil)
	nestedSrv.Getenv = func(k string) string {
		if k == hooks.EnvGoalID {
			return "g-active-outer"
		}
		return os.Getenv(k)
	}
	res, isErr := callToolJSON(t, nestedSrv, "persist_arm", map[string]any{
		"conversation_id": "conv-nested",
		"goal":            "should fail",
		"cwd":             cwdA,
		"verify":          platformPassCmd(),
		"db":              dbPath,
	})
	if !isErr || !strings.Contains(fmt.Sprint(res["error"]), "active agy-persist wave") {
		t.Fatalf("expected anti-recursion error from persist_arm, got isErr=%v res=%+v", isErr, res)
	}

	srv := NewServer("0.2.0", nil)
	srv.Getenv = func(k string) string {
		if k == hooks.EnvGoalID {
			return ""
		}
		return os.Getenv(k)
	}

	// 3. Validation checks (unsafe conversation_id, gateless, max_continuations > 100, db inside cwd).
	for _, bad := range []struct {
		name string
		args map[string]any
		want string
	}{
		{
			name: "path_sep_conv_id",
			args: map[string]any{"conversation_id": "../evil", "goal": "x", "cwd": cwdA, "verify": platformPassCmd(), "db": dbPath},
			want: "path separators",
		},
		{
			name: "control_char_conv_id",
			args: map[string]any{"conversation_id": "conv\x00bad", "goal": "x", "cwd": cwdA, "verify": platformPassCmd(), "db": dbPath},
			want: "control character",
		},
		{
			name: "gateless",
			args: map[string]any{"conversation_id": "conv-nogate", "goal": "x", "cwd": cwdA, "db": dbPath},
			want: "at least one verification gate",
		},
		{
			name: "max_cont_over_100",
			args: map[string]any{"conversation_id": "conv-cap", "goal": "x", "cwd": cwdA, "verify": platformPassCmd(), "max_continuations": 101, "db": dbPath},
			want: "100",
		},
		{
			name: "db_inside_cwd",
			args: map[string]any{"conversation_id": "conv-incwd", "goal": "x", "cwd": cwdA, "verify": platformPassCmd(), "db": filepath.Join(cwdA, "ledger.db")},
			want: "outside workspace",
		},
	} {
		t.Run(bad.name, func(t *testing.T) {
			out, isErr := callToolJSON(t, srv, "persist_arm", bad.args)
			if !isErr || !strings.Contains(strings.ToLower(fmt.Sprint(out["error"])), strings.ToLower(bad.want)) {
				t.Fatalf("expected error containing %q, got isErr=%v out=%+v", bad.want, isErr, out)
			}
		})
	}

	// 4. Arm conv-A with a deliverable gate + mask_bytes=64; verify duplicate arm on same conv-A is refused!
	armedA, isErr := callToolJSON(t, srv, "persist_arm", map[string]any{
		"conversation_id": "conv-alpha",
		"name":            "in-session-alpha",
		"goal":            "produce done.txt",
		"cwd":             cwdA,
		"verify":          platformPassCmd(),
		"deliverables":    []string{"done.txt"},
		"mask_bytes":      64,
		"db":              dbPath,
	})
	if isErr {
		t.Fatalf("persist_arm conv-alpha failed: %+v", armedA)
	}
	goalIDA, _ := armedA["goal_id"].(string)
	if goalIDA == "" || armedA["mode"] != store.ModeInSession || armedA["status"] != store.StatusActive {
		t.Fatalf("unexpected persist_arm payload: %+v", armedA)
	}
	if _, hasTok := armedA["run_token"]; hasTok {
		t.Fatalf("security leak: run_token must never be returned by persist_arm")
	}

	dupRes, isErr := callToolJSON(t, srv, "persist_arm", map[string]any{
		"conversation_id": "conv-alpha",
		"goal":            "duplicate",
		"cwd":             cwdA,
		"verify":          platformPassCmd(),
		"db":              dbPath,
	})
	if !isErr || !strings.Contains(fmt.Sprint(dupRes["error"]), "persist_disarm") {
		t.Fatalf("expected duplicate arm error referencing persist_disarm, got isErr=%v res=%+v", isErr, dupRes)
	}

	// 5. Isolation: unarmed conv-other receives {} on PostToolUse and Stop even while conv-alpha is armed!
	bigLines := make([]string, 80)
	for i := range bigLines {
		bigLines[i] = fmt.Sprintf("noisy output line %03d payload", i)
	}
	bigResult := strings.Join(bigLines, "\n")
	otherPostPayload, _ := json.Marshal(map[string]any{
		"conversationId": "conv-other",
		"cwd":            cwdA,
		"stepIdx":        1,
		"toolCall":       map[string]any{"id": "tc-other", "name": "run_command"},
		"result":         bigResult,
	})
	var hookOut bytes.Buffer
	if err := hooks.HandlePostToolUse(context.Background(), bytes.NewReader(otherPostPayload), &hookOut); err != nil {
		t.Fatalf("other conv PostToolUse error: %v", err)
	}
	if strings.TrimSpace(hookOut.String()) != "{}" {
		t.Fatalf("unarmed conversation MUST be isolated from armed conv-alpha; got %s", hookOut.String())
	}

	otherStopPayload := fmt.Sprintf(`{"conversationId":"conv-other","cwd":%q,"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true}`, cwdA)
	hookOut.Reset()
	if err := hooks.HandleStop(context.Background(), strings.NewReader(otherStopPayload), &hookOut); err != nil {
		t.Fatalf("other conv Stop error: %v", err)
	}
	if strings.TrimSpace(hookOut.String()) != "{}" {
		t.Fatalf("unarmed conversation Stop MUST return {}, got %s", hookOut.String())
	}

	// 6. Armed conv-alpha SessionStart injects mission & PostToolUse masks oversized output!
	ssPayload := fmt.Sprintf(`{"conversationId":"conv-alpha","cwd":%q,"modelName":"gemini-4-neon"}`, cwdA)
	hookOut.Reset()
	if err := hooks.HandleSessionStart(context.Background(), strings.NewReader(ssPayload), &hookOut); err != nil {
		t.Fatalf("armed SessionStart error: %v", err)
	}
	if !strings.Contains(hookOut.String(), "in-session mode") || !strings.Contains(hookOut.String(), goalIDA) {
		t.Fatalf("expected SessionStart injection for armed goal, got %s", hookOut.String())
	}

	alphaPostPayload, _ := json.Marshal(map[string]any{
		"conversationId": "conv-alpha",
		"cwd":            cwdA,
		"stepIdx":        2,
		"toolCall":       map[string]any{"id": "tc-alpha", "name": "run_command"},
		"result":         bigResult,
	})
	hookOut.Reset()
	if err := hooks.HandlePostToolUse(context.Background(), bytes.NewReader(alphaPostPayload), &hookOut); err != nil {
		t.Fatalf("armed PostToolUse error: %v", err)
	}
	var ptOut hooks.PostToolUseOutput
	if err := json.Unmarshal(hookOut.Bytes(), &ptOut); err != nil || ptOut.OverwriteResult == nil || !strings.Contains(*ptOut.OverwriteResult, "agy-persist masked") {
		t.Fatalf("expected Observation Masking overwriteResult on armed conv-alpha, got %s", hookOut.String())
	}

	// 7. Armed conv-alpha Stop: deliverable missing -> decision:"continue"; create deliverable -> Stop PASS -> atomic complete + auto-disarm!
	stopFail1 := fmt.Sprintf(`{"conversationId":"conv-alpha","cwd":%q,"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true}`, cwdA)
	hookOut.Reset()
	if err := hooks.HandleStop(context.Background(), strings.NewReader(stopFail1), &hookOut); err != nil {
		t.Fatalf("armed Stop fail error: %v", err)
	}
	var stopResp hooks.StopOutput
	if err := json.Unmarshal(hookOut.Bytes(), &stopResp); err != nil || stopResp.Decision != "continue" || !strings.Contains(stopResp.Reason, "done.txt") {
		t.Fatalf("expected continue decision mentioning missing done.txt, got %s", hookOut.String())
	}

	if err := os.WriteFile(filepath.Join(cwdA, "done.txt"), []byte("verified content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	stopPass2 := fmt.Sprintf(`{"conversationId":"conv-alpha","cwd":%q,"executionNum":2,"terminationReason":"NO_TOOL_CALL","fullyIdle":true}`, cwdA)
	hookOut.Reset()
	if err := hooks.HandleStop(context.Background(), strings.NewReader(stopPass2), &hookOut); err != nil {
		t.Fatalf("armed Stop pass error: %v", err)
	}
	if strings.TrimSpace(hookOut.String()) != "{}" {
		t.Fatalf("expected {} after armed in-session verified completion, got %s", hookOut.String())
	}

	// Verify atomic complete in SQLite + auto-disarm removed armed file!
	stCheck, err := store.OpenExistingForGoal(dbPath, goalIDA)
	if err != nil {
		t.Fatalf("open db after complete: %v", err)
	}
	gA, err := stCheck.GetGoal(goalIDA)
	if err != nil {
		stCheck.Close()
		t.Fatal(err)
	}
	wA, err := stCheck.GetWave(goalIDA, 1)
	stCheck.Close()
	if err != nil {
		t.Fatal(err)
	}
	if gA.Status != store.StatusComplete || gA.CompletedAt == "" || gA.LastVerifyStatus != "pass" || !wA.VerifyPassed || wA.Status != store.WaveCompleted {
		t.Fatalf("expected atomic complete + wave verified, got goal=%+v wave=%+v", gA, wA)
	}
	if gA.MaskedToolOutputs != 1 || gA.MaskedBytesSaved <= 0 || gA.FalseDoneIntercepts != 1 {
		t.Fatalf("expected masking + false-done telemetry recorded, got masked=%d saved=%d intercepts=%d", gA.MaskedToolOutputs, gA.MaskedBytesSaved, gA.FalseDoneIntercepts)
	}
	if store.HasAnyArmedSessions(stateDir) {
		t.Fatalf("expected armed registry empty after auto-disarm on completion")
	}

	// 8. Armed USER_CANCELED (even with fullyIdle=false) -> canceled + auto-disarm!
	armedCancel, isErr := callToolJSON(t, srv, "persist_arm", map[string]any{
		"conversation_id": "conv-cancel",
		"goal":            "cancel test",
		"cwd":             cwdB,
		"verify":          platformFailCmd(),
		"db":              dbPath,
	})
	if isErr {
		t.Fatalf("arm conv-cancel failed: %+v", armedCancel)
	}
	goalCancelID := armedCancel["goal_id"].(string)
	cancelStop := fmt.Sprintf(`{"conversationId":"conv-cancel","cwd":%q,"executionNum":1,"terminationReason":"USER_CANCELED","fullyIdle":false}`, cwdB)
	hookOut.Reset()
	if err := hooks.HandleStop(context.Background(), strings.NewReader(cancelStop), &hookOut); err != nil {
		t.Fatalf("armed USER_CANCELED Stop error: %v", err)
	}
	if strings.TrimSpace(hookOut.String()) != "{}" {
		t.Fatalf("expected {} on USER_CANCELED, got %s", hookOut.String())
	}
	stCheck, _ = store.OpenExistingForGoal(dbPath, goalCancelID)
	gCancel, _ := stCheck.GetGoal(goalCancelID)
	stCheck.Close()
	if gCancel.Status != store.StatusCanceled {
		t.Fatalf("expected canceled status after USER_CANCELED, got %q", gCancel.Status)
	}
	if _, loadErr := store.LoadArmedSession(stateDir, "conv-cancel"); !errors.Is(loadErr, store.ErrNotFound) {
		t.Fatalf("expected armed file removed after USER_CANCELED, got err=%v", loadErr)
	}

	// 9. Armed 3-turn identical failure -> blocked + auto-disarm!
	armedBlock, isErr := callToolJSON(t, srv, "persist_arm", map[string]any{
		"conversation_id": "conv-block",
		"goal":            "circuit breaker test",
		"cwd":             cwdB,
		"verify":          platformFailCmd(),
		"max_no_progress": 3,
		"db":              dbPath,
	})
	if isErr {
		t.Fatalf("arm conv-block failed: %+v", armedBlock)
	}
	goalBlockID := armedBlock["goal_id"].(string)
	for execNum := 1; execNum <= 3; execNum++ {
		p := fmt.Sprintf(`{"conversationId":"conv-block","cwd":%q,"executionNum":%d,"terminationReason":"NO_TOOL_CALL","fullyIdle":true}`, cwdB, execNum)
		hookOut.Reset()
		if err := hooks.HandleStop(context.Background(), strings.NewReader(p), &hookOut); err != nil {
			t.Fatalf("block turn %d error: %v", execNum, err)
		}
		var out hooks.StopOutput
		_ = json.Unmarshal(hookOut.Bytes(), &out)
		if execNum < 3 && out.Decision != "continue" {
			t.Fatalf("turn %d expected continue, got %s", execNum, hookOut.String())
		}
		if execNum == 3 && out.Decision != "" {
			t.Fatalf("turn 3 expected empty {} after tripping blocked, got %s", hookOut.String())
		}
	}
	stCheck, _ = store.OpenExistingForGoal(dbPath, goalBlockID)
	gBlock, _ := stCheck.GetGoal(goalBlockID)
	stCheck.Close()
	if gBlock.Status != store.StatusBlocked || gBlock.NoProgressStreak != 3 {
		t.Fatalf("expected blocked status with streak 3, got status=%q streak=%d", gBlock.Status, gBlock.NoProgressStreak)
	}
	if _, loadErr := store.LoadArmedSession(stateDir, "conv-block"); !errors.Is(loadErr, store.ErrNotFound) {
		t.Fatalf("expected armed file removed after 3-turn blocked, got err=%v", loadErr)
	}

	// 10. Armed continuation cap exceeded -> paused + auto-disarm so open chat is never trapped!
	cwdCap := t.TempDir()
	armedCap, isErr := callToolJSON(t, srv, "persist_arm", map[string]any{
		"conversation_id":   "conv-cap-pause",
		"goal":              "continuation cap pause test",
		"cwd":               cwdCap,
		"verify":            platformFailCmd(),
		"max_continuations": 1,
		"max_no_progress":   5,
		"db":                dbPath,
	})
	if isErr {
		t.Fatalf("arm conv-cap-pause failed: %+v", armedCap)
	}
	goalCapID := armedCap["goal_id"].(string)
	// Turn 1: consumes continuation 1/1 -> continue.
	p1 := fmt.Sprintf(`{"conversationId":"conv-cap-pause","cwd":%q,"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true}`, cwdCap)
	hookOut.Reset()
	if err := hooks.HandleStop(context.Background(), strings.NewReader(p1), &hookOut); err != nil {
		t.Fatalf("cap turn 1 error: %v", err)
	}
	var capOut1 hooks.StopOutput
	_ = json.Unmarshal(hookOut.Bytes(), &capOut1)
	if capOut1.Decision != "continue" {
		t.Fatalf("cap turn 1 expected continue, got %s", hookOut.String())
	}
	// Mutate workspace slightly so streak stays 1 (not circuit breaker) and turn 2 hits continuation cap -> paused + disarm!
	_ = os.WriteFile(filepath.Join(cwdCap, "progress.txt"), []byte("step 2"), 0o644)
	p2 := fmt.Sprintf(`{"conversationId":"conv-cap-pause","cwd":%q,"executionNum":2,"terminationReason":"NO_TOOL_CALL","fullyIdle":true}`, cwdCap)
	hookOut.Reset()
	if err := hooks.HandleStop(context.Background(), strings.NewReader(p2), &hookOut); err != nil {
		t.Fatalf("cap turn 2 error: %v", err)
	}
	if strings.TrimSpace(hookOut.String()) != "{}" {
		t.Fatalf("cap turn 2 expected {} after pausing on max_continuations, got %s", hookOut.String())
	}
	stCheck, _ = store.OpenExistingForGoal(dbPath, goalCapID)
	gCap, _ := stCheck.GetGoal(goalCapID)
	stCheck.Close()
	if gCap.Status != store.StatusPaused {
		t.Fatalf("expected paused after continuation cap exceeded, got %q", gCap.Status)
	}
	if _, loadErr := store.LoadArmedSession(stateDir, "conv-cap-pause"); !errors.Is(loadErr, store.ErrNotFound) {
		t.Fatalf("expected armed file removed after continuation cap pause, got err=%v", loadErr)
	}

	// 11. Explicit persist_disarm (pause=true by conversation_id, and pause=false by goal_id) + two simultaneous armed conversations!
	arm1, isErr := callToolJSON(t, srv, "persist_arm", map[string]any{
		"conversation_id": "conv-simult-1",
		"goal":            "simultaneous 1",
		"cwd":             cwdA,
		"verify":          platformPassCmd(),
		"db":              dbPath,
	})
	if isErr {
		t.Fatalf("arm conv-simult-1 failed: %+v", arm1)
	}
	arm2, isErr := callToolJSON(t, srv, "persist_arm", map[string]any{
		"conversation_id": "conv-simult-2",
		"goal":            "simultaneous 2",
		"cwd":             cwdB,
		"verify":          platformPassCmd(),
		"db":              dbPath,
	})
	if isErr {
		t.Fatalf("arm conv-simult-2 failed: %+v", arm2)
	}

	dis1, isErr := callToolJSON(t, srv, "persist_disarm", map[string]any{
		"conversation_id": "conv-simult-1",
		"pause":           true,
	})
	if isErr || dis1["status"] != store.StatusPaused {
		t.Fatalf("persist_disarm pause=true failed: isErr=%v resp=%+v", isErr, dis1)
	}
	// conv-simult-2 MUST still be armed!
	if _, err := store.LoadArmedSession(stateDir, "conv-simult-2"); err != nil {
		t.Fatalf("disarming conv-simult-1 must not affect conv-simult-2: %v", err)
	}

	dis2, isErr := callToolJSON(t, srv, "persist_disarm", map[string]any{
		"goal_id": arm2["goal_id"].(string),
	})
	if isErr || dis2["status"] != store.StatusCanceled {
		t.Fatalf("persist_disarm by goal_id failed: isErr=%v resp=%+v", isErr, dis2)
	}
	if store.HasAnyArmedSessions(stateDir) {
		t.Fatalf("expected zero armed sessions remaining after disarming both")
	}
}

// TestHelperConcurrentArmProcess runs one MCP stdio server in a separate OS process for
// cross-process concurrency regression testing of persist_arm.
func TestHelperConcurrentArmProcess(t *testing.T) {
	if os.Getenv("MCP_CONCURRENT_ARM_HELPER") != "1" {
		return
	}
	srv := NewServer("0.2.0", nil)
	srv.Getenv = func(k string) string {
		if k == hooks.EnvGoalID {
			return ""
		}
		return os.Getenv(k)
	}
	if err := srv.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

func TestV02R2ConcurrentCrossProcessArmingOnlyOneWins(t *testing.T) {
	stateRoot := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateRoot)
	t.Setenv("LOCALAPPDATA", stateRoot)
	t.Setenv(hooks.EnvGoalID, "")
	t.Setenv(hooks.EnvDBPath, "")

	stateDir, err := store.ResolveStateDir()
	if err != nil {
		t.Fatalf("ResolveStateDir: %v", err)
	}
	dbPath := filepath.Join(stateDir, "ledger.db")
	cwd := t.TempDir()
	convID := "conv-concurrent-4way"

	reqBytes, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "persist_arm",
			"arguments": map[string]any{
				"conversation_id": convID,
				"goal":            "concurrent arm race test",
				"cwd":             cwd,
				"verify":          platformPassCmd(),
				"db":              dbPath,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	reqLine := append(reqBytes, '\n')

	const workers = 4
	type workerRes struct {
		isErr  bool
		goalID string
		errMsg string
		raw    string
	}
	results := make([]workerRes, workers)
	startGate := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(workers)

	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			<-startGate
			cmd := exec.Command(os.Args[0], "-test.run=^TestHelperConcurrentArmProcess$")
			cmd.Env = append(cleanDetachedEnv(),
				"MCP_CONCURRENT_ARM_HELPER=1",
				"XDG_STATE_HOME="+stateRoot,
				"LOCALAPPDATA="+stateRoot,
			)
			cmd.Stdin = bytes.NewReader(reqLine)
			out, runErr := cmd.CombinedOutput()
			rawStr := strings.TrimSpace(string(out))
			if runErr != nil {
				results[idx] = workerRes{isErr: true, errMsg: fmt.Sprintf("process err: %v (%s)", runErr, rawStr), raw: rawStr}
				return
			}
			// Find the JSON-RPC line in stdout (go test may emit nothing because os.Exit(0)).
			var resp struct {
				Result struct {
					IsError bool `json:"isError"`
					Content []struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"result"`
			}
			for _, line := range strings.Split(rawStr, "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "{") && json.Unmarshal([]byte(line), &resp) == nil && len(resp.Result.Content) > 0 {
					var body map[string]any
					_ = json.Unmarshal([]byte(resp.Result.Content[0].Text), &body)
					gid, _ := body["goal_id"].(string)
					emsg, _ := body["error"].(string)
					results[idx] = workerRes{
						isErr:  resp.Result.IsError,
						goalID: gid,
						errMsg: emsg,
						raw:    rawStr,
					}
					return
				}
			}
			results[idx] = workerRes{isErr: true, errMsg: "no JSON-RPC response parsed: " + rawStr, raw: rawStr}
		}(i)
	}
	close(startGate)
	wg.Wait()

	wins := 0
	var winnerGoalID string
	for i, r := range results {
		if !r.isErr {
			wins++
			winnerGoalID = r.goalID
		} else if !strings.Contains(r.errMsg, "already has an active armed goal") {
			t.Fatalf("worker %d failed with unexpected error: %s (raw=%s)", i, r.errMsg, r.raw)
		}
	}
	if wins != 1 || winnerGoalID == "" {
		t.Fatalf("P1 REGRESSION: expected EXACTLY 1 winner across %d concurrent processes, got wins=%d results=%+v", workers, wins, results)
	}

	// Verify SQLite ledger contains ONLY ONE goal (zero orphan active goals!) and armed file matches winner.
	st, err := store.OpenExistingForGoal(dbPath, "")
	if err != nil {
		t.Fatalf("OpenExistingForGoal: %v", err)
	}
	goals, err := st.ListGoals(20)
	_ = st.Close()
	if err != nil {
		t.Fatalf("ListGoals: %v", err)
	}
	if len(goals) != 1 || goals[0].ID != winnerGoalID || goals[0].Status != store.StatusActive {
		t.Fatalf("P1 REGRESSION: expected exactly 1 active goal (%s) with 0 orphans, got %d goals: %+v", winnerGoalID, len(goals), goals)
	}
	armed, err := store.LoadArmedSession(stateDir, convID)
	if err != nil || armed.GoalID != winnerGoalID {
		t.Fatalf("armed session mismatch: got=%+v err=%v want goal=%s", armed, err, winnerGoalID)
	}
}

func TestV02R2StrictHookIdentityRejectsWhitespaceAndMissingWorkspace(t *testing.T) {
	stateRoot := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateRoot)
	t.Setenv("LOCALAPPDATA", stateRoot)
	t.Setenv(hooks.EnvGoalID, "")
	t.Setenv(hooks.EnvToken, "")
	t.Setenv(hooks.EnvGen, "")
	t.Setenv(hooks.EnvWave, "")
	t.Setenv(hooks.EnvDBPath, "")

	stateDir, err := store.ResolveStateDir()
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(stateDir, "ledger.db")
	cwdA := t.TempDir()
	cwdOther := t.TempDir()

	srv := NewServer("0.2.0", nil)
	srv.Getenv = func(k string) string {
		if k == hooks.EnvGoalID {
			return ""
		}
		return os.Getenv(k)
	}

	// persist_arm itself must also reject whitespace-padded conversation_id.
	if padArm, isErr := callToolJSON(t, srv, "persist_arm", map[string]any{
		"conversation_id": " conv-strict ",
		"goal":            "should reject whitespace",
		"cwd":             cwdA,
		"verify":          platformFailCmd(),
		"db":              dbPath,
	}); !isErr {
		t.Fatalf("expected persist_arm to reject whitespace-padded conversation_id, got %+v", padArm)
	}

	armedRes, isErr := callToolJSON(t, srv, "persist_arm", map[string]any{
		"conversation_id": "conv-strict",
		"goal":            "strict identity test objective",
		"cwd":             cwdA,
		"verify":          platformFailCmd(),
		"mask_bytes":      32,
		"db":              dbPath,
	})
	if isErr {
		t.Fatalf("persist_arm failed: %+v", armedRes)
	}
	goalID := armedRes["goal_id"].(string)

	bigOut := strings.Repeat("noisy line\n", 80)

	// 1. Whitespace-padded conversationId MUST be rejected on SessionStart, PostToolUse, and Stop (even with matching cwd).
	for _, paddedID := range []string{" conv-strict", "conv-strict ", " conv-strict ", "\tconv-strict\n"} {
		ssPayload, _ := json.Marshal(map[string]any{
			"conversationId": paddedID,
			"cwd":            cwdA,
		})
		var out bytes.Buffer
		if err := hooks.HandleSessionStart(context.Background(), bytes.NewReader(ssPayload), &out); err != nil {
			t.Fatalf("SessionStart padded error: %v", err)
		}
		if strings.TrimSpace(out.String()) != "{}" {
			t.Fatalf("P1 REGRESSION: SessionStart accepted whitespace-padded conversationId %q: %s", paddedID, out.String())
		}

		ptPayload, _ := json.Marshal(map[string]any{
			"conversationId": paddedID,
			"cwd":            cwdA,
			"stepIdx":        1,
			"toolCall":       map[string]any{"id": "tc1", "name": "run_command"},
			"result":         bigOut,
		})
		out.Reset()
		if err := hooks.HandlePostToolUse(context.Background(), bytes.NewReader(ptPayload), &out); err != nil {
			t.Fatalf("PostToolUse padded error: %v", err)
		}
		if strings.TrimSpace(out.String()) != "{}" {
			t.Fatalf("P1 REGRESSION: PostToolUse accepted whitespace-padded conversationId %q: %s", paddedID, out.String())
		}

		stopPayload, _ := json.Marshal(map[string]any{
			"conversationId":    paddedID,
			"cwd":               cwdA,
			"executionNum":      1,
			"terminationReason": "NO_TOOL_CALL",
			"fullyIdle":         true,
		})
		out.Reset()
		if err := hooks.HandleStop(context.Background(), bytes.NewReader(stopPayload), &out); err != nil {
			t.Fatalf("Stop padded error: %v", err)
		}
		if strings.TrimSpace(out.String()) != "{}" {
			t.Fatalf("P1 REGRESSION: Stop accepted whitespace-padded conversationId %q: %s", paddedID, out.String())
		}
	}

	// 2. Omitted BOTH cwd and workspacePaths (and empty/wrong workspace) MUST be rejected fail-closed on ALL 3 hooks!
	badWorkspaces := []struct {
		name           string
		cwd            string
		workspacePaths []string
	}{
		{"both_omitted", "", nil},
		{"empty_slice", "", []string{}},
		{"whitespace_only", "   ", []string{"  ", ""}},
		{"wrong_cwd", cwdOther, nil},
		{"wrong_workspacePaths", "", []string{cwdOther}},
	}
	for _, tc := range badWorkspaces {
		ssPayload, _ := json.Marshal(map[string]any{
			"conversationId": "conv-strict",
			"cwd":            tc.cwd,
			"workspacePaths": tc.workspacePaths,
		})
		var out bytes.Buffer
		if err := hooks.HandleSessionStart(context.Background(), bytes.NewReader(ssPayload), &out); err != nil {
			t.Fatalf("%s SessionStart error: %v", tc.name, err)
		}
		if strings.TrimSpace(out.String()) != "{}" {
			t.Fatalf("P1 REGRESSION (%s): SessionStart injected objective without matching workspace: %s", tc.name, out.String())
		}

		ptPayload, _ := json.Marshal(map[string]any{
			"conversationId": "conv-strict",
			"cwd":            tc.cwd,
			"workspacePaths": tc.workspacePaths,
			"stepIdx":        2,
			"toolCall":       map[string]any{"id": "tc2", "name": "run_command"},
			"result":         bigOut,
		})
		out.Reset()
		if err := hooks.HandlePostToolUse(context.Background(), bytes.NewReader(ptPayload), &out); err != nil {
			t.Fatalf("%s PostToolUse error: %v", tc.name, err)
		}
		if strings.TrimSpace(out.String()) != "{}" {
			t.Fatalf("P1 REGRESSION (%s): PostToolUse masked output without matching workspace: %s", tc.name, out.String())
		}

		stopPayload, _ := json.Marshal(map[string]any{
			"conversationId":    "conv-strict",
			"cwd":               tc.cwd,
			"workspacePaths":    tc.workspacePaths,
			"executionNum":      2,
			"terminationReason": "NO_TOOL_CALL",
			"fullyIdle":         true,
		})
		out.Reset()
		if err := hooks.HandleStop(context.Background(), bytes.NewReader(stopPayload), &out); err != nil {
			t.Fatalf("%s Stop error: %v", tc.name, err)
		}
		if strings.TrimSpace(out.String()) != "{}" {
			t.Fatalf("P1 REGRESSION (%s): Stop ran verification without matching workspace: %s", tc.name, out.String())
		}
	}

	// 3. Exact conversationId + matching workspacePaths (when cwd is empty) MUST succeed!
	validSS, _ := json.Marshal(map[string]any{
		"conversationId": "conv-strict",
		"workspacePaths": []string{cwdOther, cwdA},
	})
	var out bytes.Buffer
	if err := hooks.HandleSessionStart(context.Background(), bytes.NewReader(validSS), &out); err != nil {
		t.Fatalf("valid workspacePaths SessionStart error: %v", err)
	}
	if !strings.Contains(out.String(), goalID) {
		t.Fatalf("expected SessionStart with exact ID and matching workspacePaths to inject goal %s, got %s", goalID, out.String())
	}
}

func TestV02R2DisarmConflictingDBPreservesArmedBinding(t *testing.T) {
	stateRoot := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateRoot)
	t.Setenv("LOCALAPPDATA", stateRoot)
	t.Setenv(hooks.EnvGoalID, "")
	t.Setenv(hooks.EnvDBPath, "")

	stateDir, err := store.ResolveStateDir()
	if err != nil {
		t.Fatal(err)
	}
	realDB := filepath.Join(stateDir, "ledger.db")
	cwd := t.TempDir()

	srv := NewServer("0.2.0", nil)
	srv.Getenv = func(k string) string {
		if k == hooks.EnvGoalID {
			return ""
		}
		return os.Getenv(k)
	}

	armedRes, isErr := callToolJSON(t, srv, "persist_arm", map[string]any{
		"conversation_id": "conv-disarm-safe",
		"goal":            "protect armed state on db conflict",
		"cwd":             cwd,
		"verify":          platformPassCmd(),
		"db":              realDB,
	})
	if isErr {
		t.Fatalf("persist_arm failed: %+v", armedRes)
	}
	goalID := armedRes["goal_id"].(string)

	// 1. Different, missing DB override MUST return error AND keep armed binding + active goal intact!
	missingDB := filepath.Join(t.TempDir(), "does-not-exist.db")
	resMissing, isErr := callToolJSON(t, srv, "persist_disarm", map[string]any{
		"conversation_id": "conv-disarm-safe",
		"db":              missingDB,
	})
	if !isErr || !strings.Contains(fmt.Sprint(resMissing["error"]), "conflicts") {
		t.Fatalf("expected DB conflict error for missing override, got isErr=%v res=%+v", isErr, resMissing)
	}
	if loaded, loadErr := store.LoadArmedSession(stateDir, "conv-disarm-safe"); loadErr != nil || loaded.GoalID != goalID {
		t.Fatalf("P1 REGRESSION: conflicting missing DB disarm destroyed armed binding: loaded=%+v err=%v", loaded, loadErr)
	}

	// 2. Different, existing DB override MUST also return error AND keep armed binding + active goal intact!
	otherDB := filepath.Join(t.TempDir(), "other-state", "other.db")
	otherSt, err := store.Open(otherDB)
	if err != nil {
		t.Fatal(err)
	}
	_ = otherSt.Close()
	resOther, isErr := callToolJSON(t, srv, "persist_disarm", map[string]any{
		"conversation_id": "conv-disarm-safe",
		"db":              otherDB,
	})
	if !isErr || !strings.Contains(fmt.Sprint(resOther["error"]), "conflicts") {
		t.Fatalf("expected DB conflict error for different existing DB, got isErr=%v res=%+v", isErr, resOther)
	}
	if loaded, loadErr := store.LoadArmedSession(stateDir, "conv-disarm-safe"); loadErr != nil || loaded.GoalID != goalID {
		t.Fatalf("P1 REGRESSION: conflicting existing DB disarm destroyed armed binding: loaded=%+v err=%v", loaded, loadErr)
	}
	stCheck, err := store.OpenExistingForGoal(realDB, goalID)
	if err != nil {
		t.Fatal(err)
	}
	gCheck, err := stCheck.GetGoal(goalID)
	_ = stCheck.Close()
	if err != nil || gCheck.Status != store.StatusActive {
		t.Fatalf("expected original goal to remain active after conflicting disarm, got status=%q err=%v", gCheck.Status, err)
	}

	// 3. Disarm with matching DB succeeds cleanly.
	okRes, isErr := callToolJSON(t, srv, "persist_disarm", map[string]any{
		"conversation_id": "conv-disarm-safe",
		"db":              realDB,
	})
	if isErr || okRes["disarmed"] != true || okRes["status"] != store.StatusCanceled {
		t.Fatalf("expected valid persist_disarm to succeed, got isErr=%v res=%+v", isErr, okRes)
	}
	if _, err := store.LoadArmedSession(stateDir, "conv-disarm-safe"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected armed binding removed after valid disarm, got err=%v", err)
	}

	// 4. Late stale-gen / old-goal cleanup cannot unlink a newly re-armed binding for the same conversation.
	armFirst, isErr := callToolJSON(t, srv, "persist_arm", map[string]any{
		"conversation_id": "conv-rearm-protect",
		"goal":            "first binding",
		"cwd":             cwd,
		"verify":          platformPassCmd(),
		"db":              realDB,
	})
	if isErr {
		t.Fatalf("first arm failed: %+v", armFirst)
	}
	oldSess, err := store.LoadArmedSession(stateDir, "conv-rearm-protect")
	if err != nil {
		t.Fatal(err)
	}
	if _, isErr := callToolJSON(t, srv, "persist_disarm", map[string]any{
		"conversation_id": "conv-rearm-protect",
	}); isErr {
		t.Fatalf("first disarm failed")
	}
	armSecond, isErr := callToolJSON(t, srv, "persist_arm", map[string]any{
		"conversation_id": "conv-rearm-protect",
		"goal":            "second binding",
		"cwd":             cwd,
		"verify":          platformPassCmd(),
		"db":              realDB,
	})
	if isErr {
		t.Fatalf("second arm failed: %+v", armSecond)
	}
	secondGoalID := armSecond["goal_id"].(string)
	if removed, rmErr := store.RemoveArmedSessionIfMatch(stateDir, "conv-rearm-protect", oldSess.GoalID, oldSess.RunGen, oldSess.RunToken); rmErr != nil || removed {
		t.Fatalf("late cleanup of old binding MUST NOT remove newer binding: removed=%v err=%v", removed, rmErr)
	}
	curSess, err := store.LoadArmedSession(stateDir, "conv-rearm-protect")
	if err != nil || curSess.GoalID != secondGoalID {
		t.Fatalf("newer armed binding lost after late old cleanup: cur=%+v err=%v", curSess, err)
	}
}

func TestV02R2InspectZeroByteDBRemainsZeroBytes(t *testing.T) {
	stateRoot := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateRoot)
	t.Setenv("LOCALAPPDATA", stateRoot)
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

	srv := NewServer("0.2.0", nil)
	listRes, isErr := callToolJSON(t, srv, "persist_list", map[string]any{
		"db": zeroDB,
	})
	if isErr {
		t.Fatalf("persist_list on 0-byte DB failed: %+v", listRes)
	}
	if cnt, _ := listRes["count"].(float64); cnt != 0 {
		t.Fatalf("expected count=0 from persist_list on 0-byte DB, got %+v", listRes)
	}

	statusRes, isErr := callToolJSON(t, srv, "persist_status", map[string]any{
		"db": zeroDB,
	})
	if !isErr || !strings.Contains(fmt.Sprint(statusRes["error"]), "not found") {
		t.Fatalf("expected not found error from persist_status on 0-byte DB, got isErr=%v res=%+v", isErr, statusRes)
	}

	info, err := os.Stat(zeroDB)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() != 0 {
		t.Fatalf("P1 REGRESSION: persist_list/persist_status grew 0-byte DB from 0 to %d bytes!", info.Size())
	}
	for _, sc := range []string{zeroDB + "-wal", zeroDB + "-shm", zeroDB + "-journal"} {
		if _, err := os.Lstat(sc); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("P1 REGRESSION: persist_list/persist_status created sidecar %s", sc)
		}
	}
}
