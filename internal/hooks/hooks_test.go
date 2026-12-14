package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agy-persist/internal/store"
)

func clearHookEnv(t *testing.T) {
	t.Helper()
	t.Setenv(EnvGoalID, "")
	t.Setenv(EnvDBPath, "")
	t.Setenv(EnvWave, "")
}

func TestNoOpFastPathAllHooks(t *testing.T) {
	clearHookEnv(t)
	emptyCwd := t.TempDir()

	cases := []struct {
		name  string
		input string
	}{
		{"session-start", fmt.Sprintf(`{"conversationId":"c1","cwd":%q}`, emptyCwd)},
		{"post-tool-use", fmt.Sprintf(`{"toolCall":{"id":"t1","name":"run_command"},"stepIdx":1,"result":"huge output","cwd":%q}`, emptyCwd)},
		{"stop", fmt.Sprintf(`{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, emptyCwd)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			start := time.Now()
			if err := Dispatch(context.Background(), tc.name, strings.NewReader(tc.input), &out); err != nil {
				t.Fatalf("Dispatch %s error: %v", tc.name, err)
			}
			elapsed := time.Since(start)
			if strings.TrimSpace(out.String()) != "{}" {
				t.Fatalf("expected {}, got %q", out.String())
			}
			if elapsed > 5*time.Millisecond {
				t.Fatalf("no-op path too slow (%s > 5ms)", elapsed)
			}
		})
	}
}

func TestSessionStartStrictProtoJSON(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "ledger.db")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	g, err := st.CreateGoal(store.CreateGoalParams{
		Name:         "demo",
		Objective:    "implement feature X",
		Cwd:          cwd,
		VerifyCmd:    "go test ./...",
		Deliverables: []string{"feature.go"},
	})
	if err != nil {
		t.Fatal(err)
	}
	w, err := st.StartWave(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	if err := WriteActivePointer(cwd, ActivePointer{
		GoalID:   g.ID,
		DBPath:   dbPath,
		WaveNum:  w.WaveNum,
		StateDir: filepath.Dir(dbPath),
	}); err != nil {
		t.Fatal(err)
	}

	in := fmt.Sprintf(`{"conversationId":"conv-123","cwd":%q,"modelName":"gemini-4-neon"}`, cwd)
	var out bytes.Buffer
	if err := HandleSessionStart(context.Background(), strings.NewReader(in), &out); err != nil {
		t.Fatalf("HandleSessionStart: %v", err)
	}

	// Verify strict protojson keys ONLY: top-level must ONLY be "injectSteps".
	var raw map[string]any
	if err := json.Unmarshal(out.Bytes(), &raw); err != nil {
		t.Fatalf("invalid json: %v (%s)", err, out.String())
	}
	if len(raw) != 1 || raw["injectSteps"] == nil {
		t.Fatalf("unexpected top-level keys: %v", raw)
	}

	var parsed SessionStartOutput
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.InjectSteps) != 1 || parsed.InjectSteps[0].SystemMessage == nil {
		t.Fatalf("expected 1 systemMessage injectStep, got %+v", parsed)
	}
	msg := parsed.InjectSteps[0].SystemMessage.SystemMessage
	if !strings.Contains(msg, "implement feature X") || !strings.Contains(msg, "feature.go") {
		t.Fatalf("missing mission details in injected message: %q", msg)
	}

	// Verify conversationId recorded on active wave.
	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	wAfter, err := st2.GetWave(g.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if wAfter.ConversationID != "conv-123" {
		t.Fatalf("expected conversationId conv-123, got %q", wAfter.ConversationID)
	}
}

func TestPostToolUseObservationMasking(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()
	stateDir := t.TempDir()
	dbPath := filepath.Join(stateDir, "ledger.db")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective: "mask test",
		Cwd:       cwd,
		MaskBytes: 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.StartWave(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	t.Setenv(EnvGoalID, g.ID)
	t.Setenv(EnvDBPath, dbPath)

	// Small output passes through untouched ({}).
	smallPayload, _ := json.Marshal(map[string]any{
		"toolCall":       map[string]any{"id": "toolu_small", "name": "run_command"},
		"stepIdx":        2,
		"result":         "short output",
		"cwd":            cwd,
		"conversationId": "c1",
	})
	var smallOut bytes.Buffer
	if err := HandlePostToolUse(context.Background(), bytes.NewReader(smallPayload), &smallOut); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(smallOut.String()) != "{}" {
		t.Fatalf("expected {} for small output, got %q", smallOut.String())
	}

	// Large output (>1024 bytes, 120 lines) is masked and full log written with 0600 perms.
	var lines []string
	for i := 1; i <= 120; i++ {
		lines = append(lines, fmt.Sprintf("line-%03d: verbose test runner payload data 0123456789abcdef", i))
	}
	fullResult := strings.Join(lines, "\n")

	largePayload, _ := json.Marshal(map[string]any{
		"toolCall":       map[string]any{"id": "toolu/01:abc", "name": "run_command"},
		"stepIdx":        7,
		"result":         fullResult,
		"cwd":            cwd,
		"conversationId": "c1",
	})
	var largeOut bytes.Buffer
	if err := HandlePostToolUse(context.Background(), bytes.NewReader(largePayload), &largeOut); err != nil {
		t.Fatal(err)
	}

	// Verify strict protojson keys ONLY: "overwriteResult".
	var raw map[string]any
	if err := json.Unmarshal(largeOut.Bytes(), &raw); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if len(raw) != 1 || raw["overwriteResult"] == nil {
		t.Fatalf("unexpected keys in PostToolUse output: %v", raw)
	}
	masked := raw["overwriteResult"].(string)
	if !strings.Contains(masked, "line-001:") || !strings.Contains(masked, "line-020:") {
		t.Fatalf("expected first 20 lines in masked output: %s", masked)
	}
	if strings.Contains(masked, "line-050:") {
		t.Fatalf("middle line-050 should be omitted from masked output")
	}
	if !strings.Contains(masked, "line-086:") || !strings.Contains(masked, "line-120:") {
		t.Fatalf("expected last 35 lines in masked output: %s", masked)
	}
	if !strings.Contains(masked, "agy-persist masked") || !strings.Contains(masked, "full log:") {
		t.Fatalf("missing mask marker in output: %s", masked)
	}

	// Verify saved log file exists, has mode 0600, and matches fullResult exactly.
	expectedLog := filepath.Join(stateDir, "tool-logs", fmt.Sprintf("%s-step-7-toolu_01_abc.log", g.ID))
	info, err := os.Stat(expectedLog)
	if err != nil {
		t.Fatalf("expected log file at %s: %v", expectedLog, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected log perm 0600, got %o", perm)
	}
	savedBytes, err := os.ReadFile(expectedLog)
	if err != nil {
		t.Fatal(err)
	}
	if string(savedBytes) != fullResult {
		t.Fatalf("saved log mismatch")
	}

	// Verify SQLite counters incremented.
	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	gAfter, err := st2.GetGoal(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gAfter.MaskedToolOutputs != 1 || gAfter.MaskedBytesSaved <= 0 {
		t.Fatalf("expected masked counters incremented, got outputs=%d bytes=%d", gAfter.MaskedToolOutputs, gAfter.MaskedBytesSaved)
	}
}

func TestStopHookGateCircuitBreakerResetAndPass(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "ledger.db")

	// A verify script that checks marker.txt == "PASS" and logs executions to an external file outside cwd.
	counterFile := filepath.Join(t.TempDir(), "verify_runs.txt")
	verifyCmd := fmt.Sprintf(`echo run >> %q; grep -qx PASS marker.txt`, counterFile)

	if err := os.WriteFile(filepath.Join(cwd, "marker.txt"), []byte("FAIL_A\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective:               "make marker PASS",
		Cwd:                     cwd,
		VerifyCmd:               verifyCmd,
		Deliverables:            []string{"marker.txt"},
		MaxNoProgress:           3,
		MaxContinuationsPerWave: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.StartWave(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	t.Setenv(EnvGoalID, g.ID)
	t.Setenv(EnvDBPath, dbPath)

	callStop := func(payload map[string]any) StopOutput {
		t.Helper()
		b, _ := json.Marshal(payload)
		var out bytes.Buffer
		if err := HandleStop(context.Background(), bytes.NewReader(b), &out); err != nil {
			t.Fatalf("HandleStop error: %v", err)
		}
		var res StopOutput
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatalf("invalid Stop output json %q: %v", out.String(), err)
		}
		return res
	}

	// 1. fullyIdle: false -> allow stop immediately ({}).
	res := callStop(map[string]any{
		"executionNum":      1,
		"terminationReason": "NO_TOOL_CALL",
		"fullyIdle":         false,
		"cwd":               cwd,
	})
	if res.Decision != "" {
		t.Fatalf("expected {} when fullyIdle=false, got %+v", res)
	}

	// 2. USER_CANCELED -> allow stop and record terminationReason.
	res = callStop(map[string]any{
		"executionNum":      1,
		"terminationReason": "USER_CANCELED",
		"fullyIdle":         true,
		"cwd":               cwd,
	})
	if res.Decision != "" {
		t.Fatalf("expected {} on USER_CANCELED, got %+v", res)
	}

	// 3. NO_TOOL_CALL with failing verify -> decision: continue, streak 1/3, false_done_intercepts=1.
	res = callStop(map[string]any{
		"executionNum":      1,
		"terminationReason": "NO_TOOL_CALL",
		"fullyIdle":         true,
		"cwd":               cwd,
	})
	if res.Decision != "continue" || !strings.Contains(res.Reason, "1/3") {
		t.Fatalf("expected continue with streak 1/3, got %+v", res)
	}

	// 4. Repeat with UNCHANGED workspace -> reuses cached fail (verify_cmd NOT re-executed!), streak 2/3.
	res = callStop(map[string]any{
		"executionNum":      2,
		"terminationReason": "NO_TOOL_CALL",
		"fullyIdle":         true,
		"cwd":               cwd,
	})
	if res.Decision != "continue" || !strings.Contains(res.Reason, "2/3") {
		t.Fatalf("expected continue with streak 2/3, got %+v", res)
	}
	runsRaw, _ := os.ReadFile(counterFile)
	if lines := strings.Split(strings.TrimSpace(string(runsRaw)), "\n"); len(lines) != 1 {
		t.Fatalf("expected cached verify reuse on unchanged worktree (1 run), got %d runs", len(lines))
	}

	// 5. Modify workspace to a different failure -> streak resets to 1/3!
	if err := os.WriteFile(filepath.Join(cwd, "marker.txt"), []byte("FAIL_B\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res = callStop(map[string]any{
		"executionNum":      3,
		"terminationReason": "NO_TOOL_CALL",
		"fullyIdle":         true,
		"cwd":               cwd,
	})
	if res.Decision != "continue" || !strings.Contains(res.Reason, "1/3") {
		t.Fatalf("expected streak reset to 1/3 on changed workspace, got %+v", res)
	}

	// 6. Now fix marker.txt to PASS -> Stop hook verifies PASS, marks goal complete, returns {}!
	if err := os.WriteFile(filepath.Join(cwd, "marker.txt"), []byte("PASS\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res = callStop(map[string]any{
		"executionNum":      4,
		"terminationReason": "NO_TOOL_CALL",
		"fullyIdle":         true,
		"cwd":               cwd,
	})
	if res.Decision != "" {
		t.Fatalf("expected {} on passing verify, got %+v", res)
	}

	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	gAfter, err := st2.GetGoal(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gAfter.Status != store.StatusComplete || gAfter.FalseDoneIntercepts != 3 {
		t.Fatalf("expected complete & 3 false_done_intercepts, got status=%s intercepts=%d", gAfter.Status, gAfter.FalseDoneIntercepts)
	}
}

func TestStopHookCircuitBreakerTripsBlocked(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "ledger.db")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective:               "always fail",
		Cwd:                     cwd,
		VerifyCmd:               "echo broken >&2; exit 1",
		MaxNoProgress:           3,
		MaxContinuationsPerWave: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.StartWave(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	t.Setenv(EnvGoalID, g.ID)
	t.Setenv(EnvDBPath, dbPath)

	payload := fmt.Sprintf(`{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
	for i := 1; i <= 3; i++ {
		var out bytes.Buffer
		if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
			t.Fatalf("iter %d: %v", i, err)
		}
		var res StopOutput
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if i < 3 && res.Decision != "continue" {
			t.Fatalf("iter %d: expected continue, got %+v", i, res)
		}
		if i == 3 && res.Decision != "" {
			t.Fatalf("iter 3: expected {} when circuit breaker trips, got %+v", res)
		}
	}

	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	gAfter, err := st2.GetGoal(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gAfter.Status != store.StatusBlocked || gAfter.NoProgressStreak != 3 {
		t.Fatalf("expected blocked with streak 3, got status=%s streak=%d", gAfter.Status, gAfter.NoProgressStreak)
	}
}

func TestStopHookWaveRotationAfterMaxContinuations(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "ledger.db")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective:               "rotate after 2 continuations",
		Cwd:                     cwd,
		VerifyCmd:               "exit 1",
		MaxNoProgress:           5,
		MaxContinuationsPerWave: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.StartWave(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	t.Setenv(EnvGoalID, g.ID)
	t.Setenv(EnvDBPath, dbPath)

	// Make progress (edit workspace) before each stop so circuit breaker doesn't trip first.
	for i := 1; i <= 3; i++ {
		if err := os.WriteFile(filepath.Join(cwd, "iter.txt"), []byte(fmt.Sprintf("v%d", i)), 0o600); err != nil {
			t.Fatal(err)
		}
		payload := fmt.Sprintf(`{"executionNum":%d,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, i, cwd)
		var out bytes.Buffer
		if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
			t.Fatalf("iter %d: %v", i, err)
		}
		var res StopOutput
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		if i <= 2 && res.Decision != "continue" {
			t.Fatalf("iter %d: expected continue, got %+v", i, res)
		}
		if i == 3 && res.Decision != "" {
			t.Fatalf("iter 3: expected {} for wave rotation, got %+v", res)
		}
	}

	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	w, err := st2.GetWave(g.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if w.HandoffReason != "wave_rotation" || w.HookContinuations != 2 {
		t.Fatalf("expected wave_rotation with 2 continuations, got %+v", w)
	}
}
