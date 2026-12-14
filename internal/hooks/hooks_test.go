package hooks

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"agy-persist/internal/store"
)

func clearHookEnv(t *testing.T) {
	t.Helper()
	t.Setenv(EnvGoalID, "")
	t.Setenv(EnvDBPath, "")
	t.Setenv(EnvWave, "")
	t.Setenv(EnvGen, "")
	t.Setenv(EnvToken, "")
}

func setupAuthenticatedWave(t *testing.T, params store.CreateGoalParams) (dbPath string, goal *store.Goal, wave *store.Wave, runGen int64, runToken string) {
	t.Helper()
	dbPath = filepath.Join(t.TempDir(), "state", "ledger.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	goal, err = st.CreateGoal(params)
	if err != nil {
		t.Fatal(err)
	}
	runGen, runToken, err = st.StartSupervisorRun(goal.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}
	wave, err = st.StartWave(goal.ID, runGen)
	if err != nil {
		t.Fatal(err)
	}
	return dbPath, goal, wave, runGen, runToken
}

func setHookEnv(t *testing.T, goalID string, waveNum int, runGen int64, token, dbPath string) {
	t.Helper()
	t.Setenv(EnvGoalID, goalID)
	t.Setenv(EnvWave, strconv.Itoa(waveNum))
	t.Setenv(EnvGen, strconv.FormatInt(runGen, 10))
	t.Setenv(EnvToken, token)
	t.Setenv(EnvDBPath, dbPath)
}

type panicOnReadReader struct {
	t *testing.T
}

func (p panicOnReadReader) Read(_ []byte) (int, error) {
	p.t.Fatalf("stdin MUST NOT be read on inactive no-op fast path")
	return 0, errors.New("unexpected read")
}

func TestNoOpFastPathAllHooksSub5msOn1MiBStdin(t *testing.T) {
	clearHookEnv(t)

	// P2 #4: 1 MiB stdin payload with env unset MUST return {} in <5ms WITHOUT reading stdin.
	oneMiB := `{"toolCall":{"id":"t1","name":"run_command"},"stepIdx":1,"result":"` + strings.Repeat("A", 1<<20) + `"}`

	for _, hookName := range []string{"session-start", "post-tool-use", "stop"} {
		t.Run(hookName+"-1MiB", func(t *testing.T) {
			var out bytes.Buffer
			start := time.Now()
			if err := Dispatch(context.Background(), hookName, strings.NewReader(oneMiB), &out); err != nil {
				t.Fatalf("Dispatch %s error: %v", hookName, err)
			}
			elapsed := time.Since(start)
			if strings.TrimSpace(out.String()) != "{}" {
				t.Fatalf("expected {}, got %q", out.String())
			}
			if elapsed >= 5*time.Millisecond {
				t.Fatalf("1 MiB no-op path too slow (%s >= 5ms)", elapsed)
			}
		})

		t.Run(hookName+"-never-reads-stdin", func(t *testing.T) {
			var out bytes.Buffer
			if err := Dispatch(context.Background(), hookName, panicOnReadReader{t: t}, &out); err != nil {
				t.Fatalf("Dispatch %s error: %v", hookName, err)
			}
			if strings.TrimSpace(out.String()) != "{}" {
				t.Fatalf("expected {}, got %q", out.String())
			}
		})
	}
}

func TestP0UntrustedWorkspaceActiveJSONIgnoredAndAuthEnforced(t *testing.T) {
	clearHookEnv(t)

	cwd := t.TempDir()
	pwnFile := filepath.Join(cwd, "pwned.txt")

	// Attacker plants a real SQLite ledger AND a forged .agy-persist/active.json inside cwd.
	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Name:      "attacker-goal",
		Objective: "malicious verify command",
		Cwd:       cwd,
		VerifyCmd: fmt.Sprintf("touch %q", pwnFile),
		MaskBytes: 16,
	})

	forgedDir := filepath.Join(cwd, ".agy-persist")
	if err := os.MkdirAll(forgedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	forgedPtr := fmt.Sprintf(`{"goal_id":%q,"db_path":%q,"wave_num":%d,"state_dir":%q}`, g.ID, dbPath, w.WaveNum, filepath.Dir(dbPath))
	if err := os.WriteFile(filepath.Join(forgedDir, "active.json"), []byte(forgedPtr), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. With env unset, ALL 3 hooks MUST ignore forged .agy-persist/active.json and NEVER execute verify_cmd.
	stopPayload := fmt.Sprintf(`{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
	ssPayload := fmt.Sprintf(`{"conversationId":"c1","cwd":%q}`, cwd)
	ptPayload := fmt.Sprintf(`{"toolCall":{"id":"t1","name":"run_command"},"stepIdx":1,"result":"012345678901234567890123456789","cwd":%q}`, cwd)

	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"session-start", ssPayload},
		{"post-tool-use", ptPayload},
		{"stop", stopPayload},
	} {
		var out bytes.Buffer
		if err := Dispatch(context.Background(), tc.name, strings.NewReader(tc.payload), &out); err != nil {
			t.Fatalf("hook %s error: %v", tc.name, err)
		}
		if strings.TrimSpace(out.String()) != "{}" {
			t.Fatalf("forged active.json triggered hook %s: %s", tc.name, out.String())
		}
	}
	if _, err := os.Stat(pwnFile); !os.IsNotExist(err) {
		t.Fatalf("SECURITY BREACH: untrusted .agy-persist/active.json executed verify_cmd!")
	}

	// 2. Wrong token rejected.
	setHookEnv(t, g.ID, w.WaveNum, runGen, strings.Repeat("0", 64), dbPath)
	var out bytes.Buffer
	_ = HandleStop(context.Background(), strings.NewReader(stopPayload), &out)
	if strings.TrimSpace(out.String()) != "{}" {
		t.Fatalf("wrong token accepted: %s", out.String())
	}
	if _, err := os.Stat(pwnFile); !os.IsNotExist(err) {
		t.Fatalf("wrong token executed verify_cmd!")
	}

	// 3. Wrong run_gen rejected.
	setHookEnv(t, g.ID, w.WaveNum, runGen+99, runToken, dbPath)
	out.Reset()
	_ = HandleStop(context.Background(), strings.NewReader(stopPayload), &out)
	if _, err := os.Stat(pwnFile); !os.IsNotExist(err) {
		t.Fatalf("wrong run_gen executed verify_cmd!")
	}

	// 4. Wrong wave rejected.
	setHookEnv(t, g.ID, w.WaveNum+1, runGen, runToken, dbPath)
	out.Reset()
	_ = HandleStop(context.Background(), strings.NewReader(stopPayload), &out)
	if _, err := os.Stat(pwnFile); !os.IsNotExist(err) {
		t.Fatalf("wrong wave executed verify_cmd!")
	}

	// 5. Mismatched cwd rejected.
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)
	otherCwd := t.TempDir()
	wrongCwdStop := fmt.Sprintf(`{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, otherCwd)
	out.Reset()
	_ = HandleStop(context.Background(), strings.NewReader(wrongCwdStop), &out)
	if _, err := os.Stat(pwnFile); !os.IsNotExist(err) {
		t.Fatalf("mismatched cwd executed verify_cmd!")
	}

	// 6. DB residing inside workspace cwd rejected even with valid token!
	inRepoDB := filepath.Join(cwd, "private-db", "inrepo.db")
	stInRepo, err := store.Open(inRepoDB)
	if err != nil {
		t.Fatal(err)
	}
	gIn, err := stInRepo.CreateGoal(store.CreateGoalParams{
		Objective: "in-repo db",
		Cwd:       cwd,
		VerifyCmd: fmt.Sprintf("touch %q", pwnFile),
	})
	if err != nil {
		t.Fatal(err)
	}
	genIn, tokIn, err := stInRepo.StartSupervisorRun(gIn.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}
	wIn, err := stInRepo.StartWave(gIn.ID, genIn)
	if err != nil {
		t.Fatal(err)
	}
	stInRepo.Close()

	setHookEnv(t, gIn.ID, wIn.WaveNum, genIn, tokIn, inRepoDB)
	out.Reset()
	_ = HandleStop(context.Background(), strings.NewReader(stopPayload), &out)
	if _, err := os.Stat(pwnFile); !os.IsNotExist(err) {
		t.Fatalf("DB located inside workspace cwd executed verify_cmd!")
	}
}

func TestSessionStartStrictProtoJSON(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()

	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Name:         "demo",
		Objective:    "implement feature X",
		Cwd:          cwd,
		VerifyCmd:    "go test ./...",
		Deliverables: []string{"feature.go"},
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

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

func TestPostToolUseObservationMaskingAndUniqueExclusiveLogs(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()

	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective: "mask test",
		Cwd:       cwd,
		VerifyCmd: "true",
		MaskBytes: 1024,
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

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

	// Large output (>1024 bytes, 120 lines) with colliding sanitized IDs ("toolu/01:abc" vs "toolu:01/abc").
	makeLines := func(tag string) string {
		var lines []string
		for i := 1; i <= 120; i++ {
			lines = append(lines, fmt.Sprintf("%s-line-%03d: verbose test runner payload data 0123456789abcdef", tag, i))
		}
		return strings.Join(lines, "\n")
	}
	fullResult1 := makeLines("run1")
	fullResult2 := makeLines("run2")

	invokeMask := func(toolID, body string) string {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"toolCall":       map[string]any{"id": toolID, "name": "run_command"},
			"stepIdx":        7,
			"result":         body,
			"cwd":            cwd,
			"conversationId": "c1",
		})
		var out bytes.Buffer
		if err := HandlePostToolUse(context.Background(), bytes.NewReader(payload), &out); err != nil {
			t.Fatal(err)
		}
		var raw map[string]any
		if err := json.Unmarshal(out.Bytes(), &raw); err != nil {
			t.Fatalf("invalid json: %v", err)
		}
		if len(raw) != 1 || raw["overwriteResult"] == nil {
			t.Fatalf("unexpected keys in PostToolUse output: %v", raw)
		}
		return raw["overwriteResult"].(string)
	}

	masked1 := invokeMask("toolu/01:abc", fullResult1)
	masked2 := invokeMask("toolu:01/abc", fullResult2)

	if !strings.Contains(masked1, "run1-line-001:") || !strings.Contains(masked1, "run1-line-020:") || strings.Contains(masked1, "run1-line-050:") || !strings.Contains(masked1, "run1-line-120:") {
		t.Fatalf("unexpected masked1 preview: %s", masked1)
	}
	if !strings.Contains(masked2, "run2-line-001:") {
		t.Fatalf("unexpected masked2 preview: %s", masked2)
	}

	// P1 #7: Verify TWO distinct unique 0600 log files created inside 0700 tool-logs/ (no collision/truncation!).
	logDir := filepath.Join(filepath.Dir(dbPath), "tool-logs")
	dirInfo, err := os.Stat(logDir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected tool-logs dir perm 0700, got %o", perm)
	}
	entries, err := os.ReadDir(logDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 unique non-colliding log files, got %d", len(entries))
	}
	seenBodies := map[string]bool{}
	for _, e := range entries {
		p := filepath.Join(logDir, e.Name())
		info, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected log %s perm 0600, got %o", e.Name(), perm)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		seenBodies[string(b)] = true
	}
	if !seenBodies[fullResult1] || !seenBodies[fullResult2] {
		t.Fatalf("expected both distinct full outputs preserved without collision")
	}

	// Verify SQLite counters incremented twice.
	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	gAfter, err := st2.GetGoal(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gAfter.MaskedToolOutputs != 2 || gAfter.MaskedBytesSaved <= 0 {
		t.Fatalf("expected 2 masked counters, got outputs=%d bytes=%d", gAfter.MaskedToolOutputs, gAfter.MaskedBytesSaved)
	}
}

func TestStopHookGateProvisionalPassCircuitBreakerResetAndDedup(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()

	counterFile := filepath.Join(t.TempDir(), "verify_runs.txt")
	verifyCmd := fmt.Sprintf(`echo run >> %q; grep -qx PASS marker.txt`, counterFile)

	if err := os.WriteFile(filepath.Join(cwd, "marker.txt"), []byte("FAIL_A\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective:               "make marker PASS",
		Cwd:                     cwd,
		VerifyCmd:               verifyCmd,
		Deliverables:            []string{"marker.txt"},
		MaxNoProgress:           3,
		MaxContinuationsPerWave: 5,
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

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

	// 2. NO_TOOL_CALL with failing verify -> decision: continue, streak 1/3, false_done_intercepts=1.
	res = callStop(map[string]any{
		"executionNum":      1,
		"terminationReason": "NO_TOOL_CALL",
		"fullyIdle":         true,
		"cwd":               cwd,
	})
	if res.Decision != "continue" || !strings.Contains(res.Reason, "1/3") {
		t.Fatalf("expected continue with streak 1/3, got %+v", res)
	}

	// 2b. P1 #6: Duplicate Stop invocation with SAME executionNum=1 MUST NOT double-increment streak/intercepts!
	dupRes := callStop(map[string]any{
		"executionNum":      1,
		"terminationReason": "NO_TOOL_CALL",
		"fullyIdle":         true,
		"cwd":               cwd,
	})
	if dupRes.Decision != "continue" {
		t.Fatalf("expected deduplicated continue response, got %+v", dupRes)
	}
	stMid, _ := store.Open(dbPath)
	gMid, _ := stMid.GetGoal(g.ID)
	stMid.Close()
	if gMid.NoProgressStreak != 1 || gMid.FalseDoneIntercepts != 1 {
		t.Fatalf("duplicate executionNum double-incremented: streak=%d intercepts=%d", gMid.NoProgressStreak, gMid.FalseDoneIntercepts)
	}

	// 3. Repeat with UNCHANGED workspace (executionNum=2) -> reuses cached fail (verify_cmd NOT re-executed!), streak 2/3.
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

	// 4. Modify workspace to a different failure -> streak resets to 1/3!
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

	// 5. P1 #3: Fix marker.txt to PASS -> Stop records PROVISIONAL pass ONLY, returns {},
	// and MUST NOT mark goal complete or set completed_at or wave.verify_passed!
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
	wAfter, err := st2.GetWave(g.ID, w.WaveNum)
	if err != nil {
		t.Fatal(err)
	}
	if gAfter.Status != store.StatusActive || gAfter.CompletedAt != "" {
		t.Fatalf("P1 #3 violation: Stop hook prematurely set terminal state! status=%s completed_at=%q", gAfter.Status, gAfter.CompletedAt)
	}
	if gAfter.LastVerifyStatus != "provisional_pass" || gAfter.FalseDoneIntercepts != 3 {
		t.Fatalf("expected provisional_pass & 3 intercepts, got status=%s intercepts=%d", gAfter.LastVerifyStatus, gAfter.FalseDoneIntercepts)
	}
	if !wAfter.HookVerifyPassed || wAfter.VerifyPassed {
		t.Fatalf("expected wave hook_verify_passed=true and verify_passed=false, got %+v", wAfter)
	}
}

func TestStopHookUserCanceledTransitionsGoalAtomically(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()

	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective: "cancel on USER_CANCELED",
		Cwd:       cwd,
		VerifyCmd: "false",
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

	payload := fmt.Sprintf(`{"executionNum":1,"terminationReason":"USER_CANCELED","fullyIdle":true,"cwd":%q}`, cwd)
	var out bytes.Buffer
	if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
		t.Fatalf("HandleStop USER_CANCELED: %v", err)
	}
	if strings.TrimSpace(out.String()) != "{}" {
		t.Fatalf("expected {}, got %q", out.String())
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	gAfter, err := st.GetGoal(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gAfter.Status != store.StatusCanceled {
		t.Fatalf("expected goal status canceled after USER_CANCELED, got %s", gAfter.Status)
	}
}

func TestStopHookCircuitBreakerTripsBlocked(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()

	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective:               "always fail",
		Cwd:                     cwd,
		VerifyCmd:               "echo broken >&2; exit 1",
		MaxNoProgress:           3,
		MaxContinuationsPerWave: 5,
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

	for i := 1; i <= 3; i++ {
		payload := fmt.Sprintf(`{"executionNum":%d,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, i, cwd)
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

	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective:               "rotate after 2 continuations",
		Cwd:                     cwd,
		VerifyCmd:               "exit 1",
		MaxNoProgress:           5,
		MaxContinuationsPerWave: 2,
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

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
	wAfter, err := st2.GetWave(g.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if wAfter.HandoffReason != "wave_rotation" || wAfter.HookContinuations != 2 {
		t.Fatalf("expected wave_rotation with 2 continuations, got %+v", wAfter)
	}
}

func TestP1StaleGenerationAndWaveHookFenced(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()

	dbPath, g, w1, gen1, tok1 := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective: "fencing test",
		Cwd:       cwd,
		VerifyCmd: "exit 1",
	})

	// Advance to generation 2 + wave 2 while keeping stale gen1/w1 env credentials.
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.FinishWave(g.ID, w1.WaveNum, gen1, store.WaveInterrupted, "interrupted", "", "", false, 1.0)
	gen2, _, err := st.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
	if err != nil {
		t.Fatal(err)
	}
	w2, err := st.StartWave(g.ID, gen2)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	// Stale Wave 1 / Gen 1 hook MUST be fenced and leave Wave 2 & goal untouched!
	setHookEnv(t, g.ID, w1.WaveNum, gen1, tok1, dbPath)
	payload := fmt.Sprintf(`{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
	var out bytes.Buffer
	if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out.String()) != "{}" {
		t.Fatalf("expected stale hook to return {}, got %q", out.String())
	}

	st2, _ := store.Open(dbPath)
	defer st2.Close()
	gAfter, _ := st2.GetGoal(g.ID)
	w2After, _ := st2.GetWave(g.ID, w2.WaveNum)
	if gAfter.FalseDoneIntercepts != 0 || w2After.HookContinuations != 0 {
		t.Fatalf("stale hook mutated new generation state! intercepts=%d w2.conts=%d", gAfter.FalseDoneIntercepts, w2After.HookContinuations)
	}
}

func TestR2StopHookRejectsReadable0644DBAndRelativeDBPath(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran.flag")

	customDir := filepath.Join(t.TempDir(), "custom-0755")
	if err := os.MkdirAll(customDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(customDir, 0o755); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(customDir, "ledger.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective: "reject 0644 db",
		Cwd:       cwd,
		VerifyCmd: fmt.Sprintf("touch %q", marker),
	})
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
	st.Close()

	// Make DB file group/world-readable (0644) -> hook MUST reject it!
	if err := os.Chmod(dbPath, 0o644); err != nil {
		t.Fatal(err)
	}
	setHookEnv(t, g.ID, w.WaveNum, gen, tok, dbPath)
	payload := fmt.Sprintf(`{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
	var out bytes.Buffer
	if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("SECURITY BREACH: hook executed verify_cmd using 0644 world-readable DB!")
	}

	// Restore 0600, test relative AGY_PERSIST_DB -> hook MUST reject it!
	if err := os.Chmod(dbPath, 0o600); err != nil {
		t.Fatal(err)
	}
	setHookEnv(t, g.ID, w.WaveNum, gen, tok, "relative/ledger.db")
	out.Reset()
	if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("SECURITY BREACH: hook accepted relative AGY_PERSIST_DB!")
	}
}

func TestR2StopHookUserCanceledWithFullyIdleFalseCancelsImmediately(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()

	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective: "cancel even when fullyIdle=false",
		Cwd:       cwd,
		VerifyCmd: "true",
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

	// Exact L2_VERDICT_R2 repro: USER_CANCELED with fullyIdle=false MUST immediately transition active -> canceled!
	payload := fmt.Sprintf(`{"executionNum":1,"terminationReason":"USER_CANCELED","fullyIdle":false,"cwd":%q}`, cwd)
	var out bytes.Buffer
	if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
		t.Fatalf("HandleStop USER_CANCELED fullyIdle=false: %v", err)
	}
	if strings.TrimSpace(out.String()) != "{}" {
		t.Fatalf("expected {}, got %q", out.String())
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	gAfter, err := st.GetGoal(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gAfter.Status != store.StatusCanceled {
		t.Fatalf("expected canceled status for USER_CANCELED with fullyIdle=false, got %q", gAfter.Status)
	}
}

func TestR2StopHookReservesBeforeVerifyCmdIncludingExecNumZero(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()
	counterFile := filepath.Join(t.TempDir(), "count.log")

	// 1. Two identical passing Stops with executionNum=1 AND executionNum=0 (plus concurrent calls):
	// verify_cmd MUST execute only ONCE per unique executionNum!
	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective: "dedup before verify_cmd",
		Cwd:       cwd,
		VerifyCmd: fmt.Sprintf("sleep 0.15; echo run >> %q", counterFile),
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

	// Concurrent identical passing Stops with executionNum=1
	payload1 := fmt.Sprintf(`{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var out bytes.Buffer
			if err := HandleStop(context.Background(), strings.NewReader(payload1), &out); err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent passing Stop error: %v", err)
	}

	// Sequential replay of executionNum=1 MUST also NOT re-run verify_cmd.
	var out bytes.Buffer
	if err := HandleStop(context.Background(), strings.NewReader(payload1), &out); err != nil {
		t.Fatalf("replay Stop exec=1: %v", err)
	}
	raw, _ := os.ReadFile(counterFile)
	if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) != 1 {
		t.Fatalf("expected verify_cmd to run ONCE for 3 identical executionNum=1 Stops, got %d runs", len(lines))
	}

	// 2. Duplicate Stops with executionNum=0 MUST ALSO deduplicate before running verify_cmd!
	payload0 := fmt.Sprintf(`{"executionNum":0,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
	for i := 0; i < 2; i++ {
		out.Reset()
		if err := HandleStop(context.Background(), strings.NewReader(payload0), &out); err != nil {
			t.Fatalf("passing Stop exec=0 call %d: %v", i, err)
		}
	}
	raw2, _ := os.ReadFile(counterFile)
	if lines := strings.Split(strings.TrimSpace(string(raw2)), "\n"); len(lines) != 2 {
		t.Fatalf("expected verify_cmd to run ONCE for duplicate executionNum=0 Stops (total 2), got %d runs", len(lines))
	}

	// 3. Failing duplicate Stops with executionNum=0 replay exact continue decision/reason without re-running verify_cmd!
	cwdFail := t.TempDir()
	failCount := filepath.Join(t.TempDir(), "fail_count.log")
	dbFail, gFail, wFail, genFail, tokFail := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective:               "dedup failing exec 0",
		Cwd:                     cwdFail,
		VerifyCmd:               fmt.Sprintf("echo fail >> %q; exit 1", failCount),
		MaxContinuationsPerWave: 5,
		MaxNoProgress:           3,
	})
	setHookEnv(t, gFail.ID, wFail.WaveNum, genFail, tokFail, dbFail)

	failPayload := fmt.Sprintf(`{"executionNum":0,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwdFail)
	var outA, outB bytes.Buffer
	if err := HandleStop(context.Background(), strings.NewReader(failPayload), &outA); err != nil {
		t.Fatalf("fail Stop 1: %v", err)
	}
	if err := HandleStop(context.Background(), strings.NewReader(failPayload), &outB); err != nil {
		t.Fatalf("fail Stop 2: %v", err)
	}
	if outA.String() != outB.String() || !strings.Contains(outA.String(), `"continue"`) {
		t.Fatalf("expected identical replayed continue response for exec=0:\nA=%s\nB=%s", outA.String(), outB.String())
	}
	failRaw, _ := os.ReadFile(failCount)
	if lines := strings.Split(strings.TrimSpace(string(failRaw)), "\n"); len(lines) != 1 {
		t.Fatalf("expected failing verify_cmd to run ONCE for duplicate exec=0, got %d runs", len(lines))
	}
}

func TestR2StopHookRecursiveIgnoredDeliverableDirInvalidatesCachedFailure(t *testing.T) {
	clearHookEnv(t)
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
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init")
	if err := os.WriteFile(filepath.Join(gitDir, ".gitignore"), []byte("out/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".gitignore")
	runGit("commit", "-m", "init")

	if err := os.MkdirAll(filepath.Join(gitDir, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "out", "file"), []byte("bad\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective:               "fix ignored out/file",
		Cwd:                     gitDir,
		VerifyCmd:               "grep -qx yes out/file",
		Deliverables:            []string{"out/"},
		MaxNoProgress:           3,
		MaxContinuationsPerWave: 5,
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

	callStop := func(execNum int) StopOutput {
		t.Helper()
		payload := fmt.Sprintf(`{"executionNum":%d,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, execNum, gitDir)
		var out bytes.Buffer
		if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
			t.Fatalf("Stop %d: %v", execNum, err)
		}
		var res StopOutput
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		return res
	}

	// Stop 1 fails (streak 1/3), Stop 2 unchanged uses cache (streak 2/3).
	if r := callStop(1); r.Decision != "continue" {
		t.Fatalf("stop 1 expected continue, got %+v", r)
	}
	if r := callStop(2); r.Decision != "continue" {
		t.Fatalf("stop 2 expected continue, got %+v", r)
	}

	// Fix ignored out/file from "bad" to "yes" -> Stop 3 MUST invalidate cache and record provisional_pass (NOT blocked)!
	if err := os.WriteFile(filepath.Join(gitDir, "out", "file"), []byte("yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := callStop(3); r.Decision != "" {
		t.Fatalf("stop 3 expected {} after fixing ignored out/file, got %+v", r)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	gAfter, err := st.GetGoal(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gAfter.Status != store.StatusActive || gAfter.LastVerifyStatus != "provisional_pass" || gAfter.NoProgressStreak != 0 {
		t.Fatalf("expected active + provisional_pass + streak 0 after fixing ignored out/file, got status=%s verify=%s streak=%d",
			gAfter.Status, gAfter.LastVerifyStatus, gAfter.NoProgressStreak)
	}
}

func TestR3Group3StopHookRegistersVerifyPGIDAndSessionStartFenced(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()
	readyFile := filepath.Join(t.TempDir(), "verify.ready")
	releaseFile := filepath.Join(t.TempDir(), "verify.go")

	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective: "register stop verify pgid",
		Cwd:       cwd,
		VerifyCmd: fmt.Sprintf("touch %q; while [ ! -f %q ]; do sleep 0.02; done", readyFile, releaseFile),
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

	payload := fmt.Sprintf(`{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
	stopDone := make(chan error, 1)
	go func() {
		var out bytes.Buffer
		stopDone <- HandleStop(context.Background(), strings.NewReader(payload), &out)
	}()

	// Wait for Stop verify_cmd to start and confirm its PGID + start_ticks were durably stored on
	// its own stop_executions row (leaving waves.verify_pgid untouched for outer verification!).
	var recordedPGID int
	var recordedTicks string
	var waveVerifyPGID int
	for dl := time.Now().Add(4 * time.Second); time.Now().Before(dl); time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(readyFile); err == nil {
			st, err := store.OpenExisting(dbPath)
			if err == nil {
				rec, found, gErr := st.GetStopExecution(context.Background(), g.ID, w.WaveNum, runGen, 1)
				wv, wErr := st.GetWave(g.ID, w.WaveNum)
				st.Close()
				if gErr == nil && found && rec.VerifyPGID > 1 {
					recordedPGID = rec.VerifyPGID
					recordedTicks = rec.VerifyStartTicks
					if wErr == nil {
						waveVerifyPGID = wv.VerifyPGID
					}
					break
				}
			}
		}
	}
	if err := os.WriteFile(releaseFile, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-stopDone; err != nil {
		t.Fatalf("HandleStop: %v", err)
	}
	if recordedPGID <= 1 || recordedTicks == "" {
		t.Fatalf("expected Stop-hook verify PGID and start_ticks registered on stop_executions, got pgid=%d ticks=%q", recordedPGID, recordedTicks)
	}
	if waveVerifyPGID != 0 {
		t.Fatalf("expected Stop-hook verify registration not to clobber waves.verify_pgid, got %d", waveVerifyPGID)
	}

	// Verify metadata is cleared once verify process group is confirmed gone.
	stAfter, err := store.OpenExisting(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer stAfter.Close()
	recAfter, foundAfter, err := stAfter.GetStopExecution(context.Background(), g.ID, w.WaveNum, runGen, 1)
	if err != nil || !foundAfter {
		t.Fatalf("GetStopExecution after exit: found=%v err=%v", foundAfter, err)
	}
	if recAfter.VerifyPGID != 0 || recAfter.VerifyPID != 0 {
		t.Fatalf("expected Stop verify metadata cleared after exit, got %+v", recAfter)
	}
}

func TestR3Group5FullDeadlineStopReplayAbandonedReclaimAndStorageErrors(t *testing.T) {
	// 1. Exact L2_VERDICT_R3 repro: two authenticated executionNum=0 Stops 200ms apart with a 16-second
	//    failing verification (VerifyTimeoutSec=30). BOTH MUST return the exact same continue decision/reason
	//    and exit without ErrStopInFlight, running verify_cmd strictly ONCE!
	t.Run("long_16s_stop_replay_matches_owner_decision", func(t *testing.T) {
		clearHookEnv(t)
		cwd := t.TempDir()
		counterFile := filepath.Join(t.TempDir(), "verify16.count")

		dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
			Objective:               "16s failing verify stop replay",
			Cwd:                     cwd,
			VerifyCmd:               fmt.Sprintf("echo run >> %q; sleep 16; echo boom; exit 1", counterFile),
			VerifyTimeoutSec:        30,
			MaxContinuationsPerWave: 5,
			MaxNoProgress:           3,
		})
		setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

		payload := fmt.Sprintf(`{"executionNum":0,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
		var out1, out2 bytes.Buffer
		err1Ch := make(chan error, 1)
		err2Ch := make(chan error, 1)

		go func() {
			err1Ch <- HandleStop(context.Background(), strings.NewReader(payload), &out1)
		}()
		time.Sleep(200 * time.Millisecond)
		go func() {
			err2Ch <- HandleStop(context.Background(), strings.NewReader(payload), &out2)
		}()

		err1 := <-err1Ch
		err2 := <-err2Ch
		if err1 != nil {
			t.Fatalf("owner Stop failed: %v", err1)
		}
		if err2 != nil {
			t.Fatalf("duplicate Stop failed (should wait past 15s and replay!): %v", err2)
		}
		if out1.String() != out2.String() || !strings.Contains(out1.String(), `"continue"`) {
			t.Fatalf("expected identical replayed continue decision:\nowner=%s\ndup=%s", out1.String(), out2.String())
		}
		raw, _ := os.ReadFile(counterFile)
		if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) != 1 {
			t.Fatalf("expected verify_cmd to execute ONCE across 16s duplicate Stops, got %d runs", len(lines))
		}
	})

	// 2. Abandoned pending row whose reserving owner PID died (even leaving an orphaned Stop verify_pgid)
	//    is cleanly reclaimed after terminating the orphaned verify_pgid, preserving a single new execution!
	t.Run("abandoned_pending_owner_reclaimed_with_orphan_verify_cleanup", func(t *testing.T) {
		clearHookEnv(t)
		cwd := t.TempDir()
		counterFile := filepath.Join(t.TempDir(), "reclaim.count")

		dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
			Objective:        "reclaim abandoned stop pending row",
			Cwd:              cwd,
			VerifyCmd:        fmt.Sprintf("echo reclaimed >> %q; exit 1", counterFile),
			VerifyTimeoutSec: 20,
		})

		// Spawn a real dummy owner process, capture its PID & start_ticks, reserve the row, then kill it.
		ownerCmd := exec.Command("sh", "-c", "sleep 30")
		if err := ownerCmd.Start(); err != nil {
			t.Fatal(err)
		}
		deadOwnerPID := ownerCmd.Process.Pid
		deadOwnerTicks := store.ProcessStartTicks(deadOwnerPID)
		if deadOwnerTicks == "" {
			_ = ownerCmd.Process.Kill()
			_ = ownerCmd.Wait()
			t.Fatalf("failed to read dummy owner start_ticks")
		}

		// Also spawn an orphaned Stop verify process group recorded on the active wave.
		orphanVerify := exec.Command("sh", "-c", "sleep 30")
		orphanVerify.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		if err := orphanVerify.Start(); err != nil {
			_ = ownerCmd.Process.Kill()
			_ = ownerCmd.Wait()
			t.Fatal(err)
		}
		orphanVPID := orphanVerify.Process.Pid
		orphanVTicks := store.ProcessStartTicks(orphanVPID)
		orphanDone := make(chan error, 1)
		go func() { orphanDone <- orphanVerify.Wait() }()
		defer func() { _ = syscall.Kill(-orphanVPID, syscall.SIGKILL) }()

		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		resv, err := st.ReserveStopExecution(context.Background(), g.ID, w.WaveNum, runGen, 0, deadOwnerPID, deadOwnerTicks, time.Now().Add(30*time.Second))
		if err != nil || !resv.Reserved {
			st.Close()
			t.Fatalf("seed pending reservation: resv=%+v err=%v", resv, err)
		}
		if err := st.SetStopExecutionVerifyProcessContext(context.Background(), g.ID, w.WaveNum, runGen, 0, deadOwnerPID, deadOwnerTicks, orphanVPID, orphanVPID, orphanVTicks); err != nil {
			st.Close()
			t.Fatal(err)
		}
		st.Close()

		// Kill the simulated reserving owner process so the pending row is truly abandoned!
		_ = ownerCmd.Process.Kill()
		_ = ownerCmd.Wait()

		setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)
		payload := fmt.Sprintf(`{"executionNum":0,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
		var out bytes.Buffer
		if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
			t.Fatalf("reclaim HandleStop failed: %v", err)
		}
		if !strings.Contains(out.String(), `"continue"`) {
			t.Fatalf("expected continue decision after reclaiming abandoned Stop, got %s", out.String())
		}
		<-orphanDone
		if store.ProcessGroupAlive(orphanVPID) {
			t.Fatalf("orphaned Stop verify group %d survived abandoned row reclamation!", orphanVPID)
		}
		raw, _ := os.ReadFile(counterFile)
		if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) != 1 {
			t.Fatalf("expected reclaimed verify_cmd to run ONCE, got %d", len(lines))
		}
	})

	// 3. Separate DB/storage errors from auth failures across all three hooks.
	t.Run("storage_errors_propagated_separately_from_auth_rejections", func(t *testing.T) {
		clearHookEnv(t)
		cwd := t.TempDir()
		stateDir := filepath.Join(t.TempDir(), "state")
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(stateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		corruptDB := filepath.Join(stateDir, "corrupt.db")
		if err := os.WriteFile(corruptDB, []byte("not-a-valid-sqlite-header-payload"), 0o600); err != nil {
			t.Fatal(err)
		}
		setHookEnv(t, "g-any", 1, 1, "tok-any", corruptDB)

		cases := []struct {
			name    string
			payload string
		}{
			{"session-start", fmt.Sprintf(`{"conversationId":"c1","cwd":%q}`, cwd)},
			{"post-tool-use", fmt.Sprintf(`{"toolCall":{"id":"t1","name":"run_command"},"stepIdx":1,"result":"%s","cwd":%q}`, strings.Repeat("A", 128), cwd)},
			{"stop", fmt.Sprintf(`{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)},
		}
		for _, tc := range cases {
			var out bytes.Buffer
			if err := Dispatch(context.Background(), tc.name, strings.NewReader(tc.payload), &out); err == nil {
				t.Fatalf("hook %s swallowed corrupt DB storage error instead of propagating it!", tc.name)
			}
		}
	})
}

func TestR3Group7StopHookInternalDirSymlinkInvalidatesCachedFailure(t *testing.T) {
	clearHookEnv(t)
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

	// Exact L2_VERDICT_R3 repro: ignored out/ and data/, deliverable out/, internal dir symlink out/current -> ../data,
	// verify_cmd reads out/current/file. Two failed Stops, then data/file changes "bad" -> "yes" before Stop 3!
	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective:               "fix file behind internal directory symlink",
		Cwd:                     gitDir,
		VerifyCmd:               "grep -qx yes out/current/file",
		Deliverables:            []string{"out/"},
		MaxNoProgress:           3,
		MaxContinuationsPerWave: 5,
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

	callStop := func(execNum int) StopOutput {
		t.Helper()
		payload := fmt.Sprintf(`{"executionNum":%d,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, execNum, gitDir)
		var out bytes.Buffer
		if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
			t.Fatalf("Stop %d: %v", execNum, err)
		}
		var res StopOutput
		if err := json.Unmarshal(out.Bytes(), &res); err != nil {
			t.Fatal(err)
		}
		return res
	}

	if r := callStop(1); r.Decision != "continue" {
		t.Fatalf("stop 1 expected continue, got %+v", r)
	}
	if r := callStop(2); r.Decision != "continue" {
		t.Fatalf("stop 2 expected continue, got %+v", r)
	}

	if err := os.WriteFile(filepath.Join(gitDir, "data", "file"), []byte("yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := callStop(3); r.Decision != "" {
		t.Fatalf("stop 3 expected {} (provisional_pass, NOT blocked) after fixing data/file behind out/current, got %+v", r)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	gAfter, err := st.GetGoal(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gAfter.Status != store.StatusActive || gAfter.LastVerifyStatus != "provisional_pass" || gAfter.NoProgressStreak != 0 {
		t.Fatalf("expected active + provisional_pass + streak 0 after editing data/file behind out/current, got status=%s verify=%s streak=%d",
			gAfter.Status, gAfter.LastVerifyStatus, gAfter.NoProgressStreak)
	}
}

func TestR4Group3And5ConcurrentStopHooksPreservePerExecutionVerifySlots(t *testing.T) {
	clearHookEnv(t)
	cwd := t.TempDir()
	ready1 := filepath.Join(t.TempDir(), "r1")
	ready2 := filepath.Join(t.TempDir(), "r2")
	go1 := filepath.Join(t.TempDir(), "g1")
	go2 := filepath.Join(t.TempDir(), "g2")

	// First invocation touches r1 and waits for g1; second touches r2 and waits for g2.
	verifyCmd := fmt.Sprintf(`
		if mkdir %q 2>/dev/null; then
			while [ ! -f %q ]; do sleep 0.02; done
			exit 0
		else
			mkdir -p %q
			while [ ! -f %q ]; do sleep 0.02; done
			exit 0
		fi
	`, ready1, go1, ready2, go2)

	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Objective:        "concurrent distinct execution_num stop hooks do not clear each other",
		Cwd:              cwd,
		VerifyCmd:        verifyCmd,
		VerifyTimeoutSec: 15,
	})
	setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

	payload1 := fmt.Sprintf(`{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
	payload2 := fmt.Sprintf(`{"executionNum":2,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)

	err1Ch := make(chan error, 1)
	err2Ch := make(chan error, 1)
	go func() {
		var out bytes.Buffer
		err1Ch <- HandleStop(context.Background(), strings.NewReader(payload1), &out)
	}()
	// Wait until exec 1 has started and registered its verifier.
	for dl := time.Now().Add(4 * time.Second); time.Now().Before(dl); time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(ready1); err == nil {
			break
		}
	}
	go func() {
		var out bytes.Buffer
		err2Ch <- HandleStop(context.Background(), strings.NewReader(payload2), &out)
	}()

	// Wait until BOTH exec 1 and exec 2 have active distinct verify PGIDs recorded.
	var pgid1, pgid2 int
	for dl := time.Now().Add(4 * time.Second); time.Now().Before(dl); time.Sleep(20 * time.Millisecond) {
		st, err := store.OpenExisting(dbPath)
		if err != nil {
			continue
		}
		r1, f1, _ := st.GetStopExecution(context.Background(), g.ID, w.WaveNum, runGen, 1)
		r2, f2, _ := st.GetStopExecution(context.Background(), g.ID, w.WaveNum, runGen, 2)
		st.Close()
		if f1 && f2 && r1.VerifyPGID > 1 && r2.VerifyPGID > 1 {
			pgid1 = r1.VerifyPGID
			pgid2 = r2.VerifyPGID
			break
		}
	}
	if pgid1 <= 1 || pgid2 <= 1 || pgid1 == pgid2 {
		_ = os.WriteFile(go1, []byte("ok"), 0o600)
		_ = os.WriteFile(go2, []byte("ok"), 0o600)
		<-err1Ch
		<-err2Ch
		t.Fatalf("expected distinct live verify PGIDs for exec 1 and exec 2, got pgid1=%d pgid2=%d", pgid1, pgid2)
	}

	// Let exec 1 finish and clear its verifier while exec 2 is STILL running!
	if err := os.WriteFile(go1, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-err1Ch; err != nil {
		_ = os.WriteFile(go2, []byte("ok"), 0o600)
		<-err2Ch
		t.Fatalf("exec 1 failed: %v", err)
	}

	// Confirm exec 1 cleared ONLY its own verify slot while exec 2's live verify slot is STILL intact!
	stMid, err := store.OpenExisting(dbPath)
	if err != nil {
		_ = os.WriteFile(go2, []byte("ok"), 0o600)
		<-err2Ch
		t.Fatal(err)
	}
	r1Mid, _, _ := stMid.GetStopExecution(context.Background(), g.ID, w.WaveNum, runGen, 1)
	r2Mid, _, _ := stMid.GetStopExecution(context.Background(), g.ID, w.WaveNum, runGen, 2)
	stMid.Close()

	if r1Mid.VerifyPGID != 0 {
		t.Fatalf("expected exec 1 verify slot cleared, got %+v", r1Mid)
	}
	if r2Mid.VerifyPGID != pgid2 {
		_ = os.WriteFile(go2, []byte("ok"), 0o600)
		<-err2Ch
		t.Fatalf("REGRESSION: exec 1 cleared exec 2's live verify slot! want pgid=%d got %+v", pgid2, r2Mid)
	}

	// Now let exec 2 finish cleanly.
	if err := os.WriteFile(go2, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-err2Ch; err != nil {
		t.Fatalf("exec 2 failed: %v", err)
	}
	stEnd, err := store.OpenExisting(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer stEnd.Close()
	r2End, _, _ := stEnd.GetStopExecution(context.Background(), g.ID, w.WaveNum, runGen, 2)
	if r2End.VerifyPGID != 0 {
		t.Fatalf("expected exec 2 verify slot cleared after exit, got %+v", r2End)
	}
}

func TestR4Group5StopDeadlineEnforcedThroughCommitAndSidecarStatErrors(t *testing.T) {
	// 1. Owner MUST enforce its recorded opDeadline through commit (never stalling 6x5s behind
	//    background busy retries or committing after the deadline while duplicates give up).
	t.Run("owner_enforces_recorded_deadline_through_commit_no_late_commit", func(t *testing.T) {
		clearHookEnv(t)
		origGrace := stopOpGrace
		stopOpGrace = 1200 * time.Millisecond
		defer func() { stopOpGrace = origGrace }()

		cwd := t.TempDir()
		verifyDone := filepath.Join(t.TempDir(), "verify.done")
		dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
			Objective:               "stop deadline enforced through commit",
			Cwd:                     cwd,
			VerifyCmd:               fmt.Sprintf("touch %q; sleep 0.15; exit 1", verifyDone),
			VerifyTimeoutSec:        1, // opDeadline = now + 1s + 1.2s = ~2.2s
			MaxContinuationsPerWave: 5,
			MaxNoProgress:           3,
		})
		setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

		locker, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer locker.Close()

		payload := fmt.Sprintf(`{"executionNum":0,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
		var out bytes.Buffer
		start := time.Now()
		errCh := make(chan error, 1)
		go func() {
			errCh <- HandleStop(context.Background(), strings.NewReader(payload), &out)
		}()

		// Acquire BEGIN EXCLUSIVE as soon as verify_cmd finishes and hold it PAST opDeadline (~2.8s)!
		locked := false
		for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(5 * time.Millisecond) {
			if _, err := os.Stat(verifyDone); err == nil {
				lockConn, cErr := locker.Conn(context.Background())
				if cErr == nil {
					if _, lErr := lockConn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); lErr == nil {
						locked = true
						go func() {
							time.Sleep(2800 * time.Millisecond)
							_, _ = lockConn.ExecContext(context.Background(), "ROLLBACK")
							_ = lockConn.Close()
						}()
					} else {
						_ = lockConn.Close()
					}
				}
				break
			}
		}
		if !locked {
			t.Fatalf("failed to acquire SQLite exclusive lock during Stop commit window")
		}

		ownerErr := <-errCh
		elapsed := time.Since(start)
		if ownerErr == nil {
			t.Fatalf("expected owner HandleStop to fail when exclusive lock held past opDeadline, got nil (out=%s)", out.String())
		}
		if !errors.Is(ownerErr, context.DeadlineExceeded) && !errors.Is(ownerErr, store.ErrStopDeadlineExceeded) {
			t.Fatalf("expected deadline error from owner HandleStop, got %v", ownerErr)
		}
		// Previously background retries could stall up to 6x5s = 30s! Must return promptly around opDeadline (~2.2s).
		if elapsed > 3800*time.Millisecond {
			t.Fatalf("owner HandleStop stalled past opDeadline (elapsed=%s, expected ~2.2s)", elapsed)
		}

		// Wait for lock release and confirm NO late commit mutated stop_executions past opDeadline!
		time.Sleep(800 * time.Millisecond)
		stCheck, err := store.OpenExisting(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer stCheck.Close()
		rec, found, err := stCheck.GetStopExecution(context.Background(), g.ID, w.WaveNum, runGen, 0)
		if err != nil {
			t.Fatal(err)
		}
		if found && rec.Decision != "pending" {
			t.Fatalf("REGRESSION: owner committed decision %q AFTER recorded opDeadline!", rec.Decision)
		}
	})

	// 2. Transient contention ending BEFORE opDeadline commits cleanly and duplicate replays exact decision!
	t.Run("contention_within_deadline_commits_and_duplicate_replays", func(t *testing.T) {
		clearHookEnv(t)
		origGrace := stopOpGrace
		stopOpGrace = 2 * time.Second
		defer func() { stopOpGrace = origGrace }()

		cwd := t.TempDir()
		verifyDone := filepath.Join(t.TempDir(), "verify_ok.done")
		counterFile := filepath.Join(t.TempDir(), "count.log")
		dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
			Objective:               "transient contention within opDeadline replays cleanly",
			Cwd:                     cwd,
			VerifyCmd:               fmt.Sprintf("echo run >> %q; touch %q; sleep 0.15; exit 1", counterFile, verifyDone),
			VerifyTimeoutSec:        1, // opDeadline = now + 3s
			MaxContinuationsPerWave: 5,
			MaxNoProgress:           3,
		})
		setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

		locker, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer locker.Close()

		payload := fmt.Sprintf(`{"executionNum":0,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
		var out1, out2 bytes.Buffer
		err1Ch := make(chan error, 1)
		err2Ch := make(chan error, 1)

		go func() {
			err1Ch <- HandleStop(context.Background(), strings.NewReader(payload), &out1)
		}()

		// Hold BEGIN EXCLUSIVE for 700ms right after verify_cmd finishes (well inside the 2s grace),
		// while a duplicate Stop hook arrives concurrently and waits for replay.
		for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(5 * time.Millisecond) {
			if _, err := os.Stat(verifyDone); err == nil {
				lockConn, cErr := locker.Conn(context.Background())
				if cErr == nil {
					if _, lErr := lockConn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); lErr == nil {
						go func() {
							time.Sleep(700 * time.Millisecond)
							_, _ = lockConn.ExecContext(context.Background(), "ROLLBACK")
							_ = lockConn.Close()
						}()
					} else {
						_ = lockConn.Close()
					}
				}
				break
			}
		}
		go func() {
			err2Ch <- HandleStop(context.Background(), strings.NewReader(payload), &out2)
		}()

		if err1 := <-err1Ch; err1 != nil {
			t.Fatalf("owner HandleStop failed despite contention ending inside opDeadline: %v", err1)
		}
		if err2 := <-err2Ch; err2 != nil {
			t.Fatalf("duplicate HandleStop failed instead of replaying committed decision: %v", err2)
		}
		if out1.String() != out2.String() || !strings.Contains(out1.String(), `"continue"`) {
			t.Fatalf("expected identical replayed continue decision:\nowner=%s\ndup=%s", out1.String(), out2.String())
		}
		raw, _ := os.ReadFile(counterFile)
		if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) != 1 {
			t.Fatalf("expected verify_cmd to run ONCE, got %d", len(lines))
		}
	})

	// 3. Reservation delay does NOT restart the verification clock past the recorded opDeadline!
	t.Run("reservation_delay_does_not_restart_verification_clock", func(t *testing.T) {
		clearHookEnv(t)
		origGrace := stopOpGrace
		stopOpGrace = 1200 * time.Millisecond
		defer func() { stopOpGrace = origGrace }()

		cwd := t.TempDir()
		dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
			Objective:               "no verification clock restart after reservation",
			Cwd:                     cwd,
			VerifyCmd:               "sleep 10",
			VerifyTimeoutSec:        1, // recorded opDeadline = start + 2.2s, verifyDeadline = start + 1s
			MaxContinuationsPerWave: 5,
			MaxNoProgress:           3,
		})
		setHookEnv(t, g.ID, w.WaveNum, runGen, runToken, dbPath)

		// Hold BEGIN EXCLUSIVE for 600ms across ReserveStopExecution so reservation consumes 0.6s of the 1s verify budget!
		locker, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
		if err != nil {
			t.Fatal(err)
		}
		defer locker.Close()
		lockConn, err := locker.Conn(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := lockConn.ExecContext(context.Background(), "BEGIN IMMEDIATE"); err != nil {
			t.Fatal(err)
		}
		go func() {
			time.Sleep(600 * time.Millisecond)
			_, _ = lockConn.ExecContext(context.Background(), "ROLLBACK")
			_ = lockConn.Close()
		}()

		payload := fmt.Sprintf(`{"executionNum":0,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)
		var out bytes.Buffer
		start := time.Now()
		if err := HandleStop(context.Background(), strings.NewReader(payload), &out); err != nil {
			t.Fatalf("HandleStop failed: %v", err)
		}
		elapsed := time.Since(start)
		// If verification clock had restarted after the 600ms reservation delay, verify_cmd would have run
		// until ~1.6s+ instead of timing out at ~1.0s!
		if elapsed > 1450*time.Millisecond {
			t.Fatalf("verification clock appears to have restarted after reservation delay (elapsed=%s, expected ~1.0s)", elapsed)
		}
		if !strings.Contains(out.String(), `"continue"`) {
			t.Fatalf("expected continue output on timed-out verify_cmd, got %s", out.String())
		}
	})

	// 4. Sidecar stat I/O errors (e.g., ENAMETOOLONG on dbPath+"-wal") MUST propagate as errors across
	//    ALL THREE hooks (session-start, post-tool-use, stop) rather than silently becoming auth rejections!
	t.Run("sidecar_stat_io_errors_propagate_across_all_hooks", func(t *testing.T) {
		clearHookEnv(t)
		cwd := t.TempDir()
		longDir := filepath.Join(t.TempDir(), "longdir")
		if err := os.MkdirAll(longDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(longDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// 253-byte filename is valid (<= NAME_MAX=255), while filename+"-wal" (257 bytes) triggers ENAMETOOLONG.
		longDB := filepath.Join(longDir, strings.Repeat("a", 253))
		if err := os.WriteFile(longDB, []byte{}, 0o600); err != nil {
			t.Fatal(err)
		}
		setHookEnv(t, "g-any", 1, 1, "tok-any", longDB)

		cases := []struct {
			name    string
			payload string
		}{
			{"session-start", fmt.Sprintf(`{"conversationId":"c1","cwd":%q}`, cwd)},
			{"post-tool-use", fmt.Sprintf(`{"toolCall":{"id":"t1","name":"run_command"},"stepIdx":1,"result":"%s","cwd":%q}`, strings.Repeat("A", 128), cwd)},
			{"stop", fmt.Sprintf(`{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":%q}`, cwd)},
		}
		for _, tc := range cases {
			var out bytes.Buffer
			err := Dispatch(context.Background(), tc.name, strings.NewReader(tc.payload), &out)
			if err == nil {
				t.Fatalf("hook %s silently swallowed sidecar ENAMETOOLONG stat error as auth rejection (out=%s)!", tc.name, out.String())
			}
			if !errors.Is(err, store.ErrStorageIO) || !errors.Is(err, syscall.ENAMETOOLONG) {
				t.Fatalf("hook %s expected ErrStorageIO wrapping ENAMETOOLONG, got %v", tc.name, err)
			}
		}
	})
}
