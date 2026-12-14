package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"agy-persist/internal/store"
)

func failingVerifyCmd() string {
	if runtime.GOOS == "windows" {
		return "echo broken 1>&2 && exit /b 1"
	}
	return "echo broken >&2; exit 1"
}

func clearHookEnv(t *testing.T) {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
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
	if runtime.GOOS != "windows" {
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("expected tool-logs dir perm 0700, got %o", perm)
		}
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
		if runtime.GOOS != "windows" {
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Fatalf("expected log %s perm 0600, got %o", e.Name(), perm)
			}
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
		VerifyCmd:               failingVerifyCmd(),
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
