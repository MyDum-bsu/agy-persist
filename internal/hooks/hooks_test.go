package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"agy-persistent/internal/safety"
	"agy-persistent/internal/store"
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
	t.Setenv(LegacyEnvGoalID, "")
	t.Setenv(EnvDBPath, "")
	t.Setenv(EnvWave, "")
	t.Setenv(EnvGen, "")
	t.Setenv(EnvToken, "")
	t.Setenv("AGY_PERSIST_DB", "")
	t.Setenv("AGY_PERSISTENT_SPILL_RAW", "")
	t.Setenv("AGY_PERSIST_SPILL_RAW", "")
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

	// Attacker plants a real SQLite ledger AND a forged .agy-persistent/active.json inside cwd.
	dbPath, g, w, runGen, runToken := setupAuthenticatedWave(t, store.CreateGoalParams{
		Name:      "attacker-goal",
		Objective: "malicious verify command",
		Cwd:       cwd,
		VerifyCmd: fmt.Sprintf("touch %q", pwnFile),
		MaskBytes: 16,
	})

	forgedDir := filepath.Join(cwd, ".agy-persistent")
	if err := os.MkdirAll(forgedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	forgedPtr := fmt.Sprintf(`{"goal_id":%q,"db_path":%q,"wave_num":%d,"state_dir":%q}`, g.ID, dbPath, w.WaveNum, filepath.Dir(dbPath))
	if err := os.WriteFile(filepath.Join(forgedDir, "active.json"), []byte(forgedPtr), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. With env unset, ALL 3 hooks MUST ignore forged .agy-persistent/active.json and NEVER execute verify_cmd.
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
		t.Fatalf("SECURITY BREACH: untrusted .agy-persistent/active.json executed verify_cmd!")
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
		MaskBytes: 4096, // The first 20 and last 35 lines plus path actually fit.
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

	// Large output (>4096 bytes, 120 lines) with colliding sanitized IDs ("toolu/01:abc" vs "toolu:01/abc").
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
	if !strings.Contains(masked2, "run2-line-001:") || !strings.Contains(masked2, "[agy-persistent masked; full log: ") {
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
	wantSaved := int64(len(fullResult1) + len(fullResult2) - len(masked1) - len(masked2))
	if len(masked1) > g.MaskBytes || len(masked2) > g.MaskBytes || gAfter.MaskedToolOutputs != 2 || gAfter.MaskedBytesSaved != wantSaved {
		t.Fatalf("expected 2 masks saving %d bytes, got outputs=%d bytes=%d", wantSaved, gAfter.MaskedToolOutputs, gAfter.MaskedBytesSaved)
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

const chatID = "chat-hooks-test"

type armedChat struct {
	st    *store.Store
	g     *store.Goal
	state string
}

func newArmedChat(t *testing.T, p store.CreateGoalParams) *armedChat {
	t.Helper()
	clearHookEnv(t)
	state, err := store.ResolveStateDir()
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(state, "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if p.Cwd == "" {
		p.Cwd = t.TempDir()
	}
	if p.Objective == "" {
		p.Objective = "finish the task"
	}
	if p.VerifyCmd == "" && len(p.VerifyCmds)+len(p.Deliverables) == 0 {
		p.Deliverables = []string{"artifact.txt"}
	}
	g, err := st.ArmGoal(t.Context(), state, p, chatID)
	if err != nil {
		t.Fatal(err)
	}
	return &armedChat{st, g, state}
}

func (a *armedChat) rearm(t *testing.T) {
	t.Helper()
	if _, err := a.st.DisarmGoal(t.Context(), a.state, a.g.ID, chatID); err != nil {
		t.Fatal(err)
	}
	g, err := a.st.RearmGoal(t.Context(), a.state, a.g.ID, chatID, store.ResumeOverrides{})
	if err != nil || g.RunGen != a.g.RunGen+1 || g.ArmedBindingID == a.g.ArmedBindingID {
		t.Fatalf("failed to rearm with fresh identity: %v", err)
	}
	a.g = g
}

func (a *armedChat) current(t *testing.T) *store.Goal {
	t.Helper()
	g, err := a.st.GetGoal(a.g.ID)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func (a *armedChat) input(n int) StopInput {
	return StopInput{Cwd: a.g.Cwd, ConversationID: chatID, ExecutionNum: n, FullyIdle: true, TerminationReason: "NO_TOOL_CALL"}
}

func payload(t *testing.T, in any) *bytes.Reader {
	t.Helper()
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(b)
}

func callStop(t *testing.T, in StopInput) StopOutput {
	t.Helper()
	var buf bytes.Buffer
	if err := HandleStop(t.Context(), payload(t, in), &buf); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	var out StopOutput
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil || (out.Decision == "" && strings.TrimSpace(buf.String()) != "{}") {
		t.Fatalf("invalid Stop output: %s (%v)", &buf, err)
	}
	return out
}

func TestLegacyWaveCannotFallThroughToArmedChat(t *testing.T) {
	a := newArmedChat(t, store.CreateGoalParams{})
	t.Setenv("AGY_PERSIST_GOAL_ID", "legacy-wave")
	if out := callStop(t, a.input(1)); out != (StopOutput{}) || !reflect.DeepEqual(a.current(t), a.g) {
		t.Fatalf("legacy wave affected the armed chat: %+v", out)
	}
}

func TestStopNonIdleNoop(t *testing.T) {
	a := newArmedChat(t, store.CreateGoalParams{})
	for i, idle := range []bool{false, true} {
		in := a.input(i + 1)
		in.FullyIdle, in.ContinuationActive = idle, idle
		out := callStop(t, in)
		if out != (StopOutput{}) || !reflect.DeepEqual(a.current(t), a.g) {
			t.Fatalf("non-idle Stop mutated goal or emitted a decision: %+v", out)
		}
	}
	if seen, err := a.st.HasStopInCurrentBinding(t.Context(), a.g.ID, a.g.RunGen, a.g.ArmedBindingID); err != nil || seen {
		t.Fatalf("non-idle Stop reserved a delivery: seen=%v err=%v", seen, err)
	}
}

func TestArmedStopCompletesOnPass(t *testing.T) {
	a := newArmedChat(t, store.CreateGoalParams{})
	if out := callStop(t, a.input(1)); out.Decision != "continue" || a.current(t).LastErrorHash == "" {
		t.Fatalf("missing deliverable did not fail: %+v", out)
	}
	if err := os.WriteFile(filepath.Join(a.g.Cwd, "artifact.txt"), []byte("ready"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := callStop(t, a.input(2))
	g := a.current(t)
	wave, err := a.st.GetWave(g.ID, g.CurrentWave)
	if err != nil || out != (StopOutput{}) || g.Status != store.StatusComplete || g.CompletedAt == "" || !wave.VerifyPassed || wave.Status != store.WaveCompleted || g.LastErrorTail != "" || g.LastErrorHash != "" || g.NoProgressStreak != 0 {
		t.Fatalf("armed pass did not complete goal: status=%s wave=%+v err=%v", g.Status, wave, err)
	}
	if _, err := store.LoadArmedSession(a.state, chatID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("armed pass did not remove binding: %v", err)
	}
}

func TestArmedStopRejectsWrongModeAndBinding(t *testing.T) {
	a := newArmedChat(t, store.CreateGoalParams{})
	in := a.input(1)
	in.TerminationReason = "USER_CANCELED"
	t.Run("supervised credentials for an armed goal", func(t *testing.T) {
		setHookEnv(t, a.g.ID, a.g.CurrentWave, a.g.RunGen, a.g.RunToken, a.st.DBPath())
		if out := callStop(t, in); out != (StopOutput{}) || !reflect.DeepEqual(a.current(t), a.g) {
			t.Fatal("supervised credentials authenticated an armed goal")
		}
	})
	original, err := store.LoadArmedSession(a.state, chatID)
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*store.ArmedSession){
		"binding": func(s *store.ArmedSession) { s.BindingID = store.NewAttemptID() },
		"time":    func(s *store.ArmedSession) { s.ArmedAtUnixNS++ },
		"token":   func(s *store.ArmedSession) { s.RunToken = "not-the-run-token" },
		"gen":     func(s *store.ArmedSession) { s.RunGen++ },
	} {
		t.Run(name, func(t *testing.T) {
			other := *original
			change(&other)
			if _, err := store.SaveArmedSession(a.state, other); err != nil {
				t.Fatal(err)
			}
			out := callStop(t, in)
			after, err := store.LoadArmedSession(a.state, chatID)
			if err != nil || *after != other || out != (StopOutput{}) || !reflect.DeepEqual(a.current(t), a.g) {
				t.Fatalf("invalid binding mutated ledger or registry: %v", err)
			}
		})
	}
}

func TestArmedCancelAfterRearm(t *testing.T) {
	for _, tc := range []struct {
		name              string
		num               int
		prior, progressed bool
		transcript        string
		want              string
	}{
		{"old number wins over fresh transcript", 7, true, false, "new", store.StatusActive},
		{"old number without transcript", 7, true, false, "", store.StatusActive},
		{"old transcript wins over progress", 0, false, true, "old", store.StatusActive},
		{"ambiguous zero", 0, false, false, "", store.StatusPaused},
		{"ambiguous positive", 17, false, false, "", store.StatusPaused},
		{"missing transcript file", 17, false, false, "absent", store.StatusPaused},
		{"fresh transcript", 0, false, false, "new", store.StatusCanceled},
		{"current binding progressed", 17, false, true, "", store.StatusCanceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newArmedChat(t, store.CreateGoalParams{})
			if tc.prior && callStop(t, a.input(tc.num)).Decision != "continue" {
				t.Fatal("missing prior delivery")
			}
			a.rearm(t)
			if tc.progressed && callStop(t, a.input(1)).Decision != "continue" {
				t.Fatal("missing current delivery")
			}
			in := a.input(tc.num)
			in.FullyIdle, in.ContinuationActive, in.TerminationReason = false, true, "USER_CANCELED"
			if tc.transcript != "" {
				in.TranscriptPath = filepath.Join(t.TempDir(), "transcript")
			}
			if tc.transcript == "old" || tc.transcript == "new" {
				if err := os.WriteFile(in.TranscriptPath, []byte("entry"), 0o600); err != nil {
					t.Fatal(err)
				}
				stamp := time.Unix(0, a.g.ArmedAtUnixNS).Add(3 * time.Second)
				if tc.transcript == "old" {
					stamp = stamp.Add(-6 * time.Second)
				}
				if err := os.Chtimes(in.TranscriptPath, stamp, stamp); err != nil {
					t.Fatal(err)
				}
			}
			before := a.current(t)
			eventsBefore, err := a.st.ListEvents(a.g.ID, 0)
			if err != nil {
				t.Fatal(err)
			}
			out := callStop(t, in)
			g := a.current(t)
			if out != (StopOutput{}) || g.Status != tc.want {
				t.Fatalf("cancel: got status %s reply %+v, want %s and {}", g.Status, out, tc.want)
			}
			events, err := a.st.ListEvents(g.ID, 0)
			if err != nil {
				t.Fatal(err)
			}
			sess, err := store.LoadArmedSession(a.state, chatID)
			if tc.want == store.StatusActive {
				if !reflect.DeepEqual(g, before) || !reflect.DeepEqual(events, eventsBefore) || err != nil || a.st.ValidateArmedBinding(g, sess) != nil {
					t.Fatalf("stale cancel mutated goal, events or binding: %v", err)
				}
				return
			}
			if !errors.Is(err, store.ErrNotFound) || g.SettlementEpoch != before.SettlementEpoch+1 || len(events) != len(eventsBefore)+1 {
				t.Fatalf("cancel did not atomically revoke and disarm: %v", err)
			}
			if last := events[len(events)-1]; last.EventType != "goal_"+tc.want || tc.want == store.StatusPaused && last.Message != "ambiguous_cancel_after_rearm" {
				t.Fatalf("wrong cancel audit: %+v", last)
			}
			if tc.want == store.StatusPaused {
				next, err := a.st.RearmGoal(t.Context(), a.state, g.ID, chatID, store.ResumeOverrides{})
				if err != nil || next.Status != store.StatusActive || next.ArmedBindingID == g.ArmedBindingID || next.RunGen != g.RunGen+1 {
					t.Fatalf("safe pause was not recoverable via rearm: %v", err)
				}
			}
		})
	}
}

func TestZeroDeliveryIdentityAndFencedReplay(t *testing.T) {
	a := newArmedChat(t, store.CreateGoalParams{MaxNoProgress: 8})
	in := a.input(0)
	in.TranscriptPath = filepath.Join(t.TempDir(), "turns.json")
	if err := os.WriteFile(in.TranscriptPath, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	first := callStop(t, in)
	one := a.current(t)
	if first.Decision != "continue" || first != callStop(t, in) || !reflect.DeepEqual(one, a.current(t)) {
		t.Fatal("zero execution exact retry did not replay")
	}
	if err := os.WriteFile(in.TranscriptPath, []byte("first,second"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.st.UpdateWaveUsage(one.ID, one.CurrentWave, one.RunGen, store.TokenUsage{}, 4, 0); err != nil {
		t.Fatal(err)
	}
	if out := callStop(t, in); out.Decision != "continue" || a.current(t).SettlementEpoch != one.SettlementEpoch+1 {
		t.Fatal("changed transcript did not start a new zero delivery")
	}
	previous := in
	in.TerminationReason = "END_TURN"
	if out := callStop(t, in); out.Decision != "continue" {
		t.Fatalf("changed reason was not a new turn: %+v", out)
	}
	g := a.current(t)
	wave, err := a.st.GetWave(g.ID, g.CurrentWave)
	if err != nil || g.SettlementEpoch != one.SettlementEpoch+2 || g.FalseDoneIntercepts != 3 || wave.LastStopAttemptID == "" || wave.LastStopTurns != 4 || wave.LastStopFP != g.LastWorkspaceFP || wave.LastStopErrorHash != g.LastErrorHash {
		t.Fatalf("missing per-attempt evidence: %+v, %v", wave, err)
	}
	if out := callStop(t, previous); out != (StopOutput{}) || !reflect.DeepEqual(a.current(t), g) {
		t.Fatalf("superseded zero delivery replayed a continuation: %+v", out)
	}
}

func TestArmedTerminalErrors(t *testing.T) {
	for _, tc := range []struct{ reason, message, want string }{
		{"PROVIDER_ERROR", "403 API_KEY=privateCanary", store.StatusBlocked},
		{"NO_TOOL_CALL", "API_KEY=privateCanary", store.StatusBlocked},
		{"UNKNOWN_TERMINATION", "", store.StatusBlocked},
		{"RESOURCE_EXHAUSTED", "", store.StatusUsageLimited},
		{"ERROR", "429 Bearer privateCanary", store.StatusUsageLimited},
		{"ERROR", "Quota exceeded", store.StatusUsageLimited},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			a := newArmedChat(t, store.CreateGoalParams{})
			in := a.input(1)
			in.TerminationReason, in.Error = tc.reason, tc.message
			if out := callStop(t, in); out != (StopOutput{}) || a.current(t).Status != tc.want {
				t.Fatalf("terminal Stop returned %+v status=%s, want %s", out, a.current(t).Status, tc.want)
			}
			if _, err := store.LoadArmedSession(a.state, chatID); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("terminal Stop retained binding: %v", err)
			}
			events, err := a.st.ListEvents(a.g.ID, 1)
			if err != nil || len(events) != 1 || events[0].EventType != "goal_"+tc.want || strings.Contains(events[0].Message+events[0].DataJSON, "privateCanary") || !strings.Contains(events[0].Message, tc.reason) {
				t.Fatalf("missing or unsafe terminal evidence: %v %v", events, err)
			}
		})
	}
}

func TestStopHostEnvelopeAndLongVerification(t *testing.T) {
	entry := time.Now()
	host := entry.Add(165 * time.Second)
	g := &store.Goal{VerifyTimeoutSec: 150}
	if deadline, verifyBy := stopDeadlines(host, g); deadline != host || verifyBy != entry.Add(150*time.Second) {
		t.Fatalf("host envelope drifted: %v %v", deadline, verifyBy)
	}
	g.VerifyTimeoutSec = 10
	if deadline, _ := stopDeadlines(host, g); deadline != entry.Add(25*time.Second) {
		t.Fatalf("timeout+grace not anchored to entry: %v", deadline)
	}
	g.WallBudgetSec, g.WallSeconds = 20, 18.5
	if deadline, _ := stopDeadlines(host, g); deadline != entry.Add(1500*time.Millisecond) {
		t.Fatalf("remaining wall ignored: %v", deadline)
	}
	g.ActiveLeaseStartedAt = entry.Format(time.RFC3339Nano)
	g.ActiveLeaseDeadlineAt = entry.Add(time.Second).Format(time.RFC3339Nano)
	if deadline, _ := stopDeadlines(host, g); !deadline.Equal(entry.Add(time.Second)) {
		t.Fatalf("live wall deadline ignored: %v", deadline)
	}
	t.Run("supervised defers to outer", func(t *testing.T) {
		clearHookEnv(t)
		path, goal, w, gen, token := setupAuthenticatedWave(t, store.CreateGoalParams{Objective: "long", Cwd: t.TempDir(), VerifyTimeoutSec: 240, VerifyCmd: failingVerifyCmd()})
		setHookEnv(t, goal.ID, w.WaveNum, gen, token, path)
		if out := callStop(t, StopInput{FullyIdle: true, TerminationReason: "NO_TOOL_CALL", Cwd: goal.Cwd}); out != (StopOutput{}) {
			t.Fatalf("long verify did not defer: %+v", out)
		}
		st, err := store.OpenExisting(path)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		after, err := st.GetGoal(goal.ID)
		if err != nil || after.Status != store.StatusActive || after.SettlementEpoch != goal.SettlementEpoch || after.LastVerifyStatus != "" {
			t.Fatalf("long verify was run in hook: %v", err)
		}
		events, err := st.ListEvents(goal.ID, 1)
		if err != nil || len(events) != 1 || events[0].EventType != "stop_deferred_to_outer" {
			t.Fatalf("missing deferral event: %v %v", events, err)
		}
	})
	t.Run("legacy armed timeout fails closed", func(t *testing.T) {
		a := newArmedChat(t, store.CreateGoalParams{})
		if _, err := a.st.DB().Exec(`UPDATE goals SET verify_timeout_sec=151 WHERE id=?`, a.g.ID); err != nil {
			t.Fatal(err)
		}
		if out := callStop(t, a.input(1)); out != (StopOutput{}) || a.current(t).Status != store.StatusBlocked {
			t.Fatalf("impossible armed timeout did not block: %+v", out)
		}
		events, err := a.st.ListEvents(a.g.ID, 1)
		if err != nil || len(events) != 1 || events[0].Message != store.ErrArmedTimeout.Error() {
			t.Fatalf("missing armed timeout evidence: %v %v", events, err)
		}
	})
}

func TestStopContextBoundsPipesAndLocks(t *testing.T) {
	a := newArmedChat(t, store.CreateGoalParams{})
	for _, stage := range []string{"stdin", "reply", "armed", "gate"} {
		t.Run(stage, func(t *testing.T) {
			in := a.input(1)
			var r io.Reader = payload(t, in)
			var w io.Writer = io.Discard
			switch stage {
			case "stdin", "reply":
				pr, pw := io.Pipe()
				defer pr.Close()
				defer pw.Close()
				if stage == "stdin" {
					r = pr
				} else {
					in.FullyIdle = false
					r, w = payload(t, in), pw
				}
			case "armed":
				lock, err := store.AcquireArmedLockContext(t.Context(), a.state, chatID)
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Release()
			case "gate":
				lock, err := store.AcquireVerifyGateLockContext(t.Context(), a.state, a.g.ID)
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Release()
			}
			start := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			if err := HandleStop(ctx, r, w); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
				t.Fatalf("%s ignored deadline: %v (%v)", stage, err, time.Since(start))
			}
			if !reflect.DeepEqual(a.current(t), a.g) {
				t.Fatalf("%s timeout mutated goal", stage)
			}
		})
	}
}

func TestStopDeferralHonorsDeadlineUnderContention(t *testing.T) {
	clearHookEnv(t)
	path, g, wave, gen, token := setupAuthenticatedWave(t, store.CreateGoalParams{Objective: "defer", Cwd: t.TempDir(), VerifyTimeoutSec: 240, VerifyCmd: failingVerifyCmd()})
	setHookEnv(t, g.ID, wave.WaveNum, gen, token, path)
	st, err := store.OpenExisting(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	conn, err := st.DB().Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(t.Context(), "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	defer conn.ExecContext(t.Context(), "ROLLBACK")
	in := StopInput{FullyIdle: true, TerminationReason: "NO_TOOL_CALL", Cwd: g.Cwd}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	var buf bytes.Buffer
	err = HandleStop(ctx, payload(t, in), &buf)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second || buf.Len() != 0 {
		t.Fatalf("deferred event exceeded Stop deadline: elapsed=%s err=%v reply=%q", time.Since(start), err, &buf)
	}
}

func TestSessionStartValidatedMission(t *testing.T) {
	a := newArmedChat(t, store.CreateGoalParams{Objective: "finish API_KEY=objectiveCanary", VerifyCmds: []string{"echo commandCanary", "echo otherCanary"}})
	snap, err := a.st.NewHandoffSnapshot(a.g.ID)
	if err != nil {
		t.Fatal(err)
	}
	snap.NextAction = "exact-head-hint TOKEN=hintCanary"
	if err := store.SaveHandoffSnapshot(a.state, *snap); err != nil {
		t.Fatal(err)
	}
	for _, fresh := range []bool{true, false} {
		var buf bytes.Buffer
		if err := HandleSessionStart(t.Context(), payload(t, SessionStartInput{ConversationID: chatID, Cwd: a.g.Cwd}), &buf); err != nil {
			t.Fatal(err)
		}
		var out SessionStartOutput
		if err := json.Unmarshal(buf.Bytes(), &out); err != nil || len(out.InjectSteps) != 1 || out.InjectSteps[0].SystemMessage == nil {
			t.Fatalf("missing mission: %s %v", &buf, err)
		}
		msg := out.InjectSteps[0].SystemMessage.SystemMessage
		_, data, ok := strings.Cut(msg, "\nDATA_ONLY\n")
		if !ok || !json.Valid([]byte(data)) || !strings.Contains(data, "[REDACTED]") || strings.Contains(data, "Canary") || strings.Contains(data, a.g.RunToken) || strings.Contains(data, "exact-head-hint") != fresh {
			t.Fatalf("unsafe or stale mission (fresh=%v): %q", fresh, msg)
		}
	}
}

func TestBoundedPreviewAllCaps(t *testing.T) {
	text := safety.SanitizeText(strings.Repeat(strings.Repeat("🙂漢字", 120)+"\n", 100))
	for _, path := range []string{"", "private/" + strings.Repeat("long/", 40) + "log"} {
		for limit := 1; limit <= 6144; limit++ {
			preview := boundedPreview(text, limit, path)
			if len(preview) > limit || !utf8.ValidString(preview) || strings.ContainsRune(preview, '\ufffd') {
				t.Fatalf("invalid preview for cap %d: %d bytes", limit, len(preview))
			}
		}
	}
}

func FuzzMaskToolOutput(f *testing.F) {
	for _, n := range []int{1, 2, 5, 14, 15, 32, 128, 6144} {
		f.Add(strings.Repeat("🙂漢字\n", 600), n-1, "")
	}
	f.Fuzz(func(t *testing.T, text string, n int, path string) {
		limit := int(uint(n)%6144) + 1
		preview := maskToolOutput(text, limit, path)
		if len(preview) > limit || !utf8.ValidString(preview) {
			t.Fatalf("invalid %d-byte preview for cap %d", len(preview), limit)
		}
	})
}

func callMask(t *testing.T, cwd, result string) *string {
	t.Helper()
	in := PostToolUseInput{Cwd: cwd, ConversationID: chatID, ToolCall: ToolCall{Name: "run_command"}, Result: FlexString(result)}
	var buf bytes.Buffer
	if err := HandlePostToolUse(t.Context(), payload(t, in), &buf); err != nil {
		t.Fatalf("PostToolUse: %v", err)
	}
	var out PostToolUseOutput
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out.OverwriteResult
}

func TestPostToolUseNoSpillAndExactSavings(t *testing.T) {
	a := newArmedChat(t, store.CreateGoalParams{})
	setCap := func(limit int) {
		t.Helper()
		if _, err := a.st.DB().Exec(`UPDATE goals SET mask_bytes=? WHERE id=?`, limit, a.g.ID); err != nil {
			t.Fatal(err)
		}
	}
	for _, limit := range []int{0, -1, 5, 6} {
		setCap(limit)
		if callMask(t, a.g.Cwd, "12345") != nil {
			t.Fatal("small or disabled observation rewritten")
		}
	}
	if _, err := os.Lstat(filepath.Join(a.state, "tool-logs")); !errors.Is(err, os.ErrNotExist) || a.current(t).MaskedToolOutputs != 0 {
		t.Fatalf("unnecessary spill or telemetry: %v", err)
	}
	var saved int64
	for i, limit := range []int{1, 2, 5, 14, 15, 32, 128, 6144} {
		setCap(limit)
		body := "API_KEY=secretCanary\n" + strings.Repeat("漢字🙂", 650) + "\nlast line"
		if limit == 6144 {
			body = "API_KEY=\"" + strings.Repeat("x", (10<<20)-len("API_KEY=\"\"")) + "\""
		}
		preview := callMask(t, a.g.Cwd, body)
		if preview == nil || !utf8.ValidString(*preview) || len(*preview) > limit || strings.Contains(*preview, "secretCanary") || strings.Contains(*preview, "xxxxxxxx") {
			t.Fatalf("unsafe preview for cap %d", limit)
		}
		saved += int64(len(body) - len(*preview))
		if g := a.current(t); g.MaskedToolOutputs != i+1 || g.MaskedBytesSaved != saved {
			t.Fatalf("mask counters: outputs=%d saved=%d, want %d/%d", g.MaskedToolOutputs, g.MaskedBytesSaved, i+1, saved)
		}
	}
}

func TestPostToolUseRawOptInNeverAffectsPreview(t *testing.T) {
	for _, tc := range []struct {
		primary, legacy string
		raw             bool
	}{
		{"", "", false}, {"true", "", false}, {"1", "", true},
		{"", "1", true}, {"0", "1", false}, {"1", "0", true},
	} {
		t.Run("raw="+tc.primary+"/legacy="+tc.legacy, func(t *testing.T) {
			a := newArmedChat(t, store.CreateGoalParams{MaskBytes: 128})
			t.Setenv("AGY_PERSISTENT_SPILL_RAW", tc.primary)
			t.Setenv("AGY_PERSIST_SPILL_RAW", tc.legacy)
			body := "API_KEY=privateCanary\n" + strings.Repeat("wide line 你好🙂\n", 30) + "Authorization: Bearer privateCanary"
			preview := callMask(t, a.g.Cwd, body)
			if preview == nil || strings.Contains(*preview, "privateCanary") || len(*preview) > 128 {
				t.Fatal("secret exposed in preview")
			}
			dir := filepath.Join(a.state, "tool-logs")
			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 1 {
				t.Fatalf("missing private spill: %v", err)
			}
			data, err := os.ReadFile(filepath.Join(dir, files[0].Name()))
			want := safety.SanitizeText(body)
			if tc.raw {
				want = body
			}
			if err != nil || string(data) != want || bytes.Contains(data, []byte("privateCanary")) != tc.raw {
				t.Fatalf("wrong spill policy for %+v: %v", tc, err)
			}
		})
	}
}

func TestPostToolUseSpillFallback(t *testing.T) {
	for _, kind := range []string{"obstructed", "workspace-sibling", "quota", "other-claim"} {
		t.Run(kind, func(t *testing.T) {
			clearHookEnv(t)
			state, err := store.ResolveStateDir()
			if err != nil {
				t.Fatal(err)
			}
			parent := filepath.Join(t.TempDir(), "custom")
			if err := store.CreateMissingDirs0700(parent); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(parent, "tool-logs")
			cwd := t.TempDir()
			if kind == "obstructed" {
				if err := os.WriteFile(dir, []byte("barrier"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else if err := store.CreateMissingDirs0700(dir); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "workspace-sibling":
				cwd = dir
			case "other-claim":
				other, err := store.Open(filepath.Join(state, "other.db"))
				if err != nil {
					t.Fatal(err)
				}
				defer other.Close()
				if _, err := other.ArmGoal(t.Context(), state, store.CreateGoalParams{Objective: "other", Cwd: dir, VerifyCmd: "exit 0"}, "other-chat"); err != nil {
					t.Fatal(err)
				}
			case "quota":
				file, err := os.Create(filepath.Join(dir, "unrelated"))
				if err != nil {
					t.Fatal(err)
				}
				if err := errors.Join(file.Truncate(50<<20), file.Close()); err != nil {
					t.Fatal(err)
				}
			}
			st, err := store.Open(filepath.Join(parent, "custom.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			g, err := st.ArmGoal(t.Context(), state, store.CreateGoalParams{Objective: "mask", Cwd: cwd, VerifyCmd: "exit 0", MaskBytes: 128}, chatID)
			if err != nil {
				t.Fatal(err)
			}
			body := "API_KEY=privateCanary\n" + strings.Repeat("🙂漢字\n", 100)
			preview := callMask(t, cwd, body)
			if preview == nil || len(*preview) > g.MaskBytes || !utf8.ValidString(*preview) || !strings.Contains(*preview, "log unavailable") || strings.Contains(*preview, "privateCanary") {
				t.Fatal("spill failure did not return a sanitized bounded fallback")
			}
			after, err := st.GetGoal(g.ID)
			if err != nil || after.MaskedToolOutputs != 1 || after.MaskedBytesSaved != int64(len(body)-len(*preview)) {
				t.Fatalf("wrong fallback counters: %v", err)
			}
			if kind == "obstructed" {
				if data, err := os.ReadFile(dir); err != nil || string(data) != "barrier" {
					t.Fatal("obstruction was modified")
				}
			} else if files, err := os.ReadDir(dir); err != nil || len(files) != 0 && !(kind == "quota" && len(files) == 1 && files[0].Name() == "unrelated") {
				t.Fatalf("unexpected spill files: %v %v", files, err)
			}
		})
	}
}
