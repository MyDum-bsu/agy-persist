package supervisor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agy-persist/internal/hooks"
	"agy-persist/internal/store"
)

func writeFakeAgy(t *testing.T, scriptBody string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "fake-agy")
	full := "#!/bin/sh\nset -eu\n" + scriptBody + "\n"
	if err := os.WriteFile(bin, []byte(full), 0o755); err != nil {
		t.Fatalf("write fake agy: %v", err)
	}
	return bin
}

func TestBuildAgyArgsAndModelValidation(t *testing.T) {
	for _, bad := range []string{"gemini-4-argon", "gpt-6.2-astra", "claude-sonnet-4", "claude-sonnet-3-7", "gpt-6.2-sol"} {
		if err := ValidateModel(bad); err == nil {
			t.Fatalf("expected retired model %q to be rejected", bad)
		}
	}
	for _, good := range []string{"gemini-4-neon", "gemini-4-carbon"} {
		if err := ValidateModel(good); err != nil {
			t.Fatalf("expected model %q to be accepted, got %v", good, err)
		}
	}

	g := &store.Goal{
		Model:          "gemini-4-neon",
		Effort:         "xhigh",
		Yolo:           true,
		WaveTimeoutSec: 300,
	}
	args := BuildAgyArgs(g, "hello", "conv-99")
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"-p hello",
		"--output-format stream-json",
		"--model gemini-4-neon",
		"--effort xhigh",
		"--dangerously-skip-permissions",
		"--resume conv-99",
		"--print-timeout 5m0s",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in args %v", want, args)
		}
	}

	// Empty effort and yolo=false must omit --effort and --dangerously-skip-permissions.
	g2 := &store.Goal{Model: "gemini-4-carbon", Effort: "", Yolo: false, WaveTimeoutSec: 0}
	args2 := BuildAgyArgs(g2, "hi", "")
	joined2 := strings.Join(args2, " ")
	if strings.Contains(joined2, "--effort") || strings.Contains(joined2, "--dangerously-skip-permissions") || strings.Contains(joined2, "--resume") || strings.Contains(joined2, "--print-timeout") {
		t.Fatalf("unexpected optional flags in %v", args2)
	}
}

func TestPromptCacheStaticPrefixIdenticalAcrossWaves(t *testing.T) {
	cwd := t.TempDir()
	g := &store.Goal{
		ID:                "g-test",
		Name:              "cache-test",
		Objective:         "Build deterministic feature",
		Cwd:               cwd,
		VerifyCmd:         "go test ./...",
		Deliverables:      []string{"b.go", "a.go"},
		MaxWaves:          5,
		MaxNoProgress:     3,
		LastVerifyStatus:  "fail",
		LastVerifySummary: "FAIL: exit 1",
		LastErrorTail:     "--- FAIL: TestX",
	}

	p1 := BuildWavePrompt(g, 1, nil)
	p2 := BuildWavePrompt(g, 2, []*store.Wave{
		{WaveNum: 1, Status: store.WaveRotated, NumTurns: 4, DurationSeconds: 12.5, HandoffReason: "wave_rotation"},
	})

	sep := "\n--- CURRENT STATE / WAVE HANDOFF ---\n"
	parts1 := strings.SplitN(p1, sep, 2)
	parts2 := strings.SplitN(p2, sep, 2)
	if len(parts1) != 2 || len(parts2) != 2 {
		t.Fatalf("missing handoff separator")
	}
	if parts1[0] != parts2[0] {
		t.Fatalf("static prefix differs between wave 1 and wave 2")
	}
	if !strings.Contains(parts2[1], "--- FAIL: TestX") || !strings.Contains(parts2[1], "wave_rotation") {
		t.Fatalf("wave 2 dynamic tail missing handoff details:\n%s", parts2[1])
	}
}

func TestMultiWaveRecoveryAndExactTokenAggregation(t *testing.T) {
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "ledger.db")

	fakeAgy := writeFakeAgy(t, `
wave="${AGY_PERSIST_WAVE:-1}"
if [ "$wave" = "1" ]; then
  echo 'partial' > work.txt
  printf '%s\n' '{"event":"init","conversation_id":"conv-w1","init":{"model":"gemini-4-neon","cwd":"."}}'
  printf '%s\n' '{"event":"step_update","step_update":{"conversation_id":"conv-w1","step_index":1,"state":"DONE","step_type":"agent_response","duration_seconds":1.2,"usage":{"input_tokens":500,"output_tokens":100,"thinking_tokens":50,"cache_read_tokens":200,"total_tokens":650}}}'
  printf '%s\n' '{"event":"result","result":{"conversation_id":"conv-w1","status":"SUCCESS","response":"hit max invocations","duration_seconds":2.5,"num_turns":4,"finished_reason":"MAX_INVOCATIONS","usage":{"input_tokens":1000,"output_tokens":200,"thinking_tokens":100,"cache_read_tokens":700,"total_tokens":1300}}}'
  exit 0
fi
echo 'PASS' > work.txt
echo 'deliverable content' > result.md
printf '%s\n' '{"event":"init","conversation_id":"conv-w2","init":{"model":"gemini-4-neon","cwd":"."}}'
printf '%s\n' '{"event":"result","result":{"conversation_id":"conv-w2","status":"SUCCESS","response":"all done","duration_seconds":1.8,"num_turns":2,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":2000,"output_tokens":300,"thinking_tokens":150,"cache_read_tokens":1700,"total_tokens":2450}}}'
`)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Name:         "multi-wave",
		Objective:    "produce PASS and result.md",
		Cwd:          cwd,
		VerifyCmd:    "grep -qx PASS work.txt",
		Deliverables: []string{"result.md"},
		Model:        "gemini-4-neon",
		Effort:       "xhigh",
		AgyBin:       fakeAgy,
		MaxWaves:     5,
		Yolo:         true,
	})
	if err != nil {
		t.Fatal(err)
	}

	sup := New(st, nil)
	finalGoal, err := sup.RunGoal(context.Background(), g.ID)
	if err != nil {
		t.Fatalf("RunGoal: %v", err)
	}
	if finalGoal.Status != store.StatusComplete {
		t.Fatalf("expected status complete, got %s", finalGoal.Status)
	}
	if finalGoal.CurrentWave != 2 {
		t.Fatalf("expected 2 waves, got %d", finalGoal.CurrentWave)
	}
	// Exact token aggregation across Wave 1 + Wave 2:
	if finalGoal.InputTokens != 3000 || finalGoal.OutputTokens != 500 || finalGoal.ThinkingTokens != 250 || finalGoal.CacheReadTokens != 2400 || finalGoal.TotalTokens != 3750 {
		t.Fatalf("unexpected token aggregation: %+v", finalGoal)
	}
	if finalGoal.CacheHitPct < 79.9 || finalGoal.CacheHitPct > 80.1 {
		t.Fatalf("expected 80%% cache hit pct, got %.2f", finalGoal.CacheHitPct)
	}
	waves, err := st.ListWaves(g.ID)
	if err != nil || len(waves) != 2 {
		t.Fatalf("expected 2 waves, got %d (err=%v)", len(waves), err)
	}
	if waves[0].HandoffReason != "MAX_INVOCATIONS" || waves[0].ConversationID != "conv-w1" {
		t.Fatalf("unexpected wave 1 metadata: %+v", waves[0])
	}
	if !waves[1].VerifyPassed || waves[1].ConversationID != "conv-w2" {
		t.Fatalf("unexpected wave 2 metadata: %+v", waves[1])
	}
	// Active pointer must be cleaned up on terminal completion.
	if _, err := os.Stat(hooks.ActivePointerPath(cwd)); !os.IsNotExist(err) {
		t.Fatalf("expected active.json to be cleaned up")
	}
}

func TestFailClosedOuterVerificationWithoutStopHook(t *testing.T) {
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "ledger.db")

	// Fake agy never runs any Stop hook; Wave 1 falsely claims SUCCESS while leaving failing code.
	// Outer supervisor must fail-closed, NOT mark complete, and launch Wave 2 which succeeds.
	fakeAgy := writeFakeAgy(t, `
wave="${AGY_PERSIST_WAVE:-1}"
if [ "$wave" = "1" ]; then
  echo 'broken' > status.txt
  printf '%s\n' '{"event":"result","result":{"conversation_id":"c1","status":"SUCCESS","response":"I am done!","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":100,"output_tokens":20,"total_tokens":120}}}'
  exit 0
fi
echo 'ok' > status.txt
printf '%s\n' '{"event":"result","result":{"conversation_id":"c2","status":"SUCCESS","response":"Actually fixed now","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":150,"output_tokens":30,"total_tokens":180}}}'
`)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective: "make status.txt ok",
		Cwd:       cwd,
		VerifyCmd: "grep -qx ok status.txt",
		AgyBin:    fakeAgy,
		MaxWaves:  4,
	})
	if err != nil {
		t.Fatal(err)
	}

	sup := New(st, nil)
	finalGoal, err := sup.RunGoal(context.Background(), g.ID)
	if err != nil {
		t.Fatalf("RunGoal: %v", err)
	}
	if finalGoal.Status != store.StatusComplete || finalGoal.CurrentWave != 2 {
		t.Fatalf("expected fail-closed wave 2 completion, got status=%s wave=%d", finalGoal.Status, finalGoal.CurrentWave)
	}
	if finalGoal.TotalTokens != 300 {
		t.Fatalf("expected 300 total tokens, got %d", finalGoal.TotalTokens)
	}
}

func TestUsageLimitedBackoffZeroTokensAndRecovery(t *testing.T) {
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "ledger.db")

	// Wave 1 returns HTTP 429 RESOURCE_EXHAUSTED with 0 tokens; Wave 2 succeeds.
	fakeAgy := writeFakeAgy(t, `
wave="${AGY_PERSIST_WAVE:-1}"
if [ "$wave" = "1" ]; then
  printf '%s\n' '{"event":"result","result":{"conversation_id":"c-429","status":"ERROR","error":"HTTP 429 RESOURCE_EXHAUSTED: quota exceeded","num_turns":0,"usage":{"input_tokens":0,"output_tokens":0,"total_tokens":0}}}'
  exit 1
fi
echo 'ready' > done.txt
printf '%s\n' '{"event":"result","result":{"conversation_id":"c-ok","status":"SUCCESS","response":"completed","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":400,"output_tokens":50,"cache_read_tokens":300,"total_tokens":450}}}'
`)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective:      "survive 429",
		Cwd:            cwd,
		VerifyCmd:      "test -s done.txt",
		Deliverables:   []string{"done.txt"},
		AgyBin:         fakeAgy,
		MaxWaves:       3,
		QuotaBackoffMS: 50, // tiny 50ms backoff for fast test
		MaxQuotaWaits:  3,
	})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	sup := New(st, nil)
	finalGoal, err := sup.RunGoal(context.Background(), g.ID)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("RunGoal: %v", err)
	}
	if finalGoal.Status != store.StatusComplete {
		t.Fatalf("expected complete after quota recovery, got %s", finalGoal.Status)
	}
	if finalGoal.QuotaWaits != 1 {
		t.Fatalf("expected 1 quota wait, got %d", finalGoal.QuotaWaits)
	}
	if elapsed < 45*time.Millisecond {
		t.Fatalf("expected at least 50ms backoff sleep, elapsed=%s", elapsed)
	}
	waves, _ := st.ListWaves(g.ID)
	if len(waves) != 2 || waves[0].Status != store.WaveUsageLimited || waves[0].TotalTokens != 0 {
		t.Fatalf("expected wave 1 usage_limited with 0 tokens, got %+v", waves)
	}
	if waves[1].Status != store.WaveCompleted || !waves[1].VerifyPassed {
		t.Fatalf("expected wave 2 completed & verified, got %+v", waves[1])
	}
}

func TestSIGKILLInterruptedWaveAndResumeRecovery(t *testing.T) {
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "ledger.db")

	fakeAgy := writeFakeAgy(t, `
wave="${AGY_PERSIST_WAVE:-1}"
echo "wave-$wave" > artifact.txt
printf '%s\n' '{"event":"result","result":{"conversation_id":"conv-resumed","status":"SUCCESS","response":"recovered","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":500,"output_tokens":100,"cache_read_tokens":400,"total_tokens":600}}}'
`)

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Simulate state left on disk after a SIGKILL mid-Wave 1:
	// - goal status = active
	// - wave 1 status = active (orphaned!) with partial token usage
	// - stale .agy-persist/active.json still present in cwd
	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective:    "recover after SIGKILL",
		Cwd:          cwd,
		VerifyCmd:    "grep -qx wave-2 artifact.txt",
		Deliverables: []string{"artifact.txt"},
		AgyBin:       fakeAgy,
		MaxWaves:     4,
	})
	if err != nil {
		t.Fatal(err)
	}
	w1, err := st.StartWave(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.SetWavePID(g.ID, w1.WaveNum, 999999)
	_ = st.UpdateWaveUsage(g.ID, w1.WaveNum, store.TokenUsage{
		InputTokens:  200,
		OutputTokens: 40,
		TotalTokens:  240,
	}, 1, 1.0)
	_ = hooks.WriteActivePointer(cwd, hooks.ActivePointer{
		GoalID:   g.ID,
		DBPath:   dbPath,
		WaveNum:  1,
		StateDir: filepath.Dir(dbPath),
		PID:      999999,
	})

	// Resume detects orphaned wave 1 -> closes as interrupted -> launches wave 2 -> completes!
	resumed, recovered, err := st.PrepareResume(g.ID, store.ResumeOverrides{})
	if err != nil {
		t.Fatalf("PrepareResume: %v", err)
	}
	if recovered != 1 || resumed.Status != store.StatusActive {
		t.Fatalf("expected 1 recovered wave & active status, got recovered=%d status=%s", recovered, resumed.Status)
	}

	sup := New(st, nil)
	finalGoal, err := sup.RunGoal(context.Background(), g.ID)
	if err != nil {
		t.Fatalf("RunGoal after resume: %v", err)
	}
	if finalGoal.Status != store.StatusComplete {
		t.Fatalf("expected complete after resume, got %s", finalGoal.Status)
	}
	if finalGoal.TotalTokens != 840 {
		t.Fatalf("expected preserved wave 1 (240) + wave 2 (600) = 840 tokens, got %d", finalGoal.TotalTokens)
	}
	waves, _ := st.ListWaves(g.ID)
	if len(waves) != 2 || waves[0].Status != store.WaveInterrupted || waves[1].Status != store.WaveCompleted {
		t.Fatalf("unexpected waves after recovery: %+v", waves)
	}
}

func TestSignalPauseCleansUpProcessAndActivePointer(t *testing.T) {
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "ledger.db")

	readyFile := filepath.Join(cwd, "started.flag")
	fakeAgy := writeFakeAgy(t, fmt.Sprintf(`
touch %q
sleep 30
`, readyFile))

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective: "pause cleanly",
		Cwd:       cwd,
		VerifyCmd: "false",
		AgyBin:    fakeAgy,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(readyFile); err == nil {
				cancel()
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
	}()

	sup := New(st, nil)
	finalGoal, err := sup.RunGoal(ctx, g.ID)
	if err != nil {
		t.Fatalf("RunGoal: %v", err)
	}
	if finalGoal.Status != store.StatusPaused {
		t.Fatalf("expected paused after cancel, got %s", finalGoal.Status)
	}
	if _, err := os.Stat(hooks.ActivePointerPath(cwd)); !os.IsNotExist(err) {
		t.Fatalf("expected active.json removed on pause")
	}
}
