package supervisor

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"

	"agy-persist/internal/store"
)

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

func TestP1MissingAgyBinaryMarksFailedNeverComplete(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Even when verify_cmd is "true", a missing agy binary MUST fail and NEVER mark complete!
	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective: "fail cleanly on missing agy",
		Cwd:       cwd,
		VerifyCmd: "true",
		AgyBin:    filepath.Join(t.TempDir(), "definitely-missing-agy"),
	})
	if err != nil {
		t.Fatal(err)
	}

	finalGoal, err := New(st, nil).RunGoal(context.Background(), g.ID)
	if err == nil {
		t.Fatalf("expected error on missing agy binary")
	}
	if finalGoal == nil || finalGoal.Status != store.StatusFailed {
		t.Fatalf("expected failed status (never complete!), got %+v", finalGoal)
	}
	waves, _ := st.ListWaves(g.ID)
	if len(waves) != 1 || waves[0].Status != store.WaveFailed || waves[0].HandoffReason != "launch_failed" {
		t.Fatalf("expected wave 1 failed with launch_failed, got %+v", waves)
	}
}

func TestP1ParseStreamOversizedLineOver16MiBNoStallAndPartialUsagePreserved(t *testing.T) {
	// P1 #8: >16 MiB single NDJSON line must drain cleanly without stalling or aborting the stream!
	// P2 #1: Partial/zero result.usage must NOT erase non-zero streamed step_update totals!
	var buf bytes.Buffer
	buf.WriteString(`{"event":"init","conversation_id":"conv-big","init":{"model":"gemini-4-neon","cwd":"."}}` + "\n")
	buf.WriteString(`{"event":"step_update","step_update":{"conversation_id":"conv-big","step_index":1,"state":"DONE","step_type":"agent_response","duration_seconds":2.0,"usage":{"input_tokens":24637,"output_tokens":462,"thinking_tokens":100,"cache_read_tokens":69185,"total_tokens":25099}}}` + "\n")
	// 18 MiB single line without internal newlines!
	buf.WriteString(`{"event":"step_update","step_update":{"step_index":2,"text_delta":"`)
	buf.Write(bytes.Repeat([]byte("X"), 18*1024*1024))
	buf.WriteString(`"}}` + "\n")
	// Subsequent partial result event (only output_tokens=10, rest 0) MUST NOT overwrite streamed totals!
	buf.WriteString(`{"event":"result","result":{"conversation_id":"conv-big","status":"SUCCESS","response":"done","num_turns":2,"finished_reason":"NO_TOOL_CALL","usage":{"output_tokens":10}}}` + "\n")

	sum, err := ParseStream(&buf, nil)
	if err != nil {
		t.Fatalf("ParseStream failed on >16 MiB line: %v", err)
	}
	if sum.OversizedLines != 1 {
		t.Fatalf("expected 1 oversized drained line, got %d", sum.OversizedLines)
	}
	if !sum.SawResult || sum.Status != "SUCCESS" {
		t.Fatalf("expected final result event parsed after oversized line, got %+v", sum)
	}
	if sum.Usage.InputTokens != 24637 || sum.Usage.CacheReadTokens != 69185 || sum.Usage.OutputTokens != 462 || sum.Usage.ThinkingTokens != 100 || sum.Usage.TotalTokens != 25099 {
		t.Fatalf("partial result erased streamed usage: %+v", sum.Usage)
	}
}

func TestP2IsQuotaErrorPrecision(t *testing.T) {
	positive := []struct {
		name string
		sum  StreamSummary
		err  string
	}{
		{"http429", StreamSummary{Error: "HTTP 429 RESOURCE_EXHAUSTED: quota exceeded"}, ""},
		{"status429", StreamSummary{Error: "upstream returned status 429"}, ""},
		{"http_slash_429", StreamSummary{}, "HTTP/2 429 Too Many Requests"},
		{"rate_limit", StreamSummary{Error: "API rate limit exceeded"}, ""},
		{"usage_limit", StreamSummary{Error: "usage limit reached"}, ""},
		{"structured_reason", StreamSummary{FinishedReason: "RESOURCE_EXHAUSTED"}, ""},
	}
	for _, tc := range positive {
		if !IsQuotaError(tc.sum, tc.err) {
			t.Fatalf("expected IsQuotaError=true for %s", tc.name)
		}
	}

	negative := []struct {
		name string
		sum  StreamSummary
		err  string
	}{
		{"arbitrary_14290", StreamSummary{Error: "process failed with exit 14290"}, "port 14290 in use"},
		{"disk_quota_exceeded", StreamSummary{Error: "write /tmp/a: disk quota exceeded"}, ""},
		{"fs_edquot", StreamSummary{}, "EDQUOT: filesystem quota exceeded"},
		{"line_429_syntax", StreamSummary{Error: "main.go:429: syntax error"}, ""},
		{"success_guard", StreamSummary{SawResult: true, Status: "SUCCESS"}, "HTTP 429 in warning log"},
	}
	for _, tc := range negative {
		if IsQuotaError(tc.sum, tc.err) {
			t.Fatalf("expected IsQuotaError=false for %s", tc.name)
		}
	}
}

func TestR4Group7IsQuotaErrorRejectsConfigParseFalsePositives(t *testing.T) {
	// Exact L2_VERDICT_R4 repros and related config/validation/negation non-provider messages MUST return false!
	for _, msg := range []string{
		"config parse error: quota field exceeded maximum length",
		"config parse failed: rate limit must not be exceeded",
		"quota field exceeded maximum length",
		"rate limit must not be exceeded",
		"validation error: rate limit should not be exceeded",
		"rate limit for field was not exceeded",
		"You have not exceeded your rate limit",
		"YAML parse error: rate_limit property exceeded max value",
		"schema validation failed: quota exceeded allowed bytes",
		"config error: usage limit cannot be exceeded during startup",
		"failed to parse rate limit configuration",
		"disk quota exceeded",
		"EDQUOT",
	} {
		if IsQuotaError(StreamSummary{Status: "ERROR", Error: msg}, "") {
			t.Fatalf("expected IsQuotaError=false for non-provider config/validation error %q", msg)
		}
	}

	// Genuine possessive & provider exhaustion messages MUST still return true!
	for _, msg := range []string{
		"You have exceeded your rate limit",
		"You exceeded your current quota, please check your plan and billing details",
		"exceeded your quota",
		"rate limit for model gemini-4-neon exceeded",
		"rate limit has been exceeded",
		"quota for this project was exhausted",
		"You have reached your daily usage limit",
		"Your account hit its API rate limit",
		"Rate limit reached for gpt-4 in organization org-123 on tokens per min",
		"Quota exceeded for quota metric 'Generate Content API requests per minute'",
		"Requests are being throttled due to rate limit",
		"Please do not retry immediately; your quota has been exceeded",
		"HTTP 429 Too Many Requests",
		"RESOURCE_EXHAUSTED",
	} {
		if !IsQuotaError(StreamSummary{Status: "ERROR", Error: msg}, "") {
			t.Fatalf("expected IsQuotaError=true for genuine provider exhaustion error %q", msg)
		}
	}
}
