package supervisor

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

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

func TestSupervisorLiveProgressAndSanitization(t *testing.T) {
	// 1. Direct SanitizeTerminalText strips CSI, OSC 7501/0, DCS/APC, C0 (\x00-\x1f), DEL (\x7f), and C1 (\x80-\x9f).
	dirty := "hello \x1b[31mRED\x1b[0m \x1b]7501;state=error:app=evil\x1b\\ \x1b]0;title\x07\x00\x07\x7f\u009b31mC1\u009d0;pwn\u009c\u009fapc\u009c" + string([]byte{0x80, 0x85, 0x99}) + " world\nnext\tline"
	clean := SanitizeTerminalText(dirty)
	if clean != "hello RED C1 world next line" {
		t.Fatalf("unexpected sanitized output: %q", clean)
	}
	if unterminated := SanitizeTerminalText("ok \x1b]7501;state=error"); unterminated != "ok" {
		t.Fatalf("expected unterminated OSC to be stripped cleanly, got %q", unterminated)
	}
	if unterminatedC1 := SanitizeTerminalText("ok " + string([]byte{0x9f}) + "hidden"); unterminatedC1 != "ok" {
		t.Fatalf("expected unterminated 8-bit APC to be stripped cleanly, got %q", unterminatedC1)
	}
	for _, b := range []byte(clean) {
		if b < 0x20 || b == 0x7f || (b >= 0x80 && b <= 0x9f) {
			t.Fatalf("control byte 0x%02x survived sanitization in %q", b, clean)
		}
	}

	// 2. Real-time streaming observer fires BEFORE EOF on an active io.Pipe and strips ANSI/OSC injection!
	pr, pw := io.Pipe()
	var (
		mu       sync.Mutex
		emitted  []string
		firstHit = make(chan struct{}, 1)
	)
	obs := newWaveProgressObserver(1, func(line string) {
		mu.Lock()
		emitted = append(emitted, line)
		mu.Unlock()
		select {
		case firstHit <- struct{}{}:
		default:
		}
	})

	done := make(chan error, 1)
	go func() {
		_, err := ParseStreamWithObserver(pr, nil, obs.Observe)
		done <- err
	}()

	// Emit step 14 with injected ANSI/OSC in step_type -> MUST fire immediately before pipe closes!
	step14 := `{"event":"step_update","step_update":{"step_index":14,"state":"DONE","step_type":"run_command\u001b[31m\u001b]7501;state=error\u001b\\","duration_seconds":2.1,"usage":{"input_tokens":1200,"cache_read_tokens":45000,"output_tokens":2000,"total_tokens":48200}}}` + "\n"
	if _, err := io.WriteString(pw, step14); err != nil {
		t.Fatal(err)
	}
	select {
	case <-firstHit:
	case <-time.After(2 * time.Second):
		t.Fatalf("observer did not fire in real time before stream EOF")
	}

	// Emit step 15 with malicious ANSI/OSC + >120 char text_delta across two chunks!
	longClean := strings.Repeat("A", 140)
	step15a := fmt.Sprintf(`{"event":"step_update","step_update":{"step_index":15,"state":"RUNNING","step_type":"assistant","text_delta":"\u001b]7501;state=error\u001b\\\u001b[31mFixed bug: %s"}}`, longClean[:70]) + "\n"
	step15b := fmt.Sprintf(`{"event":"step_update","step_update":{"step_index":15,"state":"DONE","step_type":"assistant","duration_seconds":0.8,"text_delta":"%s\u0000\u007f\u009b2J"}}`, longClean[70:]) + "\n"
	resultLine := `{"event":"result","result":{"conversation_id":"conv-live","status":"SUCCESS","num_turns":2,"finished_reason":"NO_TOOL_CALL"}}` + "\n"
	_, _ = io.WriteString(pw, step15a+step15b+resultLine)
	_ = pw.Close()

	if err := <-done; err != nil {
		t.Fatalf("ParseStreamWithObserver error: %v", err)
	}

	mu.Lock()
	joined := strings.Join(emitted, "\n")
	linesCopy := append([]string(nil), emitted...)
	mu.Unlock()

	if !strings.Contains(joined, "[W1 · step 14 · 97.4% cache · 48.2k tok] ● run_command (2.1s)") {
		t.Fatalf("expected formatted step 14 progress line, got:\n%s", joined)
	}
	if strings.Contains(joined, "\x1b") || strings.Contains(joined, "7501") || strings.Contains(joined, "\x00") || strings.Contains(joined, "\x7f") {
		t.Fatalf("SECURITY BREACH: raw escape/control bytes leaked into progress output:\n%q", joined)
	}
	foundSnippet := false
	for _, l := range linesCopy {
		if strings.HasPrefix(l, "[W1 · step 15] › ") {
			foundSnippet = true
			snippetBody := strings.TrimPrefix(l, "[W1 · step 15] › ")
			if len([]rune(snippetBody)) > maxSnippetRunes {
				t.Fatalf("assistant snippet exceeded 120 chars (%d): %q", len([]rune(snippetBody)), snippetBody)
			}
			if !strings.HasSuffix(snippetBody, "...") || !strings.HasPrefix(snippetBody, "Fixed bug:") {
				t.Fatalf("unexpected truncated snippet: %q", snippetBody)
			}
		}
	}
	if !foundSnippet {
		t.Fatalf("expected truncated sanitized assistant snippet for step 15, got:\n%s", joined)
	}

	// 3. Verify OSC 7501 helper emits ONLY when EnableOSC=true and respects state mapping.
	var oscBuf bytes.Buffer
	supOSC := &Supervisor{Logger: &oscBuf, EnableOSC: true}
	supOSC.emitOSC7501("working", "wave-1")
	supOSC.emitOSC7501(osc7501StateForGoal(&store.Goal{Status: store.StatusComplete}, nil), "")
	supOSC.emitOSC7501(osc7501StateForGoal(&store.Goal{Status: store.StatusBlocked}, nil), "")
	supOSC.emitOSC7501(osc7501StateForGoal(&store.Goal{Status: store.StatusFailed}, nil), "")
	oscStr := oscBuf.String()
	for _, want := range []string{
		"\x1b]7501;state=working:app=agy-persist:phase=wave-1\x1b\\",
		"\x1b]7501;state=done:app=agy-persist\x1b\\",
		"\x1b]7501;state=blocked:app=agy-persist\x1b\\",
		"\x1b]7501;state=error:app=agy-persist\x1b\\",
	} {
		if !strings.Contains(oscStr, want) {
			t.Fatalf("missing OSC 7501 sequence %q in %q", want, oscStr)
		}
	}

	// Non-TTY / EnableOSC=false MUST emit zero OSC 7501 sequences.
	var nonTTYBuf bytes.Buffer
	if IsTerminal(&nonTTYBuf) {
		t.Fatalf("bytes.Buffer must not be detected as TTY")
	}
	supNoOSC := &Supervisor{Logger: &nonTTYBuf, EnableOSC: false}
	supNoOSC.emitOSC7501("working", "wave-1")
	if nonTTYBuf.Len() != 0 {
		t.Fatalf("expected zero OSC output when EnableOSC=false, got %q", nonTTYBuf.String())
	}
}
