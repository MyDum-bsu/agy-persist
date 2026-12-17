package supervisor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agy-persistent/internal/store"
	"agy-persistent/internal/verify"
)

func TestBuildChildEnvReplacesBothControlPrefixes(t *testing.T) {
	base := []string{"PATH=/bin", "AGY_PERSISTENT_TOKEN=stale", "AGY_PERSIST_GOAL_ID=old", "aGy_PeRsIsT_GEN=1", "agy_persistent_wave=0"}
	got := buildChildEnv(base, &store.Goal{ID: "current"}, 2, 3, "fresh", "ledger.db")
	want := []string{"PATH=/bin", "AGY_PERSISTENT_GOAL_ID=current", "AGY_PERSISTENT_WAVE=2", "AGY_PERSISTENT_GEN=3", "AGY_PERSISTENT_TOKEN=fresh", "AGY_PERSISTENT_DB=ledger.db"}
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected child environment: %q", got)
	}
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

	sep := "DATA_ONLY\n"
	parts1 := strings.SplitN(p1, sep, 2)
	parts2 := strings.SplitN(p2, sep, 2)
	if len(parts1) != 2 || len(parts2) != 2 {
		t.Fatalf("missing handoff separator")
	}
	if parts1[0] != parts2[0] || parts1[0]+sep != BuildStaticPrefix(g) {
		t.Fatalf("static prefix differs between wave 1 and wave 2")
	}
	for _, tail := range []string{parts1[1], parts2[1]} {
		if !json.Valid([]byte(tail)) || strings.Contains(tail, g.VerifyCmd) || !strings.Contains(tail, g.Objective) {
			t.Fatalf("invalid or unsafe DATA_ONLY tail: %s", tail)
		}
	}
	if !strings.Contains(parts2[1], "--- FAIL: TestX") || !strings.Contains(parts2[1], "wave_rotation") {
		t.Fatalf("wave 2 dynamic tail missing handoff details:\n%s", parts2[1])
	}
}

func testGoal(t *testing.T, p store.CreateGoalParams) (*store.Store, *store.Goal) {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	if p.Cwd == "" {
		p.Cwd = t.TempDir()
	}
	if p.Objective == "" {
		p.Objective = "verify the wave"
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "state", "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	g, err := st.CreateGoal(p)
	if err != nil {
		t.Fatal(err)
	}
	return st, g
}

func TestSupervisorMissingBinaryLaunchFailed(t *testing.T) {
	st, g := testGoal(t, store.CreateGoalParams{AgyBin: filepath.Join(t.TempDir(), "missing-agy"), VerifyCmd: "true"})
	final, err := New(st, nil).RunGoal(context.Background(), g.ID)
	if err == nil || final == nil || final.Status != store.StatusFailed || final.CompletedAt != "" {
		t.Fatalf("missing binary must be launch_failed, never complete: goal=%+v err=%v", final, err)
	}
	r, err := st.GetWaveReceipt(g.ID, final.RunGen, 1)
	if err != nil || r.ExecutionOutcome != "launch_failed" || r.ArtifactVerdict != "not_run" || r.UsageEvidence != "missing" || r.TotalTokens != nil {
		t.Fatalf("expected launch_failed without outer verification, got %+v, %v", r, err)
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

// Drive real Stop reservations and the uncached outer gate against the same
// unchanged workspace. No hand-written attempts or streaks in the database.
func exerciseAttempts(t *testing.T, stops, turns int, rotation bool, wantStreak int, inherited bool) {
	t.Helper()
	ctx := context.Background()
	limit := 5
	if rotation {
		limit = 1
	}
	st, g := testGoal(t, store.CreateGoalParams{Deliverables: []string{"not-produced"}, MaxNoProgress: 5, MaxContinuationsPerWave: limit})
	gen, _, err := st.StartSupervisorRun(g.ID, os.Getpid(), currentProcessGroupID(), "")
	if err != nil {
		t.Fatal(err)
	}
	wave, err := st.StartWave(g.ID, gen)
	if err != nil {
		t.Fatal(err)
	}
	var prevID string
	for i := 1; i <= stops; i++ {
		v := verify.RunPlan(ctx, verify.PlanOptions{Cwd: g.Cwd, Plan: g.GatePlan()})
		if v.Passed || !v.PostFPComplete || v.ErrorHash == "" {
			t.Fatalf("expected an attributable failure: %+v", v)
		}
		reservation, err := st.ReserveStopExecution(ctx, g.ID, wave.WaveNum, gen, i, os.Getpid(), "", time.Now().Add(time.Minute))
		if err != nil || !reservation.Reserved || reservation.Record.AttemptID == prevID {
			t.Fatalf("reservation %d: %+v, %v", i, reservation, err)
		}
		prevID = reservation.Record.AttemptID
		out, err := st.CommitStopFailure(ctx, reservation.Record, store.StopFailParams{WorkspaceFP: v.PostWorkspaceFP, ErrorHash: v.ErrorHash, ErrorTail: v.Tail, Summary: v.Summary, ExitCode: v.ExitCode, NumTurns: i}, time.Time{})
		if err != nil || out.NewStreak != i {
			t.Fatalf("identical distinct turn %d: %+v, %v", i, out, err)
		}
	}
	wave, err = st.GetWave(g.ID, wave.WaveNum)
	if err != nil || wave.LastStopTurns != stops || (wave.HandoffReason == "wave_rotation") != rotation {
		t.Fatalf("Stop evidence: %+v %v", wave, err)
	}
	boot, err := store.CurrentBootID()
	if err != nil {
		t.Fatal(err)
	}
	state, err := store.ResolveStateDir()
	if err != nil {
		t.Fatal(err)
	}
	run := &goalRun{Supervisor: New(st, nil), id: g.ID, gen: gen, ctx: ctx, wallCtx: ctx, bootID: boot, stateDir: state}
	w := &waveRun{goalRun: run, wave: wave}
	stream := parseTestStream(t, successLine)
	stream.NumTurns = turns
	if err := run.leased(func() error { return w.settle(waveExecResult{Summary: stream}, g) }); err != nil {
		t.Fatal(err)
	}
	current, err := st.GetGoal(g.ID)
	if err != nil || current.NoProgressStreak != wantStreak {
		t.Fatalf("expected exact streak == %d after %d stops and %d turns, got %+v err=%v", wantStreak, stops, turns, current, err)
	}
	head, err := st.NewHandoffSnapshot(g.ID)
	if err != nil || head.AttemptID == "" || (head.AttemptID == prevID) != inherited {
		t.Fatalf("wrong outer attempt identity: %+v stop=%q inherited=%v err=%v", head, prevID, inherited, err)
	}
}

func TestRotationExactStreakG3(t *testing.T)           { exerciseAttempts(t, 2, 2, true, 2, true) }
func TestNewAttemptIncrementsStreakG3Inv(t *testing.T) { exerciseAttempts(t, 1, 2, false, 2, false) }
func TestNewTurnOverridesWaveRotation(t *testing.T)    { exerciseAttempts(t, 2, 3, true, 3, false) }
func TestTwoIdenticalDistinctTurns(t *testing.T)       { exerciseAttempts(t, 2, 2, false, 2, true) }

func TestSameTurnRequiresStopEvidence(t *testing.T) {
	wave := &store.Wave{LastStopAttemptID: "stop", LastStopFP: "fp", LastStopErrorHash: "hash", LastStopTurns: 2, HandoffReason: "wave_rotation"}
	for _, v := range []verify.Result{
		{PostFPComplete: false, PostWorkspaceFP: "fp", ErrorHash: "hash"},
		{PostFPComplete: true, PostWorkspaceFP: "changed", ErrorHash: "hash"},
		{PostFPComplete: true, PostWorkspaceFP: "fp", ErrorHash: "changed"},
	} {
		if outerAttemptID(wave, StreamSummary{NumTurns: 2}, v) == "stop" {
			t.Fatalf("inherited on changed or unknown evidence: %+v", v)
		}
	}
	wave.LastStopFP = ""
	if outerAttemptID(wave, StreamSummary{NumTurns: 2}, verify.Result{}) != "stop" {
		t.Fatal("lost same-turn rotation without a prior fingerprint")
	}
	wave.HandoffReason = ""
	if outerAttemptID(wave, StreamSummary{NumTurns: 2}, verify.Result{}) == "stop" {
		t.Fatal("inherited without fingerprint or rotation")
	}
}

func TestSupervisorRecoveryUncertainLeaseStopsBeforeRestart(t *testing.T) {
	st, g := testGoal(t, store.CreateGoalParams{AgyBin: filepath.Join(t.TempDir(), "must-not-launch"), VerifyCmd: "true", WallBudgetSec: 60})
	gen, _, err := st.StartSupervisorRun(g.ID, os.Getpid(), currentProcessGroupID(), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.StartWave(g.ID, gen); err != nil {
		t.Fatal(err)
	}
	start := time.Now().Add(-2 * time.Second)
	if err := st.BeginWallLease(g.ID, gen, start, start.Add(30*time.Second), "different-boot"); err != nil {
		t.Fatal(err)
	}
	if err := st.SyncWallLease(g.ID, gen, time.Second); err != nil {
		t.Fatal(err)
	}
	final, recovered, err := New(st, nil).ResumeGoal(context.Background(), g.ID, store.ResumeOverrides{})
	if err != nil || final.Status != store.StatusBudgetLimited || recovered != 1 || final.RunGen != gen || final.CurrentWave != 1 || final.ActiveLeaseStartedAt != "" || final.WallSeconds != 30 || !strings.Contains(final.LastVerifySummary, "uncertain") {
		t.Fatalf("uncertain lease resumed or double-charged: %+v recovered=%d err=%v", final, recovered, err)
	}
}

func TestOuterGateRetainsUnconfirmedSlot(t *testing.T) {
	st, g := testGoal(t, store.CreateGoalParams{VerifyCmd: "true"})
	gen, _, err := st.StartSupervisorRun(g.ID, os.Getpid(), currentProcessGroupID(), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.StartWave(g.ID, gen); err != nil {
		t.Fatal(err)
	}
	g, err = st.GetGoal(g.ID)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	ref := store.OuterVerifySlot(g)
	h := (&goalRun{Supervisor: New(st, nil), stateDir: st.StateDir()}).gateHooks(ref)
	proc := verify.ProcIdentity{PID: 12345, PGID: 12345, StartTicks: "123"}
	if err := h.OnProcessStart(ctx, 0, proc); err != nil {
		t.Fatal(err)
	}
	if err := h.OnCommandFinish(ctx, 0, errors.New("unconfirmed")); err != nil {
		t.Fatal(err)
	}
	if err := h.BeforeCommandStart(ctx, 1); !errors.Is(err, store.ErrVerifySlotOccupied) {
		t.Fatalf("lost unresolved verifier: %v", err)
	}
	if err := h.OnCommandFinish(ctx, 0, nil); err != nil {
		t.Fatal(err)
	}
	if err := h.BeforeCommandStart(ctx, 1); err != nil {
		t.Fatal(err)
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

	// 2. Real-time streaming observer with ACTUAL agy stream-json schema:
	//    - No duplicate ACTIVE+DONE tool spam
	//    - Rich tool_name + tool_info.parameters + tool_info.output exit code & failure tail
	//    - Crisp assistant text + muted telemetry footer (no blank `● agent_response`)
	//    - Noisy zero-duration user_input / system_message skipped
	//    - 100% ANSI/OSC/C1 escape sanitization on untrusted model & tool fields!
	cwd := "/tmp/demo-project"
	pr, pw := io.Pipe()
	var (
		mu       sync.Mutex
		emitted  []string
		firstHit = make(chan struct{}, 1)
	)
	obs := newWaveProgressObserver(1, cwd, false, func(line string) {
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

	// Noisy 0s internal events MUST be suppressed.
	noisy := `{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"user_input","duration_seconds":0}}` + "\n" +
		`{"event":"step_update","step_update":{"step_index":2,"state":"DONE","step_type":"system_message","duration_seconds":0}}` + "\n"

	// Step 3: ACTIVE + DONE run_command (success) with injected ANSI/OSC in CommandLine -> printed ONCE on DONE!
	step3Active := `{"event":"step_update","step_update":{"conversation_id":"conv-live","step_index":3,"state":"ACTIVE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"echo \u001b[31mhello-probe\u001b]7501;state=error\u001b\\"}}}}` + "\n"
	step3Done := `{"event":"step_update","step_update":{"conversation_id":"conv-live","step_index":3,"state":"DONE","step_type":"tool","tool_name":"run_command","duration_seconds":0.434,"tool_info":{"name":"run_command","parameters":{"CommandLine":"echo \u001b[31mhello-probe\u001b]7501;state=error\u001b\\"},"output":"Command exited with code 0.\n\nCommand output:\nhello-probe\r\n"}}}` + "\n"
	if _, err := io.WriteString(pw, noisy+step3Active+step3Done); err != nil {
		t.Fatal(err)
	}
	select {
	case <-firstHit:
	case <-time.After(2 * time.Second):
		t.Fatalf("observer did not fire in real time before stream EOF")
	}

	// Step 4: ACTIVE + DONE failing run_command -> exit 1 + 1 indented sanitized error tail line!
	step4 := `{"event":"step_update","step_update":{"step_index":4,"state":"ACTIVE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"go test ./..."}}}}` + "\n" +
		`{"event":"step_update","step_update":{"step_index":4,"state":"DONE","step_type":"tool","tool_name":"run_command","duration_seconds":1.62,"tool_info":{"name":"run_command","parameters":{"CommandLine":"go test ./..."},"output":"Command exited with code 1.\n\nCommand output:\n--- FAIL: TestAuth (0.01s)\n    \u001b[31mauth_test.go:42: expected 401\u001b[0m\u001b]0;pwn\u0007\n"}}}` + "\n"

	// Step 5: read_file with line range inside cwd -> relative path + :start-end.
	step5 := `{"event":"step_update","step_update":{"step_index":5,"state":"ACTIVE","step_type":"tool","tool_name":"view_file","tool_info":{"name":"view_file","parameters":{"AbsolutePath":"/tmp/demo-project/internal/auth/handler.go","StartLine":10,"EndLine":45}}}}` + "\n" +
		`{"event":"step_update","step_update":{"step_index":5,"state":"DONE","step_type":"tool","tool_name":"view_file","duration_seconds":0.11,"tool_info":{"name":"view_file","parameters":{"AbsolutePath":"/tmp/demo-project/internal/auth/handler.go","StartLine":10,"EndLine":45}}}}` + "\n"

	// Step 6: edit tool (`replace_file_content`).
	step6 := `{"event":"step_update","step_update":{"step_index":6,"state":"DONE","step_type":"tool","tool_name":"replace_file_content","duration_seconds":0.24,"tool_info":{"name":"replace_file_content","parameters":{"TargetFile":"/tmp/demo-project/internal/auth/handler.go"}}}}` + "\n"

	// Step 7: search tool (`grep_search`).
	step7 := `{"event":"step_update","step_update":{"step_index":7,"state":"DONE","step_type":"tool","tool_name":"grep_search","duration_seconds":0.09,"tool_info":{"name":"grep_search","parameters":{"Query":"ValidateToken","SearchPath":"/tmp/demo-project/internal/auth"}}}}` + "\n"

	// Step 8: MCP/other tool (`persist_status`).
	step8 := `{"event":"step_update","step_update":{"step_index":8,"state":"DONE","step_type":"tool","tool_name":"persist_status","duration_seconds":0.18,"tool_info":{"name":"persist_status","parameters":{"goal_id":"g-20261214-abc"}}}}` + "\n"

	// Step 9: agent_response with multi-chunk sanitized text_delta + usage -> text + compact telemetry footer!
	step9a := `{"event":"step_update","step_update":{"step_index":9,"state":"ACTIVE","step_type":"agent_response","text_delta":"\u001b]7501;state=error\u001b\\\u001b[31mFixed auth bug in handler.go.\n"}}` + "\n"
	step9b := `{"event":"step_update","step_update":{"step_index":9,"state":"DONE","step_type":"agent_response","text_delta":"All tests now pass.\u0000\u007f\u009b2J\n","duration_seconds":1.967,"usage":{"input_tokens":2313,"output_tokens":17,"thinking_tokens":15,"cache_read_tokens":10781,"total_tokens":2330}}}` + "\n"

	resultLine := `{"event":"result","result":{"conversation_id":"conv-live","status":"SUCCESS","num_turns":2,"finished_reason":"NO_TOOL_CALL"}}` + "\n"
	_, _ = io.WriteString(pw, step4+step5+step6+step7+step8+step9a+step9b+resultLine)
	_ = pw.Close()

	if err := <-done; err != nil {
		t.Fatalf("ParseStreamWithObserver error: %v", err)
	}

	mu.Lock()
	joined := strings.Join(emitted, "\n")
	linesCopy := append([]string(nil), emitted...)
	mu.Unlock()

	// Security invariant: ZERO raw escape/control bytes in non-TTY output!
	if strings.Contains(joined, "\x1b") || strings.Contains(joined, "7501") || strings.Contains(joined, "\x00") || strings.Contains(joined, "\x7f") {
		t.Fatalf("SECURITY BREACH: raw escape/control bytes leaked into progress output:\n%q", joined)
	}
	// No noisy user_input/system_message or blank agent_response!
	for _, banned := range []string{"user_input", "system_message", "● tool", "● agent_response"} {
		if strings.Contains(joined, banned) {
			t.Fatalf("found unwanted noisy/blank output %q in:\n%s", banned, joined)
		}
	}
	// No duplicate ACTIVE+DONE lines for step 3 (echo hello-probe) or step 4 (go test) or step 5 (view_file)!
	if cnt := strings.Count(joined, "echo hello-probe"); cnt != 1 {
		t.Fatalf("expected 'echo hello-probe' to appear ONCE (no ACTIVE+DONE duplicate), got %d in:\n%s", cnt, joined)
	}
	if cnt := strings.Count(joined, "go test ./..."); cnt != 1 {
		t.Fatalf("expected 'go test ./...' to appear ONCE, got %d in:\n%s", cnt, joined)
	}
	if cnt := strings.Count(joined, "internal/auth/handler.go:10-45"); cnt != 1 {
		t.Fatalf("expected 'internal/auth/handler.go:10-45' to appear ONCE, got %d in:\n%s", cnt, joined)
	}

	for _, want := range []string{
		"● run  echo hello-probe  → ✓ exit 0 (0.4s)",
		"● run  go test ./...  → ✗ exit 1 (1.6s)",
		"  ↳ --- FAIL: TestAuth (0.01s) | auth_test.go:42: expected 401",
		"● read internal/auth/handler.go:10-45 (0.1s)",
		"● edit internal/auth/handler.go (0.2s)",
		"● search ValidateToken in internal/auth (0.1s)",
		"● persist_status g-20261214-abc (0.2s)",
		"› Fixed auth bug in handler.go.",
		"  All tests now pass.",
		"  ↳ W1 · step 9 · 82.3% cache · 2.3k tok · 2.0s",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing expected progress line %q in output:\n%s", want, joined)
		}
	}

	// Verify long assistant text is capped cleanly at <= 3 lines and <= 300 runes.
	var capLines []string
	capObs := newWaveProgressObserver(1, cwd, false, func(line string) { capLines = append(capLines, line) })
	longResp := strings.Repeat("word ", 90)
	capObs.Observe(StreamEvent{
		Event: "step_update",
		StepUpdate: &StepUpdateEvent{
			StepIndex:       10,
			State:           "DONE",
			StepType:        "agent_response",
			TextDelta:       longResp,
			DurationSeconds: 1.0,
		},
	}, StreamSummary{})
	if len(capLines) != 1 || !strings.HasPrefix(capLines[0], "› ") || !strings.HasSuffix(capLines[0], "...") {
		t.Fatalf("expected single capped truncated assistant line, got %+v", capLines)
	}
	if gotRunes := len([]rune(strings.TrimPrefix(capLines[0], "› "))); gotRunes > maxAssistantRunes {
		t.Fatalf("assistant text exceeded %d runes (%d): %q", maxAssistantRunes, gotRunes, capLines[0])
	}

	// Verify TTY mode applies ANSI styling ONLY when isTTY=true while still stripping untrusted model escapes!
	var ttyLines []string
	ttyObs := newWaveProgressObserver(1, cwd, true, func(line string) { ttyLines = append(ttyLines, line) })
	ttyObs.Observe(StreamEvent{
		Event: "step_update",
		StepUpdate: &StepUpdateEvent{
			StepIndex:       11,
			State:           "DONE",
			StepType:        "tool",
			ToolName:        "run_command",
			DurationSeconds: 0.5,
			ToolInfo: &ToolInfoPayload{
				Name:       "run_command",
				Parameters: map[string]any{"CommandLine": "echo \x1b]7501;state=error\x1b\\ok"},
				Output:     "Command exited with code 0.\n\nCommand output:\nok\n",
			},
		},
	}, StreamSummary{})
	if len(ttyLines) != 1 {
		t.Fatalf("expected 1 TTY line, got %+v", ttyLines)
	}
	if !strings.Contains(ttyLines[0], ansiCyan) || !strings.Contains(ttyLines[0], ansiGreen) {
		t.Fatalf("expected ANSI cyan/green styling when isTTY=true, got %q", ttyLines[0])
	}
	if strings.Contains(ttyLines[0], "7501") {
		t.Fatalf("SECURITY BREACH: untrusted OSC 7501 survived into TTY output: %q", ttyLines[0])
	}
	_ = linesCopy

	// 3. Verify OSC 7501 helper emits ONLY when EnableOSC=true and respects state mapping.
	var oscBuf bytes.Buffer
	supOSC := &Supervisor{Logger: &oscBuf, EnableOSC: true}
	supOSC.emitOSC7501("working", "wave-1")
	supOSC.emitOSC7501(osc7501StateForGoal(&store.Goal{Status: store.StatusComplete}, nil), "")
	supOSC.emitOSC7501(osc7501StateForGoal(&store.Goal{Status: store.StatusBlocked}, nil), "")
	supOSC.emitOSC7501(osc7501StateForGoal(&store.Goal{Status: store.StatusFailed}, nil), "")
	oscStr := oscBuf.String()
	for _, want := range []string{
		"\x1b]7501;state=working:app=agy-persistent:phase=wave-1\x1b\\",
		"\x1b]7501;state=done:app=agy-persistent\x1b\\",
		"\x1b]7501;state=blocked:app=agy-persistent\x1b\\",
		"\x1b]7501;state=error:app=agy-persistent\x1b\\",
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

func TestV02R3ProgressSecretRedactionAndLexicalPaths(t *testing.T) {
	root := string(filepath.Separator)
	if runtime.GOOS == "windows" {
		root = `C:\`
	}
	cwd := filepath.Join(root, "nonexistent-root-dir", "workspace-demo")

	var lines []string
	obs := newWaveProgressObserver(1, cwd, false, func(line string) {
		lines = append(lines, line)
	})

	// 1. Unknown tool with a lone secret/password/api_key/token/arbitrary scalar arg MUST NOT print the argument!
	unknownCases := []struct {
		idx    int
		tool   string
		params map[string]any
		secret string
	}{
		{1, "vault_login", map[string]any{"password": "hunter2-secret-pass"}, "hunter2-secret-pass"},
		{2, "cloud_auth", map[string]any{"api_key": "sk-proj-supersecret999"}, "sk-proj-supersecret999"},
		{3, "session_init", map[string]any{"token": "ghp_loneSecretToken12345"}, "ghp_loneSecretToken12345"},
		{4, "custom_rpc", map[string]any{"lone_arg": "very-short-secret"}, "very-short-secret"},
		{5, "http_fetch", map[string]any{"url": "https://alice:topsecret@api.example.com/v1?api_key=k123"}, "topsecret"},
		{6, "auth_hdr", map[string]any{"authorization": "Bearer xyzSecretBearer"}, "xyzSecretBearer"},
	}
	for _, tc := range unknownCases {
		obs.Observe(StreamEvent{
			Event: "step_update",
			StepUpdate: &StepUpdateEvent{
				StepIndex:       tc.idx,
				State:           "DONE",
				StepType:        "tool",
				ToolName:        tc.tool,
				DurationSeconds: 0.1,
				ToolInfo: &ToolInfoPayload{
					Name:       tc.tool,
					Parameters: tc.params,
				},
			},
		}, StreamSummary{})
	}

	// Unknown tool with a safe structural path key AND a secret key prints ONLY the lexical path, never the secret.
	obs.Observe(StreamEvent{
		Event: "step_update",
		StepUpdate: &StepUpdateEvent{
			StepIndex:       7,
			State:           "DONE",
			StepType:        "tool",
			ToolName:        "custom_linter",
			DurationSeconds: 0.2,
			ToolInfo: &ToolInfoPayload{
				Name: "custom_linter",
				Parameters: map[string]any{
					"path":  filepath.Join(cwd, "pkg", "auth", "verify.go"),
					"token": "must-never-leak-token",
				},
			},
		},
	}, StreamSummary{})

	// 2. run_command with API_KEY=..., Bearer ..., Basic ..., CLI flags, -H Authorization, URL creds,
	//    ghp_/github_pat_/AIza/sk- tokens AND error tail containing tokens MUST all be [REDACTED]!
	cmdCases := []struct {
		idx       int
		cmd       string
		output    string
		forbidden []string
	}{
		{
			idx:       10,
			cmd:       `API_KEY=secret123 curl -H "Authorization: Bearer xyz" https://u:p@host/v1`,
			output:    "Command exited with code 1.\n\nCommand output:\nauth failed: Authorization: Bearer tailSecretTok999 and ghp_errorTailToken12345\n",
			forbidden: []string{"secret123", "xyz", "u:p", "tailSecretTok999", "ghp_errorTailToken12345"},
		},
		{
			idx:       11,
			cmd:       `mycli --token tokFlagVal --password "my secret pw" -u admin:pass99 --header 'X-API-Key: hdrSecret'`,
			output:    "Command exited with code 0.\n",
			forbidden: []string{"tokFlagVal", "my secret pw", "admin:pass99", "hdrSecret"},
		},
		{
			idx:       12,
			cmd:       `echo ghp_1234567890abcd github_pat_11ABCDEF_xyz123 AIzaSyTestKey123456 sk-proj-OpenAISecret99`,
			output:    "Command exited with code 1.\n\nCommand output:\ninvalid Basic dXNlcjpwYXNz token=inlineErrTok42\n",
			forbidden: []string{"ghp_1234567890abcd", "github_pat_11ABCDEF_xyz123", "AIzaSyTestKey123456", "sk-proj-OpenAISecret99", "dXNlcjpwYXNz", "inlineErrTok42"},
		},
		{
			idx:       13,
			cmd:       `passwd=pw1 pwd=pw2 secret=sec3 access_key=ak4 cookie=ck5 auth=au6`,
			output:    "Command exited with code 0.\n",
			forbidden: []string{"pw1", "pw2", "sec3", "ak4", "ck5", "au6"},
		},
	}
	for _, tc := range cmdCases {
		obs.Observe(StreamEvent{
			Event: "step_update",
			StepUpdate: &StepUpdateEvent{
				StepIndex:       tc.idx,
				State:           "DONE",
				StepType:        "tool",
				ToolName:        "run_command",
				DurationSeconds: 0.3,
				ToolInfo: &ToolInfoPayload{
					Name:       "run_command",
					Parameters: map[string]any{"CommandLine": tc.cmd},
					Output:     tc.output,
				},
			},
		}, StreamSummary{})
	}

	// 3. Lexical-only display paths for non-existent paths (inside and outside cwd) work with zero fs access.
	obs.Observe(StreamEvent{
		Event: "step_update",
		StepUpdate: &StepUpdateEvent{
			StepIndex:       20,
			State:           "DONE",
			StepType:        "tool",
			ToolName:        "read_file",
			DurationSeconds: 0.1,
			ToolInfo: &ToolInfoPayload{
				Name:       "read_file",
				Parameters: map[string]any{"Path": filepath.Join(cwd, "sub", "..", "internal", "missing.go")},
			},
		},
	}, StreamSummary{})
	obs.Observe(StreamEvent{
		Event: "step_update",
		StepUpdate: &StepUpdateEvent{
			StepIndex:       21,
			State:           "DONE",
			StepType:        "tool",
			ToolName:        "read_file",
			DurationSeconds: 0.1,
			ToolInfo: &ToolInfoPayload{
				Name:       "read_file",
				Parameters: map[string]any{"Path": filepath.Join(root, "does-not-exist-anywhere", "deep", "ghost.fifo")},
			},
		},
	}, StreamSummary{})

	joined := strings.Join(lines, "\n")

	for _, tc := range unknownCases {
		if strings.Contains(joined, tc.secret) {
			t.Fatalf("SECRET LEAK: unknown tool %s leaked secret %q in progress output:\n%s", tc.tool, tc.secret, joined)
		}
		wantToolOnly := "● " + tc.tool + " (0.1s)"
		if !strings.Contains(joined, wantToolOnly) {
			t.Fatalf("expected unknown tool %s to render tool name only (%q), got:\n%s", tc.tool, wantToolOnly, joined)
		}
	}
	if strings.Contains(joined, "must-never-leak-token") {
		t.Fatalf("SECRET LEAK: custom_linter leaked token in:\n%s", joined)
	}
	if !strings.Contains(joined, "● custom_linter pkg/auth/verify.go (0.2s)") {
		t.Fatalf("expected custom_linter to render safe lexical path, got:\n%s", joined)
	}

	for _, tc := range cmdCases {
		for _, secret := range tc.forbidden {
			if strings.Contains(joined, secret) {
				t.Fatalf("SECRET LEAK: command/tail secret %q survived redaction in:\n%s", secret, joined)
			}
		}
	}
	if !strings.Contains(joined, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] markers in progress output, got:\n%s", joined)
	}
	if !strings.Contains(joined, "● read internal/missing.go (0.1s)") {
		t.Fatalf("expected lexical relative display path internal/missing.go, got:\n%s", joined)
	}
	if !strings.Contains(joined, "● read ghost.fifo (0.1s)") {
		t.Fatalf("expected lexical basename ghost.fifo for external non-existent path, got:\n%s", joined)
	}

	// Verify benign commands and test failures are NOT corrupted by redaction.
	for _, benign := range []string{
		"go test ./...",
		"git push -u origin main",
		"--- FAIL: TestAuth (0.01s) | auth_test.go:42: expected 401",
		"--- FAIL: TestSession (0.01s) | session_test.go:42: expected 200",
		"curl https://api.example.com/v1/health",
		"echo inside=true outside=false sidebar=left residual=0.5",
	} {
		if got := RedactSensitiveText(benign); got != benign {
			t.Fatalf("RedactSensitiveText altered benign text:\n  in:  %q\n  out: %q", benign, got)
		}
	}
}

func TestV02R4ProgressQuotedKeyValueAndFullCookieRedaction(t *testing.T) {
	cwd := t.TempDir()
	var lines []string
	obs := newWaveProgressObserver(1, cwd, false, func(line string) {
		lines = append(lines, line)
	})

	// 1. Quoted KEY=value run_command lines (single and double quotes, plus session/sid/csrf/jwt).
	cmdSteps := []struct {
		idx       int
		cmd       string
		output    string
		forbidden []string
	}{
		{
			idx:       1,
			cmd:       `docker run -e 'API_KEY=sampleCanary' image`,
			output:    "Command exited with code 0.\n",
			forbidden: []string{"sampleCanary"},
		},
		{
			idx:       2,
			cmd:       `docker run -e "TOKEN=doubleCanary" image`,
			output:    "Command exited with code 0.\n",
			forbidden: []string{"doubleCanary"},
		},
		{
			idx:       3,
			cmd:       `docker run -e "API_KEY=sampleCanary" -e 'session=sessCanary' image`,
			output:    "Command exited with code 0.\n",
			forbidden: []string{"sampleCanary", "sessCanary"},
		},
		{
			idx:       4,
			cmd:       `curl https://api.example.com`,
			output:    "Command exited with code 1.\n\nCommand output:\nCookie: a=1; session=tailCanary\n",
			forbidden: []string{"a=1", "tailCanary"},
		},
		{
			idx:       5,
			cmd:       `curl -H 'Cookie: a=1; session=tailCanary' https://api.example.com`,
			output:    "Command exited with code 1.\n\nCommand output:\nfailed request: -H 'Cookie: a=1; session=tailCanary' (HTTP 401)\n",
			forbidden: []string{"a=1", "tailCanary"},
		},
		{
			idx:       6,
			cmd:       `curl -i https://api.example.com/login`,
			output:    "Command exited with code 1.\n\nCommand output:\nSet-Cookie: sid=fooCanary; HttpOnly; Secure\n",
			forbidden: []string{"fooCanary", "HttpOnly", "Secure"},
		},
	}

	for _, tc := range cmdSteps {
		before := len(lines)
		obs.Observe(StreamEvent{
			Event: "step_update",
			StepUpdate: &StepUpdateEvent{
				StepIndex:       tc.idx,
				State:           "DONE",
				StepType:        "tool",
				ToolName:        "run_command",
				DurationSeconds: 0.2,
				ToolInfo: &ToolInfoPayload{
					Name:       "run_command",
					Parameters: map[string]any{"CommandLine": tc.cmd},
					Output:     tc.output,
				},
			},
		}, StreamSummary{})
		emitted := strings.Join(lines[before:], "\n")
		if !strings.Contains(emitted, "[REDACTED]") {
			t.Fatalf("step %d: expected [REDACTED] in rendered lines, got:\n%s", tc.idx, emitted)
		}
		for _, secret := range tc.forbidden {
			if strings.Contains(emitted, secret) {
				t.Fatalf("step %d: SECRET LEAK: %q survived in rendered lines:\n%s", tc.idx, secret, emitted)
			}
		}
	}

	// 2. Direct unit checks for exact formatting, delimiter coverage, session/sid/csrf/jwt,
	//    full Cookie/Set-Cookie masking, and idempotency.
	exactCases := []struct {
		in   string
		want string
	}{
		{
			in:   `docker run -e 'API_KEY=sampleCanary' image`,
			want: `docker run -e 'API_KEY=[REDACTED]' image`,
		},
		{
			in:   `docker run -e "API_KEY=sampleCanary" image`,
			want: `docker run -e "API_KEY=[REDACTED]" image`,
		},
		{
			in:   `docker run -e "TOKEN=doubleCanary" image`,
			want: `docker run -e "TOKEN=[REDACTED]" image`,
		},
		{
			in:   `docker run -e 'API_KEY=secret with spaces; extra' image`,
			want: `docker run -e 'API_KEY=[REDACTED]' image`,
		},
		{
			in:   `[API_KEY=bracketVal] (TOKEN=parenVal) a,session=s1;sid=s2&csrf=c3;jwt=j4`,
			want: `[API_KEY=[REDACTED]] (TOKEN=[REDACTED]) a,session=[REDACTED];sid=[REDACTED]&csrf=[REDACTED];jwt=[REDACTED]`,
		},
		{
			in:   `Cookie: a=1; session=tailCanary`,
			want: `Cookie: [REDACTED]`,
		},
		{
			in:   `Set-Cookie: sid=foo; HttpOnly; Path=/`,
			want: `Set-Cookie: [REDACTED]`,
		},
		{
			in:   `curl -H 'Cookie: a=1; session=tailCanary' https://example.com`,
			want: `curl -H 'Cookie: [REDACTED]' https://example.com`,
		},
		{
			in:   `curl -H "Cookie: a=1; session=tailCanary" https://example.com`,
			want: `curl -H "Cookie: [REDACTED]" https://example.com`,
		},
		{
			in:   `Authorization: Bearer secretTok`,
			want: `Authorization: Bearer [REDACTED]`,
		},
	}
	for _, tc := range exactCases {
		got := RedactSensitiveText(tc.in)
		if got != tc.want {
			t.Fatalf("RedactSensitiveText(%q):\n  got:  %q\n  want: %q", tc.in, got, tc.want)
		}
		// Must be idempotent when applied twice (no "[REDACTED]]" corruption).
		if again := RedactSensitiveText(got); again != got {
			t.Fatalf("RedactSensitiveText not idempotent:\n  once:  %q\n  twice: %q", got, again)
		}
	}
}
