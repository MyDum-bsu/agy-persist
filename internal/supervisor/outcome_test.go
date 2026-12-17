package supervisor

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"

	"agy-persistent/internal/store"
)

const successLine = `{"event":"result","result":{"status":"SUCCESS"}}` + "\n"

func parseTestStream(t *testing.T, text string) StreamSummary {
	t.Helper()
	s, err := ParseStream(strings.NewReader(text), nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestFailedExecutionNeverCompletes(t *testing.T) {
	good := parseTestStream(t, successLine)
	fault := errors.New("unexpected stream failure")
	broken, err := ParseStream(io.MultiReader(strings.NewReader(successLine), iotest.ErrReader(fault)), nil)
	if !errors.Is(err, fault) || !errors.Is(broken.ScanErr, fault) || !broken.SawResult || broken.Status != "SUCCESS" {
		t.Fatalf("lost ScanErr after SUCCESS: %+v, err=%v", broken, err)
	}
	badJSON := parseTestStream(t, successLine+`{"event":"result","result":`)
	oversize := parseTestStream(t, successLine+`{"event":"result","result":{"response":"`+strings.Repeat("x", maxStreamLineBytes)+`"}}`)
	conflict := parseTestStream(t, `{"event":"result","result":{"status":"ERROR"}}`+"\n"+successLine)
	if !badJSON.MalformedTerminal || !oversize.OversizedTerminal || !conflict.ConflictingResults {
		t.Fatal("malformed, oversized or conflicting terminal evidence was dropped")
	}
	mismatch := parseTestStream(t, `{"event":"init","conversation_id":"init"}`+"\n"+`{"event":"result","result":{"status":"SUCCESS","conversation_id":"other"}}`)
	if mismatch.InitConvID != "init" || mismatch.ResultConvID != "other" {
		t.Fatalf("lost conversation provenance: %+v", mismatch)
	}
	cacheOnly := parseTestStream(t, `{"event":"result","result":{"status":"SUCCESS","usage":{"cache_read_tokens":500}}}`)
	if cacheOnly.UsageEvidence != "partial" || cacheOnly.InputTokens != nil || cacheOnly.OutputTokens != nil || cacheOnly.TotalTokens != nil {
		t.Fatalf("fabricated usage from cache: %+v", cacheOnly)
	}
	exit := 1
	if runtime.GOOS != "windows" {
		cmd := exec.Command("/bin/false")
		if err := cmd.Run(); err == nil || cmd.ProcessState == nil {
			t.Fatalf("/bin/false did not produce an exit code: %v", err)
		}
		exit = cmd.ProcessState.ExitCode()
	}
	zero, one := int64(0), int64(1)
	for _, tc := range []struct {
		name            string
		input           ExecOutcomeInput
		stream          StreamSummary
		budget          int64
		outcome, status string
	}{
		{"interrupt", ExecOutcomeInput{ContextErr: context.Canceled, LaunchFailed: true}, good, 0, "canceled", store.StatusPaused},
		{"user", ExecOutcomeInput{TimedOut: true}, StreamSummary{FinishedReason: "USER_CANCELED"}, 0, "canceled", store.StatusCanceled},
		{"hook_cancel", ExecOutcomeInput{UserCanceled: true}, good, 0, "canceled", store.StatusCanceled},
		{"launch", ExecOutcomeInput{LaunchFailed: true, TimedOut: true, ExitCode: 127}, good, 0, "launch_failed", store.StatusFailed},
		{"timeout", ExecOutcomeInput{TimedOut: true, Stderr: "HTTP 429"}, StreamSummary{}, 0, "timeout", store.StatusBlocked},
		{"quota", ExecOutcomeInput{ExitCode: 1, Stderr: "HTTP 429"}, StreamSummary{ScanErr: fault}, 0, "quota_limited", store.StatusUsageLimited},
		{"provider_quota", ExecOutcomeInput{}, StreamSummary{Status: "RESOURCE_EXHAUSTED"}, 0, "quota_limited", store.StatusUsageLimited},
		{"quota_then_success", ExecOutcomeInput{}, parseTestStream(t, `{"event":"result","result":{"status":"429"}}`+"\n"+successLine), 0, "quota_limited", store.StatusUsageLimited},
		{"cancel_then_success", ExecOutcomeInput{}, parseTestStream(t, `{"event":"result","result":{"finished_reason":"USER_CANCELED"}}`+"\n"+successLine), 0, "canceled", store.StatusCanceled},
		{"scan_after_success", ExecOutcomeInput{}, broken, 0, "malformed_stream", store.StatusBlocked},
		{"malformed", ExecOutcomeInput{ExitCode: 1}, badJSON, 0, "malformed_stream", store.StatusBlocked},
		{"oversized", ExecOutcomeInput{}, oversize, 0, "malformed_stream", store.StatusBlocked},
		{"conflict", ExecOutcomeInput{}, conflict, 0, "malformed_stream", store.StatusBlocked},
		{"false", ExecOutcomeInput{ExitCode: exit}, StreamSummary{}, 0, "nonzero_exit", store.StatusBlocked},
		{"crash_after_success", ExecOutcomeInput{ExitCode: -1}, good, 0, "nonzero_exit", store.StatusBlocked},
		{"missing_result", ExecOutcomeInput{}, StreamSummary{}, 0, "missing_terminal", store.StatusBlocked},
		{"provider_error", ExecOutcomeInput{}, StreamSummary{SawResult: true, Status: "403", InitConvID: "a", ResultConvID: "b"}, 0, "provider_error", store.StatusBlocked},
		{"conversation_mismatch", ExecOutcomeInput{}, mismatch, 0, "malformed_stream", store.StatusBlocked},
		{"unknown_reason", ExecOutcomeInput{}, StreamSummary{SawResult: true, Status: "SUCCESS", FinishedReason: "UNTRUSTED"}, 100, "provider_error", store.StatusBlocked},
		{"missing_usage", ExecOutcomeInput{}, good, 100, "unattributable_usage", store.StatusBlocked},
		{"cache_only", ExecOutcomeInput{}, cacheOnly, 100, "unattributable_usage", store.StatusBlocked},
		{"input_only", ExecOutcomeInput{}, StreamSummary{SawResult: true, Status: "SUCCESS", InputTokens: &one, UsageEvidence: "partial"}, 100, "unattributable_usage", store.StatusBlocked},
		{"zero_total", ExecOutcomeInput{}, StreamSummary{SawResult: true, Status: "SUCCESS", TotalTokens: &zero, UsageEvidence: "observed"}, 100, "unattributable_usage", store.StatusBlocked},
		{"unproven_total", ExecOutcomeInput{}, StreamSummary{SawResult: true, Status: "SUCCESS", TotalTokens: &one, UsageEvidence: "partial"}, 100, "unattributable_usage", store.StatusBlocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyExecution(tc.input, tc.stream, &store.Goal{TokenBudget: tc.budget})
			if got.AllowsOuterCompletion {
				t.Fatalf("failed execution allowed outer completion: %+v", got)
			}
			if got.ExecutionOutcome != tc.outcome || got.SuggestedGoalStatus != tc.status {
				t.Fatalf("classification = %+v, want %s/%s", got, tc.outcome, tc.status)
			}
		})
	}
	for _, reason := range []string{"", "NO_TOOL_CALL", "STOP", "END_TURN", "MAX_INVOCATIONS", "STOP_WAVE_ROTATION"} {
		good.FinishedReason = reason
		got := ClassifyExecution(ExecOutcomeInput{}, good, &store.Goal{})
		if !got.AllowsOuterCompletion || got.ExecutionOutcome != "success" || got.SuggestedGoalStatus != store.StatusComplete {
			t.Fatalf("hookless SUCCESS %q rejected: %+v", reason, got)
		}
	}
}

func TestStreamNullableUsageAndTurns(t *testing.T) {
	for _, tc := range []struct{ usage, evidence string }{
		{`{}`, "missing"}, {`{"total_tokens":0}`, "partial"}, {`{"input_tokens":null,"output_tokens":2}`, "partial"},
		{`{"INPUT_TOKENS":0,"output_tokens":1}`, "partial"}, {`{"input_tokens":0,"output_tokens":0}`, "observed"}, {`{"total_tokens":3}`, "observed"},
	} {
		s := parseTestStream(t, `{"event":"result","result":{"status":"SUCCESS","usage":`+tc.usage+`}}`)
		if s.UsageEvidence != tc.evidence || usageSufficientForBudget(s) != (tc.evidence == "observed") {
			t.Fatalf("%s: usage evidence %+v", tc.usage, s)
		}
	}
	s := parseTestStream(t, `{"event":"step_update","step_update":{"step_index":57,"step_type":"tool","usage":{"input_tokens":7}}}
{"event":"step_update","step_update":{"step_index":58,"step_type":"assistant","state":"ACTIVE"}}
{"event":"step_update","step_update":{"step_index":58,"step_type":"assistant","state":"DONE","usage":{"output_tokens":0}}}
`+successLine+successLine)
	if s.ConflictingResults || s.NumTurns != 1 || s.MaxStepIndex != 58 || s.InputTokens == nil || *s.InputTokens != 7 || s.OutputTokens == nil || *s.OutputTokens != 0 || s.TotalTokens != nil || !usageSufficientForBudget(s) {
		t.Fatalf("turn or step counter evidence lost: %+v", s)
	}
	for _, tail := range []string{`{"event":"result"}`, `{"event":"result","result":null}`, `{"event":`, `{"res`, `log "result":`, `{"event":"result","result":{"status":"SUCCESS","usage":{"input_tokens":-1}}}`} {
		if !parseTestStream(t, successLine+tail).MalformedTerminal {
			t.Errorf("accepted malformed tail %q", tail)
		}
	}
}
