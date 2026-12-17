package supervisor

import (
	"strings"

	"agy-persistent/internal/store"
)

// ExecOutcomeInput is a snapshot of the host process, not the wave's timeout
// context: an operator interrupt and a wave deadline have different outcomes.
type ExecOutcomeInput struct {
	ContextErr   error
	UserCanceled bool
	LaunchFailed bool
	TimedOut     bool
	Stderr       string
	ExitCode     int
}

type ExecutionClassification struct {
	ExecutionOutcome      string
	AllowsOuterCompletion bool
	SuggestedGoalStatus   string
}

func usageSufficientForBudget(s StreamSummary) bool {
	return s.UsageEvidence == "observed" && hasAttributableCounters(s)
}

func hasAttributableCounters(s StreamSummary) bool {
	return (s.TotalTokens != nil && *s.TotalTokens > 0) || (s.InputTokens != nil && s.OutputTokens != nil)
}

func userCanceled(reason string) bool {
	return strings.EqualFold(strings.TrimSpace(reason), "USER_CANCELED")
}

// ClassifyExecution implements FL-5 in priority order. A clean host result
// only authorizes an uncached check; it never certifies the artifacts itself.
func ClassifyExecution(execRes ExecOutcomeInput, streamRes StreamSummary, goal *store.Goal) ExecutionClassification {
	reject := func(outcome, status string) ExecutionClassification {
		return ExecutionClassification{ExecutionOutcome: outcome, AllowsOuterCompletion: false, SuggestedGoalStatus: status}
	}
	switch {
	case execRes.UserCanceled || streamRes.sawCancel || userCanceled(streamRes.FinishedReason) || userCanceled(streamRes.Status):
		return reject("canceled", store.StatusCanceled)
	case execRes.ContextErr != nil:
		return reject("canceled", store.StatusPaused)
	case execRes.LaunchFailed:
		return reject("launch_failed", store.StatusFailed)
	case execRes.TimedOut:
		return reject("timeout", store.StatusBlocked)
	case IsQuotaError(streamRes, execRes.Stderr):
		return reject("quota_limited", store.StatusUsageLimited)
	case streamRes.ScanErr != nil || streamRes.MalformedTerminal || streamRes.OversizedTerminal || streamRes.ConflictingResults:
		return reject("malformed_stream", store.StatusBlocked)
	case execRes.ExitCode != 0:
		return reject("nonzero_exit", store.StatusBlocked)
	case !streamRes.SawResult:
		return reject("missing_terminal", store.StatusBlocked)
	case streamRes.Status != "SUCCESS":
		return reject("provider_error", store.StatusBlocked)
	case streamRes.InitConvID != "" && streamRes.ResultConvID != "" && streamRes.InitConvID != streamRes.ResultConvID:
		return reject("malformed_stream", store.StatusBlocked)
	}
	switch streamRes.FinishedReason {
	case "NO_TOOL_CALL", "STOP", "END_TURN", "MAX_INVOCATIONS", "STOP_WAVE_ROTATION", "":
	default:
		return reject("provider_error", store.StatusBlocked)
	}
	if goal != nil && goal.TokenBudget > 0 && !usageSufficientForBudget(streamRes) {
		return reject("unattributable_usage", store.StatusBlocked)
	}
	return ExecutionClassification{ExecutionOutcome: "success", AllowsOuterCompletion: true, SuggestedGoalStatus: store.StatusComplete}
}
