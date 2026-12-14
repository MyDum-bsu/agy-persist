package supervisor

import (
	"bufio"
	"encoding/json"
	"io"
	"strings"

	"agy-persist/internal/store"
)

// StreamEvent matches one NDJSON line from `agy -p --output-format stream-json`.
type StreamEvent struct {
	Event          string            `json:"event"`
	ConversationID string            `json:"conversation_id"`
	Init           *InitPayload      `json:"init,omitempty"`
	StepUpdate     *StepUpdateEvent  `json:"step_update,omitempty"`
	Result         *ResultEvent      `json:"result,omitempty"`
}

// InitPayload matches the init event payload.
type InitPayload struct {
	Model          string `json:"model"`
	Cwd            string `json:"cwd"`
	PermissionMode string `json:"permission_mode"`
}

// StepUpdateEvent matches the step_update event payload.
type StepUpdateEvent struct {
	ConversationID  string           `json:"conversation_id"`
	StepIndex       int              `json:"step_index"`
	State           string           `json:"state"`
	StepType        string           `json:"step_type"`
	TextDelta       string           `json:"text_delta"`
	DurationSeconds float64          `json:"duration_seconds"`
	Usage           store.TokenUsage `json:"usage"`
}

// ResultEvent matches the terminal result event payload.
type ResultEvent struct {
	ConversationID  string           `json:"conversation_id"`
	Status          string           `json:"status"`
	Response        string           `json:"response"`
	Error           string           `json:"error"`
	DurationSeconds float64          `json:"duration_seconds"`
	NumTurns        int              `json:"num_turns"`
	Usage           store.TokenUsage `json:"usage"`
	FinishedReason  string           `json:"finished_reason"`
}

// StreamSummary aggregates parsed NDJSON events for a single wave.
type StreamSummary struct {
	ConversationID  string
	Status          string
	Response        string
	Error           string
	FinishedReason  string
	NumTurns        int
	DurationSeconds float64
	Usage           store.TokenUsage
	SawResult       bool
	MaxStepIndex    int
}

// ParseStream reads NDJSON lines from r, updates a StreamSummary, and invokes onUpdate for meaningful events.
func ParseStream(r io.Reader, onUpdate func(StreamSummary)) (StreamSummary, error) {
	scanner := bufio.NewScanner(r)
	// Support large result payloads up to 16 MiB per NDJSON line.
	scanner.Buffer(make([]byte, 64*1024), 16*1024*1024)

	var summary StreamSummary
	stepUsages := make(map[int]store.TokenUsage)
	stepDurations := make(map[int]float64)

	sumSteps := func() (store.TokenUsage, float64) {
		var u store.TokenUsage
		var d float64
		for _, su := range stepUsages {
			u.InputTokens += su.InputTokens
			u.OutputTokens += su.OutputTokens
			u.ThinkingTokens += su.ThinkingTokens
			u.CacheReadTokens += su.CacheReadTokens
			u.TotalTokens += su.TotalTokens
		}
		for _, sd := range stepDurations {
			d += sd
		}
		return u, d
	}

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var ev StreamEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue
		}
		updated := false
		if ev.ConversationID != "" && summary.ConversationID == "" {
			summary.ConversationID = ev.ConversationID
			updated = true
		}

		switch ev.Event {
		case "init":
			updated = true
		case "step_update":
			if ev.StepUpdate != nil {
				su := ev.StepUpdate
				if su.ConversationID != "" && summary.ConversationID == "" {
					summary.ConversationID = su.ConversationID
				}
				if su.StepIndex > summary.MaxStepIndex {
					summary.MaxStepIndex = su.StepIndex
				}
				if hasUsage(su.Usage) {
					stepUsages[su.StepIndex] = su.Usage
					updated = true
				}
				if su.DurationSeconds > 0 {
					stepDurations[su.StepIndex] = su.DurationSeconds
				}
				if !summary.SawResult && updated {
					summary.Usage, summary.DurationSeconds = sumSteps()
					if summary.MaxStepIndex > summary.NumTurns {
						summary.NumTurns = summary.MaxStepIndex
					}
				}
			}
		case "result":
			if ev.Result != nil {
				res := ev.Result
				summary.SawResult = true
				if res.ConversationID != "" {
					summary.ConversationID = res.ConversationID
				}
				summary.Status = res.Status
				summary.Response = res.Response
				summary.Error = res.Error
				summary.FinishedReason = res.FinishedReason
				if res.NumTurns > 0 {
					summary.NumTurns = res.NumTurns
				}
				if res.DurationSeconds > 0 {
					summary.DurationSeconds = res.DurationSeconds
				}
				if hasUsage(res.Usage) {
					summary.Usage = res.Usage
				} else {
					u, d := sumSteps()
					summary.Usage = u
					if summary.DurationSeconds == 0 {
						summary.DurationSeconds = d
					}
				}
				updated = true
			}
		}

		if updated && onUpdate != nil {
			onUpdate(summary)
		}
	}

	return summary, scanner.Err()
}

func hasUsage(u store.TokenUsage) bool {
	return u.InputTokens > 0 || u.OutputTokens > 0 || u.ThinkingTokens > 0 || u.CacheReadTokens > 0 || u.TotalTokens > 0
}

// IsQuotaError returns true when stream result error or stderr indicates rate-limiting / quota exhaustion.
func IsQuotaError(summary StreamSummary, stderrText string) bool {
	if summary.SawResult && strings.EqualFold(summary.Status, "SUCCESS") && summary.Error == "" {
		return false
	}
	combined := strings.ToLower(summary.Error + "\n" + summary.FinishedReason + "\n" + stderrText)
	if strings.TrimSpace(combined) == "" {
		return false
	}
	needles := []string{
		"429",
		"rate limit",
		"rate_limit",
		"ratelimit",
		"quota",
		"resource_exhausted",
		"resource exhausted",
		"too many requests",
		"usage_limited",
		"capacity exhausted",
		"overloaded",
	}
	for _, n := range needles {
		if strings.Contains(combined, n) {
			return true
		}
	}
	return false
}
