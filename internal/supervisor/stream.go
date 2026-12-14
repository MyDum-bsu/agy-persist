package supervisor

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"

	"agy-persist/internal/store"
)

const (
	streamReaderBufSize = 64 * 1024
	maxStreamLineBytes  = 4 * 1024 * 1024 // Hard 4 MiB per-line retention cap; oversized lines are drained without stalling.
)

// StreamEvent matches one NDJSON line from `agy -p --output-format stream-json`.
type StreamEvent struct {
	Event          string           `json:"event"`
	ConversationID string           `json:"conversation_id"`
	Init           *InitPayload     `json:"init,omitempty"`
	StepUpdate     *StepUpdateEvent `json:"step_update,omitempty"`
	Result         *ResultEvent     `json:"result,omitempty"`
}

// InitPayload matches the init event payload.
type InitPayload struct {
	Model          string `json:"model"`
	Cwd            string `json:"cwd"`
	PermissionMode string `json:"permission_mode"`
}

// ToolInfoPayload matches step_update.tool_info in `agy -p --output-format stream-json`.
type ToolInfoPayload struct {
	Name       string         `json:"name"`
	Parameters map[string]any `json:"parameters,omitempty"`
	Output     string         `json:"output,omitempty"`
}

// StepUpdateEvent matches the step_update event payload.
type StepUpdateEvent struct {
	ConversationID  string           `json:"conversation_id"`
	StepIndex       int              `json:"step_index"`
	State           string           `json:"state"`
	StepType        string           `json:"step_type"`
	ToolName        string           `json:"tool_name,omitempty"`
	ToolInfo        *ToolInfoPayload `json:"tool_info,omitempty"`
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
	EffectiveTokens int64
	SawResult       bool
	MaxStepIndex    int
	OversizedLines  int
}

// readBoundedLine reads one '\n'-delimited line from br without failing or stalling on lines > maxBytes.
// When a line exceeds maxBytes, it drains all remaining bytes up to '\n' (or EOF) and returns oversized=true.
func readBoundedLine(br *bufio.Reader, maxBytes int) (line []byte, oversized bool, err error) {
	var buf bytes.Buffer
	for {
		chunk, sliceErr := br.ReadSlice('\n')
		if !oversized {
			if buf.Len()+len(chunk) > maxBytes {
				oversized = true
				buf.Reset()
			} else if len(chunk) > 0 {
				buf.Write(chunk)
			}
		}

		if sliceErr == nil {
			if oversized {
				return nil, true, nil
			}
			return buf.Bytes(), false, nil
		}
		if errors.Is(sliceErr, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(sliceErr, io.EOF) {
			if oversized {
				return nil, true, io.EOF
			}
			return buf.Bytes(), false, io.EOF
		}
		return nil, oversized, sliceErr
	}
}

func maxInt64(a, b int64) int64 {
	if b > a {
		return b
	}
	return a
}

// mergeUsage merges token counters non-destructively so a partial or zero usage payload
// never erases previously observed non-zero streamed totals.
func mergeUsage(prev, next store.TokenUsage) store.TokenUsage {
	return store.TokenUsage{
		InputTokens:     maxInt64(prev.InputTokens, next.InputTokens),
		OutputTokens:    maxInt64(prev.OutputTokens, next.OutputTokens),
		ThinkingTokens:  maxInt64(prev.ThinkingTokens, next.ThinkingTokens),
		CacheReadTokens: maxInt64(prev.CacheReadTokens, next.CacheReadTokens),
		TotalTokens:     maxInt64(prev.TotalTokens, next.TotalTokens),
	}
}

// EffectiveTokenCount returns max(reported TotalTokens, uncached Input+Output+Thinking).
func EffectiveTokenCount(u store.TokenUsage) int64 {
	return store.EffectiveTokenCount(u)
}

// ParseStream reads NDJSON lines from r using a bounded bufio.Reader (draining >4 MiB lines without
// stalling or aborting), updates a StreamSummary non-destructively, and invokes onUpdate for events.
func ParseStream(r io.Reader, onUpdate func(StreamSummary)) (StreamSummary, error) {
	return ParseStreamWithObserver(r, onUpdate, nil)
}

// ParseStreamWithObserver reads NDJSON lines from r using a bounded bufio.Reader (draining >4 MiB lines
// without stalling or aborting), updates StreamSummary non-destructively, invokes onUpdate when usage/
// metadata updates occur, and invokes onEvent in real time as init/step_update/result events arrive.
func ParseStreamWithObserver(r io.Reader, onUpdate func(StreamSummary), onEvent func(StreamEvent, StreamSummary)) (StreamSummary, error) {
	br := bufio.NewReaderSize(r, streamReaderBufSize)

	var summary StreamSummary
	stepUsages := make(map[int]store.TokenUsage)
	stepDurations := make(map[int]float64)

	sumSteps := func() (store.TokenUsage, int64, float64) {
		var u store.TokenUsage
		var eff int64
		var d float64
		for _, su := range stepUsages {
			u.InputTokens += su.InputTokens
			u.OutputTokens += su.OutputTokens
			u.ThinkingTokens += su.ThinkingTokens
			u.CacheReadTokens += su.CacheReadTokens
			u.TotalTokens += su.TotalTokens
			eff += EffectiveTokenCount(su)
		}
		for _, sd := range stepDurations {
			d += sd
		}
		if agg := EffectiveTokenCount(u); agg > eff {
			eff = agg
		}
		return u, eff, d
	}

	processLine := func(raw []byte) {
		line := strings.TrimSpace(string(raw))
		if line == "" || !strings.HasPrefix(line, "{") {
			return
		}
		var ev StreamEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return
		}
		updated := false
		observed := false
		if ev.ConversationID != "" && summary.ConversationID == "" {
			summary.ConversationID = ev.ConversationID
			updated = true
		}

		switch ev.Event {
		case "init":
			updated = true
			observed = true
		case "step_update":
			if ev.StepUpdate != nil {
				observed = true
				su := ev.StepUpdate
				if su.ConversationID != "" && summary.ConversationID == "" {
					summary.ConversationID = su.ConversationID
				}
				if su.StepIndex > summary.MaxStepIndex {
					summary.MaxStepIndex = su.StepIndex
				}
				if hasUsage(su.Usage) {
					stepUsages[su.StepIndex] = mergeUsage(stepUsages[su.StepIndex], su.Usage)
					updated = true
				}
				if su.DurationSeconds > stepDurations[su.StepIndex] {
					stepDurations[su.StepIndex] = su.DurationSeconds
				}
				if updated {
					streamedUsage, streamedEff, streamedDur := sumSteps()
					summary.Usage = mergeUsage(summary.Usage, streamedUsage)
					summary.EffectiveTokens = maxInt64(summary.EffectiveTokens, maxInt64(streamedEff, EffectiveTokenCount(summary.Usage)))
					if streamedDur > summary.DurationSeconds {
						summary.DurationSeconds = streamedDur
					}
					if summary.MaxStepIndex > summary.NumTurns {
						summary.NumTurns = summary.MaxStepIndex
					}
				}
			}
		case "result":
			if ev.Result != nil {
				observed = true
				res := ev.Result
				summary.SawResult = true
				if res.ConversationID != "" {
					summary.ConversationID = res.ConversationID
				}
				summary.Status = res.Status
				summary.Response = res.Response
				summary.Error = res.Error
				summary.FinishedReason = res.FinishedReason
				if res.NumTurns > summary.NumTurns {
					summary.NumTurns = res.NumTurns
				}
				streamedUsage, streamedEff, streamedDur := sumSteps()
				if res.DurationSeconds > summary.DurationSeconds {
					summary.DurationSeconds = res.DurationSeconds
				} else if summary.DurationSeconds == 0 && streamedDur > 0 {
					summary.DurationSeconds = streamedDur
				}
				// Non-destructive merge: preserve reported TotalTokens separately while NEVER letting
				// a partial or zero result.usage erase previously observed streamed step_update totals.
				baseUsage := mergeUsage(summary.Usage, streamedUsage)
				if hasUsage(res.Usage) {
					summary.Usage = mergeUsage(baseUsage, res.Usage)
				} else {
					summary.Usage = baseUsage
				}
				resEff := EffectiveTokenCount(res.Usage)
				summary.EffectiveTokens = maxInt64(summary.EffectiveTokens, maxInt64(streamedEff, maxInt64(resEff, EffectiveTokenCount(summary.Usage))))
				updated = true
			}
		}

		if observed && onEvent != nil {
			onEvent(ev, summary)
		}
		if updated && onUpdate != nil {
			onUpdate(summary)
		}
	}

	for {
		raw, oversized, err := readBoundedLine(br, maxStreamLineBytes)
		if oversized {
			summary.OversizedLines++
		} else if len(raw) > 0 {
			processLine(raw)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return summary, nil
			}
			return summary, err
		}
	}
}

func hasUsage(u store.TokenUsage) bool {
	return u.InputTokens > 0 || u.OutputTokens > 0 || u.ThinkingTokens > 0 || u.CacheReadTokens > 0 || u.TotalTokens > 0
}

var (
	osQuotaErrorRE          = regexp.MustCompile(`(?i)(?:\b(?:disk|file\s*system|filesystem|fs|inode|storage|volume|block|user|group)\s+quota\b|\bedquot\b)`)
	nonProviderQuotaNoiseRE = regexp.MustCompile(`(?i)(?:` +
		`\b(?:config(?:uration)?|flag|option|field|schema|yaml|json|toml)\s+(?:parse|parsing|validation|syntax)\s+(?:error|failed|failure)\b|` +
		`\b(?:exceeded|exceeds)\s+(?:the\s+)?(?:max(?:imum)?|allowed)\s+(?:length|size|bytes|chars?|characters?|digits?|value|width|depth)\b|` +
		`\b(?:not|never|cannot|can't|must\s+not|should\s+not|will\s+not|won't|may\s+not|would\s+not|haven't|hasn't|didn't|don't|doesn't)\s+(?:be\s+|have\s+|been\s+|have\s+been\s+)?(?:exceeded|reached|hit|exhausted|depleted|surpassed|triggered|throttl(?:ed|ing))\b` +
		`)`)
	http429RE = regexp.MustCompile(`(?i)(?:\b(?:http(?:/[0-9.]+)?|status(?:\s+code)?|code|error|err|returned|got|received)\s*[:=]?\s*429\b|\b429\s*[:,-]?\s*(?:too\s+many\s+requests|resource[\s_-]?exhausted|rate[\s_-]?limit(?:ed)?|quota|error)\b|^\s*429\s*$)`)

	// Grammatical connectors for provider exhaustion messages (never an unbounded wildcard):
	// optional short scope ("for model gemini-4-neon", "for this project", "per minute")
	// + optional affirmative copula/passive auxiliary ("is", "was", "has been", "have been", "got")
	// + tight separator before the exhaustion state verb.
	providerQuotaRE = regexp.MustCompile(`(?i)(?:` +
		`\bresource[\s_-]?exhausted\b|` +
		`\btoo\s+many\s+requests\b|` +
		`\brate[\s_-]?limited\b|` +
		`\busage[\s_-]?limited\b|` +
		`\bquota[\s_-]?(?:exceeded|exhausted|depleted)\b|` +
		`\brate[\s_-]?limits?\b(?:\s+(?:for|on|of|in|per)\s+(?:(?:this|the|your|my|our|current|active)\s+)?(?:(?:model|project|account|org|organization|user|workspace|key|api|tier|plan|tenant|endpoint|region|service|minute|hour|day|month|second|token|request)s?(?:\s+[a-z0-9][a-z0-9._:@/-]*)?|[a-z0-9][a-z0-9._:@/-]*))?(?:\s+(?:is|was|were|has\s+been|have\s+been|had\s+been|been|got))?(?:[\s_-]+|:\s*)(?:exceeded|reached|hit|exhausted|triggered|throttl(?:ed|ing))\b|` +
		`\b(?:(?:api|model|token|request|billing|daily|minute|monthly|current|free|account|project|org|organization)\s+)?quota\b(?:\s+(?:for|on|of|in|per)\s+(?:(?:this|the|your|my|our|current|active)\s+)?(?:(?:model|project|account|org|organization|user|workspace|key|api|tier|plan|tenant|endpoint|region|service|minute|hour|day|month|second|token|request)s?(?:\s+[a-z0-9][a-z0-9._:@/-]*)?|[a-z0-9][a-z0-9._:@/-]*))?(?:\s+(?:is|was|were|has\s+been|have\s+been|had\s+been|been|got))?(?:[\s_-]+|:\s*)(?:exceeded|exhausted|reached|hit|depleted|spent|used\s+up)\b|` +
		`\busage[\s_-]?limits?\b(?:\s+(?:for|on|of|in|per)\s+(?:(?:this|the|your|my|our|current|active)\s+)?(?:(?:model|project|account|org|organization|user|workspace|key|api|tier|plan|tenant|endpoint|region|service|minute|hour|day|month|second|token|request)s?(?:\s+[a-z0-9][a-z0-9._:@/-]*)?|[a-z0-9][a-z0-9._:@/-]*))?(?:\s+(?:is|was|were|has\s+been|have\s+been|had\s+been|been|got))?(?:[\s_-]+|:\s*)(?:exceeded|reached|hit|exhausted|triggered)\b|` +
		`\bthrottl(?:ed|ing)\s+(?:due\s+to|by|from|because\s+of)\s+(?:(?:the|your|my|our|its|their|this|a|an)\s+)?(?:(?:api|model|token|request|account|project|org|organization)\s+){0,2}(?:rate[\s_-]?limits?|quota|usage[\s_-]?limits?)\b|` +
		`\b(?:exceeded|reached|hit|exhausted|depleted|surpassed)\s+(?:(?:the|your|my|our|its|their|this|a|an)\s+)?(?:(?:current|daily|monthly|hourly|minute|per[\s_-]?minute|api|model|token|request|billing|plan|account|free|tier|project|org|organization)\s+){0,3}(?:rate[\s_-]?limits?|quota|usage[\s_-]?limits?)\b` +
		`)`)
)

// IsQuotaError returns true when stream result error or stderr indicates genuine provider
// HTTP 429 / rate-limiting / API quota exhaustion (excluding arbitrary numbers like 14290,
// OS filesystem errors like "disk quota exceeded", and config/schema parse/validation errors).
func IsQuotaError(summary StreamSummary, stderrText string) bool {
	if summary.SawResult && strings.EqualFold(summary.Status, "SUCCESS") && strings.TrimSpace(summary.Error) == "" {
		return false
	}
	reasonUpper := strings.ToUpper(strings.TrimSpace(summary.FinishedReason))
	switch reasonUpper {
	case "USAGE_LIMITED", "RESOURCE_EXHAUSTED", "RATE_LIMITED":
		return true
	}

	combined := summary.Error + "\n" + summary.FinishedReason + "\n" + stderrText
	if strings.TrimSpace(combined) == "" {
		return false
	}

	for _, line := range strings.Split(combined, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if osQuotaErrorRE.MatchString(trimmed) || nonProviderQuotaNoiseRE.MatchString(trimmed) {
			continue
		}
		if http429RE.MatchString(trimmed) || providerQuotaRE.MatchString(trimmed) {
			return true
		}
	}
	return false
}
