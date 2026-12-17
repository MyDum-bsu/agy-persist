package supervisor

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"

	"agy-persistent/internal/store"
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
	ConversationID   string `json:"conversation_id"`
	Model            string `json:"model"`
	Effort           string `json:"effort"`
	CLIVersion       string `json:"cli_version"`
	Version          string `json:"version"`
	ToolSchemaDigest string `json:"tool_schema_digest"`
	Cwd              string `json:"cwd"`
	PermissionMode   string `json:"permission_mode"`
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
	ConversationID           string           `json:"conversation_id"`
	Model                    string           `json:"model"`
	Effort                   string           `json:"effort"`
	ThinkingIncludedInOutput *bool            `json:"thinking_included_in_output"`
	Status                   string           `json:"status"`
	Response                 string           `json:"response"`
	Error                    string           `json:"error"`
	DurationSeconds          float64          `json:"duration_seconds"`
	NumTurns                 int              `json:"num_turns"`
	Usage                    store.TokenUsage `json:"usage"`
	FinishedReason           string           `json:"finished_reason"`
}

// StreamSummary aggregates parsed NDJSON events for a single wave.
type StreamSummary struct {
	ConversationID           string
	Status                   string
	Response                 string
	Error                    string
	FinishedReason           string
	NumTurns                 int
	DurationSeconds          float64
	Usage                    store.TokenUsage
	EffectiveTokens          int64
	SawResult                bool
	MaxStepIndex             int
	OversizedLines           int
	ScanErr                  error
	MalformedTerminal        bool
	OversizedTerminal        bool
	ConflictingResults       bool
	InitConvID               string
	ResultConvID             string
	ObservedModel            *string
	ObservedEffort           *string
	CLIVersion               string
	ToolSchemaDigest         string
	InputTokens              *int64
	OutputTokens             *int64
	ThinkingTokens           *int64
	CacheReadTokens          *int64
	TotalTokens              *int64
	UsageEvidence            string
	ThinkingIncludedInOutput *bool
	// Higher-priority terminal signals cannot be undone by a conflicting
	// later result. Keep these separate from the last event's raw fields.
	sawCancel bool
	sawQuota  bool
}

// Shadow usage only on the wire. The event API still exposes TokenUsage,
// while the receipt can distinguish an explicit zero from an absent key.
type usageFields map[string]json.RawMessage

type wireResult struct {
	ResultEvent
	Fields usageFields `json:"usage"`
}

type wireEvent struct {
	StreamEvent
	Step *struct {
		StepUpdateEvent
		Fields usageFields `json:"usage"`
	} `json:"step_update"`
	Terminal *wireResult `json:"result"`
}

func (s *StreamSummary) observeUsage(fields usageFields, u *store.TokenUsage) {
	if len(fields) == 0 {
		return
	}
	if s.UsageEvidence == "missing" {
		s.UsageEvidence = "partial"
	}
	for _, field := range []struct {
		name     string
		value    *int64
		observed **int64
	}{
		{"input_tokens", &u.InputTokens, &s.InputTokens},
		{"output_tokens", &u.OutputTokens, &s.OutputTokens},
		{"thinking_tokens", &u.ThinkingTokens, &s.ThinkingTokens},
		{"cache_read_tokens", &u.CacheReadTokens, &s.CacheReadTokens},
		{"total_tokens", &u.TotalTokens, &s.TotalTokens},
	} {
		raw, ok := fields[field.name]
		if !ok || string(raw) == "null" {
			continue
		}
		if json.Unmarshal(raw, field.value) != nil || *field.value < 0 {
			s.MalformedTerminal = true
			*field.value = 0
			continue
		}
		*field.observed = field.value
	}
	if raw, ok := fields["thinking_included_in_output"]; ok && string(raw) != "null" {
		var included bool
		if json.Unmarshal(raw, &included) != nil {
			s.MalformedTerminal = true
		} else {
			s.ThinkingIncludedInOutput = &included
		}
	}
}

// Take pointers into a copy: later events must not mutate an earlier callback's snapshot.
func (s *StreamSummary) publishUsage() {
	u := s.Usage
	if s.InputTokens != nil {
		s.InputTokens = &u.InputTokens
	}
	if s.OutputTokens != nil {
		s.OutputTokens = &u.OutputTokens
	}
	if s.ThinkingTokens != nil {
		s.ThinkingTokens = &u.ThinkingTokens
	}
	if s.CacheReadTokens != nil {
		s.CacheReadTokens = &u.CacheReadTokens
	}
	if s.TotalTokens != nil {
		s.TotalTokens = &u.TotalTokens
	}
	if hasAttributableCounters(*s) {
		s.UsageEvidence = "observed"
	}
}

func (s *StreamSummary) observeRoute(model, effort string) {
	if model != "" {
		s.ObservedModel = &model
	}
	if effort != "" {
		s.ObservedEffort = &effort
	}
}

func (s *StreamSummary) conversation(outer, inner string) string {
	if inner == "" {
		return outer
	}
	if outer != "" && outer != inner {
		s.MalformedTerminal = true
	}
	return inner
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
		if sliceErr == bufio.ErrBufferFull {
			continue
		}
		if sliceErr == io.EOF {
			if oversized {
				return nil, true, io.EOF
			}
			return buf.Bytes(), false, io.EOF
		}
		return buf.Bytes(), oversized, sliceErr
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

	summary := StreamSummary{UsageEvidence: "missing"}
	var firstResult *wireResult
	assistantTurns := make(map[int]bool)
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
		line := bytes.TrimSpace(raw)
		if len(line) == 0 {
			return
		}
		if line[0] != '{' {
			if line[0] == '[' || bytes.Contains(line, []byte(`"event"`)) || bytes.Contains(line, []byte(`"result"`)) {
				summary.MalformedTerminal = true
			}
			return
		}
		var wire wireEvent
		if !utf8.Valid(line) || json.Unmarshal(line, &wire) != nil {
			summary.MalformedTerminal = true
			return
		}
		ev := wire.StreamEvent
		if wire.Step != nil {
			ev.StepUpdate = &wire.Step.StepUpdateEvent
		}
		if wire.Terminal != nil {
			ev.Result = &wire.Terminal.ResultEvent
		}
		if (ev.Event == "result") != (ev.Result != nil) {
			summary.MalformedTerminal = true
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
			id := ev.ConversationID
			if ev.Init != nil {
				id = summary.conversation(id, ev.Init.ConversationID)
				summary.observeRoute(ev.Init.Model, ev.Init.Effort)
				summary.CLIVersion = ev.Init.CLIVersion
				if summary.CLIVersion == "" {
					summary.CLIVersion = ev.Init.Version
				}
				summary.ToolSchemaDigest = ev.Init.ToolSchemaDigest
			}
			summary.InitConvID = summary.conversation(summary.InitConvID, id)
			if summary.ConversationID == "" {
				summary.ConversationID = id
			}
			updated = true
			observed = true
		case "step_update":
			if ev.StepUpdate != nil {
				observed = true
				su := ev.StepUpdate
				summary.observeUsage(wire.Step.Fields, &su.Usage)
				// A tool index is not evidence that an assistant turn ran.
				if isAssistantStepType(su.StepType) && !assistantTurns[su.StepIndex] {
					assistantTurns[su.StepIndex] = true
					summary.NumTurns = max(summary.NumTurns, len(assistantTurns))
					updated = true
				}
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
				}
			}
		case "result":
			if ev.Result != nil {
				observed = true
				res := ev.Result
				summary.observeUsage(wire.Terminal.Fields, &res.Usage)
				if res.ThinkingIncludedInOutput != nil {
					summary.ThinkingIncludedInOutput = res.ThinkingIncludedInOutput
				}
				summary.observeRoute(res.Model, res.Effort)
				id := summary.conversation(ev.ConversationID, res.ConversationID)
				if firstResult == nil {
					firstResult = wire.Terminal
				} else if id != summary.ResultConvID || !reflect.DeepEqual(firstResult, wire.Terminal) {
					summary.ConflictingResults = true
				}
				summary.SawResult = true
				summary.ResultConvID = id
				if id != "" {
					summary.ConversationID = id
				}
				summary.Status = res.Status
				summary.Response = res.Response
				summary.Error = res.Error
				summary.FinishedReason = res.FinishedReason
				summary.sawCancel = summary.sawCancel || userCanceled(res.FinishedReason) || userCanceled(res.Status)
				summary.sawQuota = IsQuotaError(summary, "")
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

		summary.publishUsage()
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
			// The dropped suffix could have contained a terminal payload.
			summary.OversizedTerminal = true
		} else if len(raw) > 0 {
			processLine(raw)
		}
		if err != nil {
			if err == io.EOF {
				return summary, nil
			}
			summary.ScanErr = err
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
	if summary.sawQuota {
		return true
	}
	for _, field := range []string{summary.Status, summary.FinishedReason} {
		switch strings.ToUpper(strings.TrimSpace(field)) {
		case "429", "USAGE_LIMITED", "RESOURCE_EXHAUSTED", "RATE_LIMITED":
			return true
		}
	}
	if summary.SawResult && strings.EqualFold(summary.Status, "SUCCESS") && strings.TrimSpace(summary.Error) == "" {
		return false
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
