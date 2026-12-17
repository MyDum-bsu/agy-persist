package supervisor

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"agy-persistent/internal/safety"
	"agy-persistent/internal/store"
)

func newWaveReceipt(g *store.Goal, w *store.Wave, prompt string) store.WaveReceipt {
	prefix := BuildStaticPrefix(g)
	return store.WaveReceipt{
		GoalID: g.ID, RunGen: w.RunGen, WaveNum: w.WaveNum,
		SchemaVersion: 1, NormalizationVersion: 1,
		RequestedModel: safety.SanitizeText(g.Model), RequestedEffort: safety.SanitizeText(strings.TrimSpace(g.Effort)),
		CLIVersion: "unknown", TransportCapability: "stream-json",
		PrefixDigest:  fmt.Sprintf("%x", sha256.Sum256([]byte(prefix))),
		TailBytes:     len(strings.TrimPrefix(prompt, prefix)),
		UsageEvidence: "missing", ExecutionOutcome: "missing_terminal", ArtifactVerdict: "not_run",
	}
}

func safeObservation(value *string) *string {
	if value == nil {
		return nil
	}
	s := safety.SanitizeText(*value)
	return &s
}

// Observations come only from the stream. Never launch the configured host
// again for --version or use requested settings as evidence of the route.
func observeExecution(r *store.WaveReceipt, summary StreamSummary, classification ExecutionClassification) {
	r.ExecutionOutcome = classification.ExecutionOutcome
	if summary.CLIVersion != "" {
		r.CLIVersion = safety.SanitizeText(summary.CLIVersion)
	}
	r.ToolSchemaDigest = safety.SanitizeText(summary.ToolSchemaDigest)
	r.ObservedModel = safeObservation(summary.ObservedModel)
	r.ObservedEffort = safeObservation(summary.ObservedEffort)
	if summary.UsageEvidence != "" {
		r.UsageEvidence = summary.UsageEvidence
	}
	// Keep raw nullable observations for store.NormalizeOutputTokens. The
	// conservative budget watermark is a different quantity, not a raw total.
	r.InputTokens, r.OutputTokens = summary.InputTokens, summary.OutputTokens
	r.ThinkingTokens, r.CacheReadTokens = summary.ThinkingTokens, summary.CacheReadTokens
	r.TotalTokens = summary.TotalTokens
	r.ThinkingIncludedInOutput = summary.ThinkingIncludedInOutput
	r.BudgetEffectiveTokens = summary.EffectiveTokens
}

// FinishWave and the immutable receipt are separate ledger operations. On a
// crash, retain the last durable usage without inventing zero observations.
// INSERT OR IGNORE protects an already-recorded (and possibly richer) receipt.
func (s *Supervisor) recordInterruptedReceipt(g *store.Goal, w *store.Wave) error {
	r := newWaveReceipt(g, w, "")
	r.ResetReason = "interrupted"
	if w.Status != store.WaveActive && w.HandoffReason != "" {
		r.ResetReason = safety.SanitizeText(w.HandoffReason)
	}
	// A crash may fall between the wave transaction and the receipt write.
	// Infer only outcomes proved by that transaction, not by a passing Stop.
	switch {
	case w.VerifyPassed:
		r.ExecutionOutcome, r.ArtifactVerdict = "success", "pass"
	case w.Status == store.WaveUsageLimited:
		r.ExecutionOutcome = "quota_limited"
	case w.Status == store.WaveInterrupted && (w.HandoffReason == "user_canceled" || w.HandoffReason == store.StatusCanceled || w.HandoffReason == store.StatusPaused):
		r.ExecutionOutcome = "canceled"
	case w.Status == store.WaveRotated || w.Status == store.WaveCompleted && w.HandoffReason == "outer_verify_fail":
		r.ExecutionOutcome, r.ArtifactVerdict = "success", "fail"
		if w.TerminationReason == "MAX_INVOCATIONS" || w.TerminationReason == "STOP_WAVE_ROTATION" {
			r.ExecutionOutcome = "wave_rotated"
		}
	case w.Status == store.WaveFailed:
		switch w.HandoffReason {
		case "launch_failed", "timeout", "malformed_stream", "nonzero_exit", "provider_error", "unattributable_usage":
			r.ExecutionOutcome = w.HandoffReason
		}
	}
	r.BudgetEffectiveTokens = w.EffectiveTokens
	counter := func(n int64) *int64 {
		if n == 0 {
			return nil
		}
		r.UsageEvidence = "partial"
		return &n
	}
	r.InputTokens, r.OutputTokens = counter(w.InputTokens), counter(w.OutputTokens)
	r.ThinkingTokens, r.CacheReadTokens = counter(w.ThinkingTokens), counter(w.CacheReadTokens)
	r.TotalTokens = counter(w.TotalTokens)
	return s.Store.RecordWaveReceipt(r)
}
