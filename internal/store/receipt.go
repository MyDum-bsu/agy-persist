package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

const waveReceiptsDDL = `
CREATE TABLE wave_receipts (
 goal_id TEXT NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
 run_gen INTEGER NOT NULL, wave_num INTEGER NOT NULL,
 schema_version INTEGER NOT NULL DEFAULT 1, normalization_version INTEGER NOT NULL DEFAULT 1,
 cli_version TEXT NOT NULL, requested_model TEXT NOT NULL, requested_effort TEXT NOT NULL,
 observed_model TEXT, observed_effort TEXT, transport_capability TEXT NOT NULL, tool_schema_digest TEXT NOT NULL,
 execution_outcome TEXT NOT NULL, artifact_verdict TEXT NOT NULL, usage_evidence TEXT NOT NULL,
 thinking_included_in_output INTEGER, prefix_digest TEXT NOT NULL, tail_bytes INTEGER NOT NULL,
 input_tokens INTEGER, cache_read_tokens INTEGER, output_tokens INTEGER, thinking_tokens INTEGER, total_tokens INTEGER,
 budget_effective_tokens INTEGER NOT NULL, reset_reason TEXT NOT NULL, created_at TEXT NOT NULL,
 UNIQUE(goal_id, run_gen, wave_num)
);`

// WaveReceipt preserves raw observations. A nil counter is not a measured zero.
type WaveReceipt struct {
	GoalID                   string  `json:"goal_id"`
	RunGen                   int64   `json:"run_gen"`
	WaveNum                  int     `json:"wave_num"`
	SchemaVersion            int     `json:"schema_version"`
	NormalizationVersion     int     `json:"normalization_version"`
	CLIVersion               string  `json:"cli_version"`
	RequestedModel           string  `json:"requested_model"`
	RequestedEffort          string  `json:"requested_effort"`
	ObservedModel            *string `json:"observed_model"`
	ObservedEffort           *string `json:"observed_effort"`
	TransportCapability      string  `json:"transport_capability"`
	ToolSchemaDigest         string  `json:"tool_schema_digest"`
	ExecutionOutcome         string  `json:"execution_outcome"`
	ArtifactVerdict          string  `json:"artifact_verdict"`
	UsageEvidence            string  `json:"usage_evidence"`
	ThinkingIncludedInOutput *bool   `json:"thinking_included_in_output"`
	PrefixDigest             string  `json:"prefix_digest"`
	TailBytes                int     `json:"tail_bytes"`
	InputTokens              *int64  `json:"input_tokens"`
	CacheReadTokens          *int64  `json:"cache_read_tokens"`
	OutputTokens             *int64  `json:"output_tokens"`
	ThinkingTokens           *int64  `json:"thinking_tokens"`
	TotalTokens              *int64  `json:"total_tokens"`
	BudgetEffectiveTokens    int64   `json:"budget_effective_tokens"`
	ResetReason              string  `json:"reset_reason"`
	CreatedAt                string  `json:"created_at"`
}

// NormalizeOutputTokens never invents a thinking count when the provider
// doesn't expose one, or combines two counters with unknown overlap.
func NormalizeOutputTokens(output, thinking *int64, thinkingIncluded *bool) (nonThinking, totalOutput *int64) {
	if output == nil || thinking == nil || thinkingIncluded == nil {
		return output, output
	}
	if *thinkingIncluded {
		n := max(int64(0), *output-*thinking)
		return &n, output
	}
	total := *output + *thinking
	return output, &total
}

const receiptColumns = `goal_id, run_gen, wave_num, schema_version, normalization_version, cli_version,
 requested_model, requested_effort, observed_model, observed_effort, transport_capability, tool_schema_digest,
 execution_outcome, artifact_verdict, usage_evidence, thinking_included_in_output, prefix_digest, tail_bytes,
 input_tokens, cache_read_tokens, output_tokens, thinking_tokens, total_tokens, budget_effective_tokens, reset_reason, created_at`

// RecordWaveReceipt is first-writer-wins. Recovery annotations belong in events.
func (s *Store) RecordWaveReceipt(r WaveReceipt) error {
	if r.GoalID == "" || r.RunGen <= 0 || r.WaveNum <= 0 {
		return ErrStaleGeneration
	}
	if r.CreatedAt == "" {
		r.CreatedAt = nowUTC()
	}
	if r.UsageEvidence == "" {
		r.UsageEvidence = "missing"
	}
	switch r.UsageEvidence {
	case "observed", "partial", "missing":
	default:
		return fmt.Errorf("invalid usage evidence %q", r.UsageEvidence)
	}
	return s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `INSERT OR IGNORE INTO wave_receipts (`+receiptColumns+`)
		 VALUES(?,?,?,1,1,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, r.GoalID, r.RunGen, r.WaveNum, r.CLIVersion,
			r.RequestedModel, r.RequestedEffort, r.ObservedModel, r.ObservedEffort, r.TransportCapability, r.ToolSchemaDigest,
			r.ExecutionOutcome, r.ArtifactVerdict, r.UsageEvidence, r.ThinkingIncludedInOutput, r.PrefixDigest, r.TailBytes,
			r.InputTokens, r.CacheReadTokens, r.OutputTokens, r.ThinkingTokens, r.TotalTokens, r.BudgetEffectiveTokens, r.ResetReason, r.CreatedAt)
		return err
	})
}

func (s *Store) GetWaveReceipt(goalID string, runGen int64, waveNum int) (*WaveReceipt, error) {
	if s.empty {
		return nil, ErrNotFound
	}
	var r WaveReceipt
	err := s.db.QueryRow(`SELECT `+receiptColumns+` FROM wave_receipts WHERE goal_id=? AND run_gen=? AND wave_num=?`, goalID, runGen, waveNum).Scan(
		&r.GoalID, &r.RunGen, &r.WaveNum, &r.SchemaVersion, &r.NormalizationVersion, &r.CLIVersion,
		&r.RequestedModel, &r.RequestedEffort, &r.ObservedModel, &r.ObservedEffort, &r.TransportCapability, &r.ToolSchemaDigest,
		&r.ExecutionOutcome, &r.ArtifactVerdict, &r.UsageEvidence, &r.ThinkingIncludedInOutput, &r.PrefixDigest, &r.TailBytes,
		&r.InputTokens, &r.CacheReadTokens, &r.OutputTokens, &r.ThinkingTokens, &r.TotalTokens, &r.BudgetEffectiveTokens, &r.ResetReason, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}
