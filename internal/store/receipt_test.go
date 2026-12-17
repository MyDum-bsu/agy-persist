package store

import "testing"

func TestImmutableWaveReceiptSurvivesRecovery(t *testing.T) {
	s, g := newTestRun(t, 0)
	model := "observed-model"
	included := false
	zero, output, total := int64(0), int64(12), int64(37)
	r := WaveReceipt{GoalID: g.ID, RunGen: g.RunGen, WaveNum: g.CurrentWave, CLIVersion: "v", RequestedModel: "requested", ObservedModel: &model, UsageEvidence: "observed", ThinkingIncludedInOutput: &included, CacheReadTokens: &zero, OutputTokens: &output, TotalTokens: &total, BudgetEffectiveTokens: 37, TailBytes: 16, ExecutionOutcome: "success", ArtifactVerdict: "pass"}
	if err := s.RecordWaveReceipt(r); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordWaveReceipt(WaveReceipt{GoalID: g.ID, RunGen: g.RunGen, WaveNum: g.CurrentWave, UsageEvidence: "missing", ExecutionOutcome: "recovered"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetWaveReceipt(g.ID, g.RunGen, g.CurrentWave)
	if err != nil || got.SchemaVersion != 1 || got.NormalizationVersion != 1 || got.CreatedAt == "" || got.UsageEvidence != "observed" || got.ObservedModel == nil || *got.ObservedModel != model || got.ObservedEffort != nil || got.InputTokens != nil || got.CacheReadTokens == nil || *got.CacheReadTokens != 0 || got.OutputTokens == nil || *got.OutputTokens != output || got.TotalTokens == nil || *got.TotalTokens != total || got.ThinkingIncludedInOutput == nil || *got.ThinkingIncludedInOutput || got.BudgetEffectiveTokens != 37 || got.ExecutionOutcome != "success" {
		t.Fatalf("receipt overwritten or missing nullability: %+v %v", got, err)
	}
}

func TestNormalizeOutputTokensTriState(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		included             *bool
		thinking, non, total int64
	}{{&yes, 3, 7, 10}, {&yes, 15, 0, 10}, {&no, 3, 10, 13}, {nil, 3, 10, 10}} {
		output := int64(10)
		n, total := NormalizeOutputTokens(&output, &tc.thinking, tc.included)
		if n == nil || total == nil || *n != tc.non || *total != tc.total || output != 10 {
			t.Fatalf("normalization %v: %v %v", tc, n, total)
		}
	}
	if non, total := NormalizeOutputTokens(nil, nil, nil); non != nil || total != nil {
		t.Fatal("missing telemetry invented")
	}
}
