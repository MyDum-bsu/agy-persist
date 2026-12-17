package supervisor

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agy-persistent/internal/store"
)

func TestImmutableWaveReceiptPreservesObservations(t *testing.T) {
	st, g := testGoal(t, store.CreateGoalParams{VerifyCmd: "true", Model: "requested", Effort: "requested-effort"})
	gen, _, err := st.StartSupervisorRun(g.ID, os.Getpid(), currentProcessGroupID(), "")
	if err != nil {
		t.Fatal(err)
	}
	w, err := st.StartWave(g.ID, gen)
	if err != nil {
		t.Fatal(err)
	}
	summary := parseTestStream(t, `{"event":"init","init":{"cli_version":"1.2.3","tool_schema_digest":"digest","model":"observed"}}
{"event":"result","result":{"status":"SUCCESS","effort":"observed-effort","usage":{"input_tokens":0,"output_tokens":6,"thinking_tokens":2,"thinking_included_in_output":false,"total_tokens":8}}}`)
	prompt := renderWavePrompt(g, nil)
	r := newWaveReceipt(g, w, prompt)
	observeExecution(&r, summary, ClassifyExecution(ExecOutcomeInput{}, summary, g))
	r.ResetReason, r.ArtifactVerdict = "verified", "pass"
	if err := st.RecordWaveReceipt(r); err != nil {
		t.Fatal(err)
	}
	if err := New(st, nil).recordInterruptedReceipt(g, w); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetWaveReceipt(g.ID, gen, 1)
	if err != nil {
		t.Fatal(err)
	}
	prefix := BuildStaticPrefix(g)
	if got.ExecutionOutcome != "success" || got.ResetReason != "verified" || got.ArtifactVerdict != "pass" || got.CLIVersion != "1.2.3" || got.ToolSchemaDigest != "digest" || got.TransportCapability != "stream-json" || got.PrefixDigest != fmt.Sprintf("%x", sha256.Sum256([]byte(prefix))) || got.TailBytes != len(prompt)-len(prefix) {
		t.Fatalf("wrong or overwritten receipt: %+v", got)
	}
	if got.RequestedModel != g.Model || got.RequestedEffort != g.Effort || got.ObservedModel == nil || *got.ObservedModel != "observed" || got.ObservedEffort == nil || *got.ObservedEffort != "observed-effort" {
		t.Fatalf("lost route evidence: %+v", got)
	}
	if got.UsageEvidence != "observed" || got.InputTokens == nil || *got.InputTokens != 0 || got.OutputTokens == nil || *got.OutputTokens != 6 || got.ThinkingTokens == nil || *got.ThinkingTokens != 2 || got.ThinkingIncludedInOutput == nil || *got.ThinkingIncludedInOutput || got.CacheReadTokens != nil || got.TotalTokens == nil || *got.TotalTokens != 8 || got.BudgetEffectiveTokens != 8 {
		t.Fatalf("lost nullable counters: %+v", got)
	}
}

func TestStaleHandoffRebuildsDiskEvidenceAndSanitizesMission(t *testing.T) {
	st, g := testGoal(t, store.CreateGoalParams{Objective: "do work API_KEY=objectiveCanary", VerifyCmd: "private-command", Deliverables: []string{"out"}, UseNativeGoal: true})
	sup := New(st, nil)
	state, err := store.ResolveStateDir()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	stale, err := sup.saveHandoff(ctx, state, g.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	stale.NextAction = "stale payload"
	if err := store.SaveHandoffSnapshot(state, *stale); err != nil {
		t.Fatal(err)
	}
	if err := st.LogEvent(g.ID, 0, "attempt", "new head", map[string]any{"attempt_id": "new-attempt"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.LoadValidatedHandoffSnapshot(state, g.ID); !errors.Is(err, store.ErrStaleHandoff) {
		t.Fatalf("stale head: %v", err)
	}
	if err := os.WriteFile(filepath.Join(g.Cwd, "out"), []byte("after"), 0600); err != nil {
		t.Fatal(err)
	}
	prompt, err := sup.wavePrompt(ctx, state, g)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(prompt, "/goal\n") || !strings.Contains(prompt, "DATA_ONLY\n") || !json.Valid([]byte(strings.TrimPrefix(prompt, BuildStaticPrefix(g)))) {
		t.Fatalf("invalid mission: %s", prompt)
	}
	for _, secret := range []string{"stale payload", "objectiveCanary", g.VerifyCmd} {
		if strings.Contains(prompt, secret) {
			t.Fatalf("stale/unsafe mission: %q", prompt)
		}
	}
	fresh, err := st.LoadValidatedHandoffSnapshot(state, g.ID)
	if err != nil || fresh.AttemptID != "new-attempt" || fresh.ArtifactDigests["out"] != fmt.Sprintf("%x", sha256.Sum256([]byte("after"))) || !strings.Contains(prompt, fresh.ArtifactDigests["out"]) {
		t.Fatalf("failed to revalidate disk: %+v, %v", fresh, err)
	}
}
