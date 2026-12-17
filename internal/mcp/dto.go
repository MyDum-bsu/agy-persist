package mcp

import (
	"errors"
	"fmt"
	"strings"

	"agy-persistent/internal/safety"
	"agy-persistent/internal/store"
)

// These are output allowlists shared by the CLI and MCP. Never embed a store
// row: a future ledger column must not automatically become a public field.
type SafeGoalDTO struct {
	ID                      string   `json:"id"`
	Name                    string   `json:"name"`
	Objective               string   `json:"objective"`
	Cwd                     string   `json:"cwd"`
	ExecutionMode           string   `json:"execution_mode"`
	ContractDigest          string   `json:"contract_digest"`
	ArmedAtUnixNS           int64    `json:"armed_at_unix_ns,omitempty"`
	SettlementEpoch         int64    `json:"settlement_epoch"`
	ActiveLeaseBaseWallSec  float64  `json:"active_lease_base_wall_sec"`
	ActiveLeaseStartedAt    string   `json:"active_lease_started_at,omitempty"`
	ActiveLeaseDeadlineAt   string   `json:"active_lease_deadline_at,omitempty"`
	ActiveLeaseGen          int64    `json:"active_lease_gen,omitempty"`
	AdmissionIntentID       string   `json:"admission_intent_id,omitempty"`
	AdmissionPrevGen        int64    `json:"admission_prev_gen"`
	AdmissionExpiresAt      string   `json:"admission_expires_at,omitempty"`
	UnknownProgressStreak   int      `json:"unknown_progress_streak"`
	Deliverables            []string `json:"deliverables"`
	Model                   string   `json:"model"`
	Effort                  string   `json:"effort"`
	UseNativeGoal           bool     `json:"use_native_goal"`
	Yolo                    bool     `json:"yolo"`
	YoloExplicit            bool     `json:"yolo_explicit"`
	AgyBin                  string   `json:"agy_bin"`
	MaxWaves                int      `json:"max_waves"`
	MaxContinuationsPerWave int      `json:"max_continuations_per_wave"`
	MaxNoProgress           int      `json:"max_no_progress"`
	VerifyTimeoutSec        int      `json:"verify_timeout_sec"`
	WaveTimeoutSec          int      `json:"wave_timeout_sec"`
	WallBudgetSec           int      `json:"wall_budget_sec"`
	TokenBudget             int64    `json:"token_budget"`
	MaskBytes               int      `json:"mask_bytes"`
	QuotaBackoffMS          int64    `json:"quota_backoff_ms"`
	MaxQuotaWaits           int      `json:"max_quota_waits"`
	Status                  string   `json:"status"`
	CurrentWave             int      `json:"current_wave"`
	NoProgressStreak        int      `json:"no_progress_streak"`
	LastErrorHash           string   `json:"last_error_hash"`
	LastErrorTail           string   `json:"last_error_tail"`
	LastWorkspaceFP         string   `json:"last_workspace_fp"`
	LastVerifyStatus        string   `json:"last_verify_status"`
	LastVerifyExitCode      int      `json:"last_verify_exit_code"`
	LastVerifySummary       string   `json:"last_verify_summary"`
	FalseDoneIntercepts     int      `json:"false_done_intercepts"`
	MaskedToolOutputs       int      `json:"masked_tool_outputs"`
	MaskedBytesSaved        int64    `json:"masked_bytes_saved"`
	QuotaWaits              int      `json:"quota_waits"`
	InputTokens             int64    `json:"input_tokens"`
	OutputTokens            int64    `json:"output_tokens"`
	ThinkingTokens          int64    `json:"thinking_tokens"`
	CacheReadTokens         int64    `json:"cache_read_tokens"`
	TotalTokens             int64    `json:"total_tokens"`
	EffectiveTokens         int64    `json:"effective_tokens"`
	CacheHitPct             float64  `json:"cache_hit_pct"`
	WallSeconds             float64  `json:"wall_seconds"`
	RunGen                  int64    `json:"run_gen"`
	SupervisorPID           int      `json:"supervisor_pid,omitempty"`
	SupervisorPGID          int      `json:"supervisor_pgid,omitempty"`
	CreatedAt               string   `json:"created_at"`
	UpdatedAt               string   `json:"updated_at"`
	CompletedAt             string   `json:"completed_at,omitempty"`
}

type SafeWaveDTO struct {
	ID                int64   `json:"id"`
	GoalID            string  `json:"goal_id"`
	WaveNum           int     `json:"wave_num"`
	RunGen            int64   `json:"run_gen"`
	ConversationID    string  `json:"conversation_id"`
	PID               int     `json:"pid"`
	ChildPID          int     `json:"child_pid"`
	ChildPGID         int     `json:"child_pgid"`
	VerifyPID         int     `json:"verify_pid,omitempty"`
	VerifyPGID        int     `json:"verify_pgid,omitempty"`
	LastStopAttemptID string  `json:"last_stop_attempt_id,omitempty"`
	LastStopTurns     int     `json:"last_stop_turns"`
	LastStopFP        string  `json:"last_stop_fp,omitempty"`
	LastStopErrorHash string  `json:"last_stop_error_hash,omitempty"`
	Status            string  `json:"status"`
	HandoffReason     string  `json:"handoff_reason"`
	TerminationReason string  `json:"termination_reason"`
	HookContinuations int     `json:"hook_continuations"`
	HookVerifyPassed  bool    `json:"hook_verify_passed"`
	NumTurns          int     `json:"num_turns"`
	InputTokens       int64   `json:"input_tokens"`
	OutputTokens      int64   `json:"output_tokens"`
	ThinkingTokens    int64   `json:"thinking_tokens"`
	CacheReadTokens   int64   `json:"cache_read_tokens"`
	TotalTokens       int64   `json:"total_tokens"`
	EffectiveTokens   int64   `json:"effective_tokens"`
	DurationSeconds   float64 `json:"duration_seconds"`
	VerifyPassed      bool    `json:"verify_passed"`
	Error             string  `json:"error,omitempty"`
	StartedAt         string  `json:"started_at"`
	EndedAt           string  `json:"ended_at,omitempty"`
}

// The opaque data_json blob in historical events can contain arbitrary nested
// command strings and capabilities. It is not part of the display contract.
type SafeEventDTO struct {
	ID        int64  `json:"id"`
	GoalID    string `json:"goal_id"`
	WaveNum   int    `json:"wave_num"`
	EventType string `json:"event_type"`
	Message   string `json:"message"`
	CreatedAt string `json:"created_at"`
}

type SafeReceiptDTO struct {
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

// Legacy free text can echo an unlabeled run token, not just KEY=value.
func displayText(g *store.Goal) func(string) string {
	return func(s string) string {
		if g.RunToken != "" {
			s = strings.ReplaceAll(s, g.RunToken, "[REDACTED]")
		}
		return safety.SanitizeText(s)
	}
}

// Historic summaries and messages can quote the literal check. Strip echoes
// from prose, but do not corrupt IDs, digests or paths for a short command.
func displayProse(g *store.Goal, clean func(string) string) func(string) string {
	var pairs []string
	for _, cmd := range g.GatePlan().VerifyCmds {
		if cmd = strings.TrimSpace(clean(cmd)); cmd != "" {
			pairs = append(pairs, cmd, "[REDACTED]")
		}
	}
	if len(pairs) == 0 {
		return clean
	}
	commands := strings.NewReplacer(pairs...)
	return func(s string) string { return commands.Replace(clean(s)) }
}

func SafeGoal(g *store.Goal) SafeGoalDTO {
	clean := displayText(g)
	prose := displayProse(g, clean)
	deliverables := make([]string, len(g.Deliverables))
	for i, path := range g.Deliverables {
		deliverables[i] = clean(path)
	}
	return SafeGoalDTO{
		ID: clean(g.ID), Name: prose(g.Name), Objective: prose(g.Objective), Cwd: clean(g.Cwd),
		ExecutionMode: clean(string(g.ExecutionMode)), ContractDigest: clean(g.ContractDigest()),
		ArmedAtUnixNS: g.ArmedAtUnixNS, SettlementEpoch: g.SettlementEpoch,
		ActiveLeaseBaseWallSec: g.ActiveLeaseBaseWallSec, ActiveLeaseStartedAt: clean(g.ActiveLeaseStartedAt),
		ActiveLeaseDeadlineAt: clean(g.ActiveLeaseDeadlineAt), ActiveLeaseGen: g.ActiveLeaseGen,
		AdmissionIntentID: clean(g.AdmissionIntentID), AdmissionPrevGen: g.AdmissionPrevGen,
		AdmissionExpiresAt: clean(g.AdmissionExpiresAt), UnknownProgressStreak: g.UnknownProgressStreak,
		Deliverables: deliverables, Model: clean(g.Model), Effort: clean(g.Effort), AgyBin: clean(g.AgyBin),
		UseNativeGoal: g.UseNativeGoal, Yolo: g.Yolo, YoloExplicit: g.YoloExplicit,
		MaxWaves: g.MaxWaves, MaxContinuationsPerWave: g.MaxContinuationsPerWave, MaxNoProgress: g.MaxNoProgress,
		VerifyTimeoutSec: g.VerifyTimeoutSec, WaveTimeoutSec: g.WaveTimeoutSec, WallBudgetSec: g.WallBudgetSec,
		TokenBudget: g.TokenBudget, MaskBytes: g.MaskBytes, QuotaBackoffMS: g.QuotaBackoffMS, MaxQuotaWaits: g.MaxQuotaWaits,
		Status: clean(g.Status), CurrentWave: g.CurrentWave, NoProgressStreak: g.NoProgressStreak,
		LastErrorHash: clean(g.LastErrorHash), LastErrorTail: prose(g.LastErrorTail), LastWorkspaceFP: clean(g.LastWorkspaceFP),
		LastVerifyStatus: clean(g.LastVerifyStatus), LastVerifyExitCode: g.LastVerifyExitCode, LastVerifySummary: prose(g.LastVerifySummary),
		FalseDoneIntercepts: g.FalseDoneIntercepts, MaskedToolOutputs: g.MaskedToolOutputs, MaskedBytesSaved: g.MaskedBytesSaved,
		QuotaWaits: g.QuotaWaits, InputTokens: g.InputTokens, OutputTokens: g.OutputTokens, ThinkingTokens: g.ThinkingTokens,
		CacheReadTokens: g.CacheReadTokens, TotalTokens: g.TotalTokens, EffectiveTokens: g.EffectiveTokens,
		CacheHitPct: g.CacheHitPct, WallSeconds: g.WallSeconds, RunGen: g.RunGen, SupervisorPID: g.SupervisorPID,
		SupervisorPGID: g.SupervisorPGID, CreatedAt: clean(g.CreatedAt), UpdatedAt: clean(g.UpdatedAt), CompletedAt: clean(g.CompletedAt),
	}
}

func SafeGoals(goals []*store.Goal) []SafeGoalDTO {
	out := make([]SafeGoalDTO, len(goals))
	for i, g := range goals {
		out[i] = SafeGoal(g)
	}
	return out
}

func safeWave(w *store.Wave, clean, prose func(string) string) SafeWaveDTO {
	return SafeWaveDTO{
		ID: w.ID, GoalID: clean(w.GoalID), WaveNum: w.WaveNum, RunGen: w.RunGen, ConversationID: clean(w.ConversationID),
		PID: w.PID, ChildPID: w.ChildPID, ChildPGID: w.ChildPGID, VerifyPID: w.VerifyPID, VerifyPGID: w.VerifyPGID,
		LastStopAttemptID: clean(w.LastStopAttemptID), LastStopTurns: w.LastStopTurns, LastStopFP: clean(w.LastStopFP),
		LastStopErrorHash: clean(w.LastStopErrorHash), Status: clean(w.Status), HandoffReason: prose(w.HandoffReason),
		TerminationReason: prose(w.TerminationReason), HookContinuations: w.HookContinuations, HookVerifyPassed: w.HookVerifyPassed,
		NumTurns: w.NumTurns, InputTokens: w.InputTokens, OutputTokens: w.OutputTokens, ThinkingTokens: w.ThinkingTokens,
		CacheReadTokens: w.CacheReadTokens, TotalTokens: w.TotalTokens, EffectiveTokens: w.EffectiveTokens,
		DurationSeconds: w.DurationSeconds, VerifyPassed: w.VerifyPassed, Error: prose(w.Error),
		StartedAt: clean(w.StartedAt), EndedAt: clean(w.EndedAt),
	}
}

func safeReceipt(r *store.WaveReceipt, clean func(string) string) SafeReceiptDTO {
	optional := func(s *string) *string {
		if s == nil {
			return nil
		}
		value := clean(*s)
		return &value
	}
	return SafeReceiptDTO{
		GoalID: clean(r.GoalID), RunGen: r.RunGen, WaveNum: r.WaveNum, SchemaVersion: r.SchemaVersion,
		NormalizationVersion: r.NormalizationVersion, CLIVersion: clean(r.CLIVersion), RequestedModel: clean(r.RequestedModel),
		RequestedEffort: clean(r.RequestedEffort), ObservedModel: optional(r.ObservedModel), ObservedEffort: optional(r.ObservedEffort),
		TransportCapability: clean(r.TransportCapability), ToolSchemaDigest: clean(r.ToolSchemaDigest),
		ExecutionOutcome: clean(r.ExecutionOutcome), ArtifactVerdict: clean(r.ArtifactVerdict), UsageEvidence: clean(r.UsageEvidence),
		ThinkingIncludedInOutput: r.ThinkingIncludedInOutput, PrefixDigest: clean(r.PrefixDigest), TailBytes: r.TailBytes,
		InputTokens: r.InputTokens, CacheReadTokens: r.CacheReadTokens, OutputTokens: r.OutputTokens, ThinkingTokens: r.ThinkingTokens,
		TotalTokens: r.TotalTokens, BudgetEffectiveTokens: r.BudgetEffectiveTokens, ResetReason: clean(r.ResetReason), CreatedAt: clean(r.CreatedAt),
	}
}

type History struct {
	Waves    []SafeWaveDTO    `json:"waves"`
	Events   []SafeEventDTO   `json:"events"`
	Receipts []SafeReceiptDTO `json:"receipts"`
}

// ReadHistory distinguishes a wave with no receipt yet (including legacy and
// armed waves) from a failed ledger read. Never publish a partial report.
func ReadHistory(st *store.Store, g *store.Goal, eventLimit int) (History, error) {
	waves, err := st.ListWaves(g.ID)
	if err != nil {
		return History{}, fmt.Errorf("list waves: %w", err)
	}
	events, err := st.ListEvents(g.ID, eventLimit)
	if err != nil {
		return History{}, fmt.Errorf("list events: %w", err)
	}
	h := History{Waves: make([]SafeWaveDTO, len(waves)), Events: make([]SafeEventDTO, len(events)), Receipts: []SafeReceiptDTO{}}
	clean := displayText(g)
	prose := displayProse(g, clean)
	for i, w := range waves {
		h.Waves[i] = safeWave(w, clean, prose)
		r, err := st.GetWaveReceipt(g.ID, w.RunGen, w.WaveNum)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return History{}, fmt.Errorf("read receipt for wave %d: %w", w.WaveNum, err)
		}
		h.Receipts = append(h.Receipts, safeReceipt(r, clean))
	}
	for i, e := range events {
		h.Events[i] = SafeEventDTO{ID: e.ID, GoalID: clean(e.GoalID), WaveNum: e.WaveNum, EventType: clean(e.EventType), Message: prose(e.Message), CreatedAt: clean(e.CreatedAt)}
	}
	return h, nil
}
