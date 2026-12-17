package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"agy-persistent/internal/safety"
	"agy-persistent/internal/store"
	"agy-persistent/internal/verify"
)

// ValidateModel rejects retired models per runtime policy.
func ValidateModel(model string) error {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return nil
	}
	retiredExact := map[string]bool{
		"gemini-4-argon": true,
		"gpt-6.2-astra":  true,
		"gpt-6.2-sol":    true,
	}
	if retiredExact[m] || strings.HasPrefix(m, "claude-sonnet-") {
		return fmt.Errorf("model %q is retired; use gemini-4-neon (frontier) or gemini-4-carbon (fast)", model)
	}
	return nil
}

func nativeGoalPrefix(g *store.Goal) string {
	if g.UseNativeGoal {
		return "/goal\n"
	}
	return ""
}

// BuildStaticPrefix derives the exact invariant bytes from the shared renderer.
// Even the objective belongs in the DATA_ONLY tail, never in the policy prefix.
func BuildStaticPrefix(g *store.Goal) string {
	return nativeGoalPrefix(g) + strings.TrimSuffix(store.RenderMission(nil, nil), "{}")
}

func renderWavePrompt(g *store.Goal, snap *store.HandoffSnapshot) string {
	return nativeGoalPrefix(g) + store.RenderMission(g, snap)
}

// BuildWavePrompt and BuildWavePromptContext are the standalone adapters for
// callers without a ledger. Live waves use the validated head below.
func BuildWavePrompt(g *store.Goal, waveNum int, prevWaves []*store.Wave) string {
	return BuildWavePromptContext(context.Background(), g, waveNum, prevWaves)
}

func BuildWavePromptContext(ctx context.Context, g *store.Goal, waveNum int, prevWaves []*store.Wave) string {
	snap := &store.HandoffSnapshot{
		Version: 1, GoalID: g.ID, ExecutionMode: g.ExecutionMode, RunGen: g.RunGen,
		WaveNum: max(0, waveNum-1), ContractDigest: g.ContractDigest(), Disposition: g.Status,
		WallRemainingSec: max(0, float64(g.WallBudgetSec)-g.WallSeconds), TokenRemaining: max(0, g.TokenBudget-g.EffectiveTokens),
	}
	if len(prevWaves) != 0 {
		last := prevWaves[len(prevWaves)-1]
		snap.AttemptID = last.LastStopAttemptID
		if last.HandoffReason != "" {
			snap.RecoveryFlags = append(snap.RecoveryFlags, last.HandoffReason)
		}
	}
	populateHandoff(ctx, g, snap, nil)
	return renderWavePrompt(g, snap)
}

func (s *Supervisor) wavePrompt(ctx context.Context, stateDir string, g *store.Goal) (string, error) {
	snap, err := s.Store.LoadValidatedHandoffSnapshot(stateDir, g.ID)
	if err != nil {
		// An interrupted JSON write is stale data, not a new source of truth.
		// Permission and path errors, on the other hand, must not be ignored.
		var syntax *json.SyntaxError
		if !errors.Is(err, store.ErrStaleHandoff) && !errors.Is(err, store.ErrNotFound) && !errors.Is(err, os.ErrNotExist) && !errors.As(err, &syntax) {
			return "", err
		}
		snap, err = s.saveHandoff(ctx, stateDir, g.ID, nil)
		if err != nil {
			return "", err
		}
	}
	return renderWavePrompt(g, snap), nil
}

func (s *Supervisor) saveHandoff(ctx context.Context, stateDir, goalID string, report *verify.ArtifactReport) (*store.HandoffSnapshot, error) {
	g, err := s.Store.GetGoal(goalID)
	if err != nil {
		return nil, err
	}
	snap, err := s.Store.NewHandoffSnapshot(goalID)
	if err != nil {
		return nil, err
	}
	populateHandoff(ctx, g, snap, report)
	if err := store.SaveHandoffSnapshot(stateDir, *snap); err != nil {
		return nil, fmt.Errorf("save wave handoff: %w", err)
	}
	return snap, nil
}

// Disk observations are bounded hints, never cached verification. Reuse only
// the mandatory audit from the check that just finished, not an older snapshot.
func populateHandoff(ctx context.Context, g *store.Goal, snap *store.HandoffSnapshot, report *verify.ArtifactReport) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	snap.SanitizedLastCheck = safety.SanitizeText(g.LastVerifySummary)
	if g.LastVerifyStatus == "fail" && g.LastErrorTail != "" {
		snap.SanitizedLastCheck += "\n" + safety.SanitizeText(g.LastErrorTail)
	}
	snap.SanitizedLastCheck = truncateText(snap.SanitizedLastCheck, 4096)
	switch snap.Disposition {
	case store.StatusActive:
		snap.NextAction = fmt.Sprintf("Wave %d: inspect the workspace, address the last check and verify all deliverables.", snap.WaveNum+1)
	case store.StatusComplete:
		snap.NextAction = "Verified complete."
	default:
		snap.NextAction = "Check the ledger disposition before resuming."
	}
	if report == nil {
		audit := verify.InspectDeliverables(ctx, g.Cwd, g.Deliverables)
		report = &audit
	}
	snap.ArtifactDigests = report.ArtifactDigests
	if !report.Passed {
		snap.RecoveryFlags = append(snap.RecoveryFlags, "artifacts_incomplete")
	}
	out, err := runGitSnapCmd(ctx, g.Cwd, "status", "--short", "--untracked-files=all", "--", ".")
	if err != nil {
		snap.RecoveryFlags = append(snap.RecoveryFlags, "git_unavailable")
		return
	}
	remaining := 4096
	for _, line := range strings.Split(string(out), "\n") {
		if len(line) < 4 || line[2] != ' ' {
			continue
		}
		path := safety.SanitizeText(line[3:])
		if len(path) > remaining || len(snap.ChangedPaths) >= 64 {
			snap.RecoveryFlags = append(snap.RecoveryFlags, "changed_paths_truncated")
			break
		}
		snap.ChangedPaths = append(snap.ChangedPaths, path)
		remaining -= len(path)
	}
}

func runGitSnapCmd(ctx context.Context, cwd string, args ...string) ([]byte, error) {
	full := append([]string{"-C", cwd}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.Env = safety.SanitizeVerifierEnv(cmd.Environ(), nil)
	configureGitSnapCmd(cmd)
	cmd.WaitDelay = 500 * time.Millisecond
	out := safety.NewSanitizingBuffer(64 << 10)
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	if out.Truncated() {
		return nil, errors.New("git snapshot truncated")
	}
	return []byte(safety.SanitizeText(out.String())), nil
}

func truncateText(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	return safety.TruncateUTF8(s, maxBytes) + "\n... [truncated]"
}
