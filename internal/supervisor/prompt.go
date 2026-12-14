package supervisor

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"time"

	"agy-persist/internal/store"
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

// BuildStaticPrefix constructs a cache-friendly static prompt prefix that is byte-for-byte
// identical across all waves of a goal so prompt-prefix caching hits cleanly on Wave 2+.
func BuildStaticPrefix(g *store.Goal) string {
	var b strings.Builder
	if g.UseNativeGoal {
		b.WriteString("/goal\n")
	}
	b.WriteString("# Persistent Execution Mission (agy-persist)\n\n")
	b.WriteString("Operating Rules:\n")
	b.WriteString("1. Work from Evidence: verify repository state, command exit codes, and test outputs directly from disk.\n")
	b.WriteString("2. Fidelity: never weaken tests, disable assertions, or fabricate deliverables to pass verification.\n")
	b.WriteString("3. No-Progress Check: if a verification failure repeats, diagnose the root cause from first principles instead of repeating the same edit.\n")
	b.WriteString("4. Completion Audit: before stopping, ensure every required deliverable exists and is non-empty and the verification command exits 0.\n\n")

	fmt.Fprintf(&b, "Working Directory: %s\n", g.Cwd)
	if g.Name != "" {
		fmt.Fprintf(&b, "Goal Name: %s\n", g.Name)
	}
	fmt.Fprintf(&b, "Goal ID: %s\n\n", g.ID)

	b.WriteString("## Objective\n")
	b.WriteString(strings.TrimSpace(g.Objective))
	b.WriteString("\n\n")

	if len(g.Deliverables) > 0 {
		sorted := make([]string, len(g.Deliverables))
		copy(sorted, g.Deliverables)
		sort.Strings(sorted)
		b.WriteString("## Required Deliverables (must exist and be non-empty)\n")
		for _, d := range sorted {
			fmt.Fprintf(&b, "- %s\n", d)
		}
		b.WriteString("\n")
	}

	if strings.TrimSpace(g.VerifyCmd) != "" {
		b.WriteString("## Mechanical Verification Command (must exit 0)\n")
		fmt.Fprintf(&b, "```sh\n%s\n```\n", strings.TrimSpace(g.VerifyCmd))
	}

	return b.String()
}

// BuildWavePrompt combines the invariant static prefix with a concise dynamic wave-handoff tail.
func BuildWavePrompt(g *store.Goal, waveNum int, prevWaves []*store.Wave) string {
	return BuildWavePromptContext(context.Background(), g, waveNum, prevWaves)
}

// BuildWavePromptContext builds the wave prompt while honoring ctx cancellation/deadlines
// during git snapshot collection so setup probes stay strictly within the goal's wall deadline.
func BuildWavePromptContext(ctx context.Context, g *store.Goal, waveNum int, prevWaves []*store.Wave) string {
	var b strings.Builder
	b.WriteString(BuildStaticPrefix(g))
	b.WriteString("\n--- CURRENT STATE / WAVE HANDOFF ---\n")
	fmt.Fprintf(&b, "Current Wave: %d of %d\n", waveNum, g.MaxWaves)

	if waveNum == 1 {
		b.WriteString("Session Type: Initial wave (fresh context window).\n")
		if gs := gitSnapshot(ctx, g.Cwd, 5, false); gs != "" {
			b.WriteString("\nInitial Workspace Snapshot:\n")
			b.WriteString(gs)
		}
		b.WriteString("\nBegin by inspecting the workspace and executing toward the objective until verification exits 0.")
		return b.String()
	}

	// Wave 2+: fresh context handoff with ground-truth git & verification summary.
	b.WriteString("Session Type: Fresh-context shift handoff (zero prior chat clutter). Inspect current workspace files first and build directly on existing progress.\n")
	if len(prevWaves) > 0 {
		b.WriteString("\nPrevious Waves Summary:\n")
		start := 0
		if len(prevWaves) > 6 {
			start = len(prevWaves) - 6
		}
		for _, w := range prevWaves[start:] {
			reason := w.HandoffReason
			if reason == "" {
				reason = w.TerminationReason
			}
			if reason == "" {
				reason = w.Status
			}
			fmt.Fprintf(&b, "- Wave %d: status=%s, turns=%d, duration=%.1fs, reason=%s\n",
				w.WaveNum, w.Status, w.NumTurns, w.DurationSeconds, reason)
		}
	}

	if gs := gitSnapshot(ctx, g.Cwd, 8, true); gs != "" {
		b.WriteString("\nCurrent Git State:\n")
		b.WriteString(gs)
	}

	if g.LastVerifyStatus == "fail" {
		fmt.Fprintf(&b, "\nLast Verification Result: %s (exit=%d, no-progress streak=%d/%d)\n",
			g.LastVerifySummary, g.LastVerifyExitCode, g.NoProgressStreak, g.MaxNoProgress)
		if strings.TrimSpace(g.LastErrorTail) != "" {
			b.WriteString("Exact Failing Verification Tail:\n")
			b.WriteString(strings.TrimSpace(g.LastErrorTail))
			b.WriteString("\n")
		}
	}

	b.WriteString("\nNext Action: inspect the existing files/diffs, fix the exact verification failure root cause without redoing completed work, confirm all deliverables exist, and verify exit 0 before stopping.")
	return b.String()
}

func runGitSnapCmd(ctx context.Context, cwd string, args ...string) ([]byte, error) {
	full := append([]string{"-C", cwd}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 500 * time.Millisecond
	return cmd.Output()
}

func gitSnapshot(parentCtx context.Context, cwd string, logLimit int, includeDiffStat bool) string {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(parentCtx, 5*time.Second)
	defer cancel()

	if _, err := runGitSnapCmd(ctx, cwd, "rev-parse", "--is-inside-work-tree"); err != nil {
		return ""
	}

	var b strings.Builder
	if out, err := runGitSnapCmd(ctx, cwd, "status", "--short"); err == nil {
		trimmed := strings.TrimSpace(string(out))
		if trimmed == "" {
			trimmed = "(clean)"
		}
		b.WriteString("git status --short:\n")
		b.WriteString(truncateText(trimmed, 1500))
		b.WriteString("\n")
	}

	if out, err := runGitSnapCmd(ctx, cwd, "log", fmt.Sprintf("-n%d", logLimit), "--oneline"); err == nil {
		if trimmed := strings.TrimSpace(string(out)); trimmed != "" {
			b.WriteString(fmt.Sprintf("git log -n %d --oneline:\n", logLimit))
			b.WriteString(truncateText(trimmed, 1200))
			b.WriteString("\n")
		}
	}

	if includeDiffStat {
		if out, err := runGitSnapCmd(ctx, cwd, "diff", "--stat"); err == nil {
			if trimmed := strings.TrimSpace(string(out)); trimmed != "" {
				b.WriteString("git diff --stat:\n")
				b.WriteString(truncateText(trimmed, 1500))
				b.WriteString("\n")
			}
		}
	}
	return b.String()
}

func truncateText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n... [truncated]"
}
