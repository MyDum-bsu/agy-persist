// Package verify executes ordered mechanical gates and audits their artifacts.
package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"agy-persistent/internal/safety"
)

const (
	defaultTimeout   = 120 * time.Second
	maxCapturedBytes = 1 << 20
	maxTailLines     = 40
	maxTailBytes     = 3072
)

// Options preserves the single-command API. Use RunPlan for per-command hooks.
type Options struct {
	Cwd            string
	VerifyCmd      string
	VerifyCmds     []string
	Deliverables   []string
	Timeout        time.Duration
	WorkspaceFP    string // Optional precomputed fingerprint.
	OnProcessStart func(ctx context.Context, pid, pgid int) error
}

// Result captures the deterministic outcome of mechanical verification.
type Result struct {
	Passed              bool           `json:"passed"`
	ExitCode            int            `json:"exit_code"`
	TimedOut            bool           `json:"timed_out"`
	FailedCmdIndex      int            `json:"failed_cmd_index"`
	MissingDeliverables []string       `json:"missing_deliverables,omitempty"`
	EmptyDeliverables   []string       `json:"empty_deliverables,omitempty"`
	Output              string         `json:"-"`
	CommandOutputs      []string       `json:"-"`
	Tail                string         `json:"tail"`
	NormalizedTail      string         `json:"normalized_tail"`
	ErrorHash           string         `json:"error_hash"`
	WorkspaceFP         string         `json:"workspace_fp"` // Legacy pre-command observation.
	PreWorkspaceFP      string         `json:"pre_workspace_fp"`
	PreFPComplete       bool           `json:"pre_fp_complete"`
	PostWorkspaceFP     string         `json:"post_workspace_fp"`
	PostFPComplete      bool           `json:"post_fp_complete"`
	HasNestedRepo       bool           `json:"has_nested_repo"`
	ArtifactReport      ArtifactReport `json:"artifact_report"`
	Summary             string         `json:"summary"`
	Duration            time.Duration  `json:"duration"`
	Cached              bool           `json:"cached,omitempty"`
	RegisterErr         error          `json:"-"`
	CleanupErr          error          `json:"-"`
}

// ValidateDeliverables rejects absolute paths, parent traversal and malformed
// names before any command is allowed to start.
func ValidateDeliverables(deliverables []string) error {
	for _, raw := range deliverables {
		if strings.TrimSpace(raw) == "" {
			return errors.New("deliverable path cannot be empty or whitespace")
		}
		if raw != strings.TrimSpace(raw) {
			return fmt.Errorf("deliverable path %q has leading or trailing whitespace", raw)
		}
		if strings.ContainsRune(raw, '\x00') || !utf8.ValidString(raw) {
			return fmt.Errorf("deliverable path %q contains NUL or invalid UTF-8", raw)
		}
		portable := strings.ReplaceAll(raw, `\`, "/")
		if !filepath.IsLocal(raw) || strings.HasPrefix(portable, "/") || len(portable) >= 2 && portable[1] == ':' {
			return fmt.Errorf("deliverable path %q must be relative to workspace", raw)
		}
		if filepath.Clean(filepath.FromSlash(portable)) == "." {
			return fmt.Errorf("deliverable path %q names the workspace", raw)
		}
		for _, seg := range strings.Split(portable, "/") {
			if seg == ".." {
				return fmt.Errorf("deliverable path %q must not contain '..' segments", raw)
			}
		}
	}
	return nil
}

// Run adapts legacy callbacks without weakening the gated launch protocol.
func Run(ctx context.Context, opts Options) Result {
	cmds := opts.VerifyCmds
	if opts.VerifyCmd != "" {
		if len(cmds) != 0 {
			res := Result{FailedCmdIndex: -1, ExitCode: 1}
			res.fail("cannot mix VerifyCmd and VerifyCmds")
			return res
		}
		cmds = []string{opts.VerifyCmd}
	}
	var hooks GateHooks
	if opts.OnProcessStart != nil {
		hooks.OnProcessStart = func(ctx context.Context, _ int, id ProcIdentity) error {
			pgid := id.PGID
			if pgid == 0 {
				pgid = id.PID // Historical Windows registration convention.
			}
			return opts.OnProcessStart(ctx, id.PID, pgid)
		}
	}
	return RunPlan(ctx, PlanOptions{
		Cwd: opts.Cwd, Timeout: opts.Timeout, Hooks: hooks, precomputed: opts.WorkspaceFP,
		Plan: GatePlan{VerifyCmds: cmds, Deliverables: opts.Deliverables},
	})
}

// audit checks the final workspace only after every command passed.
func (r *Result) audit(ctx context.Context, absCwd string, deliverables []string) {
	r.ArtifactReport = InspectDeliverables(ctx, absCwd, deliverables)
	r.MissingDeliverables = r.ArtifactReport.MissingDeliverables
	r.EmptyDeliverables = r.ArtifactReport.EmptyDeliverables
	if r.ArtifactReport.Passed {
		return
	}
	var problems []string
	if len(r.MissingDeliverables) > 0 {
		problems = append(problems, "Missing deliverables: "+strings.Join(r.MissingDeliverables, ", "))
	}
	if len(r.EmptyDeliverables) > 0 {
		problems = append(problems, "Empty deliverables: "+strings.Join(r.EmptyDeliverables, ", "))
	}
	if err := r.ArtifactReport.Err; err != nil {
		problems = append(problems, "deliverable check error: "+err.Error())
	}
	r.fail(strings.Join(problems, "; "))
}

func (r *Result) fail(reason string) {
	r.Passed = false
	if r.ExitCode == 0 {
		r.ExitCode = 1
	}
	reason = safety.SanitizeText(reason)
	r.Summary = "FAIL: " + reason
	r.Output = suffixUTF8(strings.TrimRight(r.Output, "\n")+"\n[verify] "+reason, maxCapturedBytes)
	r.Tail = extractTail(r.Output)
	r.NormalizedTail = NormalizeErrorTail(r.Tail)
	r.ErrorHash = ErrorHash(r.WorkspaceFP, r.ExitCode, r.NormalizedTail)
}

func suffixUTF8(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	s = s[len(s)-limit:]
	for len(s) > 0 && !utf8.RuneStart(s[0]) {
		s = s[1:]
	}
	return s
}

var (
	isoTimeRE   = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?`)
	durationRE  = regexp.MustCompile(`\b\d+(?:\.\d+)?(?:ns|us|µs|ms|s)\b`)
	hexAddrRE   = regexp.MustCompile(`\b0x[0-9a-fA-F]{6,}\b`)
	clockTimeRE = regexp.MustCompile(`\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b`)
)

func extractTail(output string) string {
	trimmed := suffixUTF8(strings.TrimSpace(output), maxTailBytes)
	lines := strings.Split(trimmed, "\n")
	if len(lines) > maxTailLines {
		lines = lines[len(lines)-maxTailLines:]
	}
	return strings.Join(lines, "\n")
}

// NormalizeErrorTail strips volatile noise so repeated failures hash identically.
func NormalizeErrorTail(tail string) string {
	s := safety.SanitizeText(tail)
	s = isoTimeRE.ReplaceAllString(s, "<TIME>")
	s = clockTimeRE.ReplaceAllString(s, "<TIME>")
	s = durationRE.ReplaceAllString(s, "<DUR>")
	s = hexAddrRE.ReplaceAllString(s, "<HEX>")
	rawLines := strings.Split(s, "\n")
	out := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		trimmed := strings.TrimRight(line, " \t\r")
		if trimmed == "" && len(out) == 0 {
			continue
		}
		out = append(out, trimmed)
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return strings.Join(out, "\n")
}

// ErrorHash includes the exit code even for an otherwise silent failure.
func ErrorHash(workspaceFP string, exitCode int, normalizedTail string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\nexit=%d\n%s", workspaceFP, exitCode, normalizedTail)))
	return hex.EncodeToString(sum[:])
}
