//go:build ignore

// Run from the repository root: go run ./scripts/verify-mutants.go
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
)

type mutant struct {
	id, file, test string
	before, after  string
	assertion      string
}

var mutants = [...]mutant{
	{
		"G1", "internal/verify/verify.go", "TestVerifyMissingDeliverable",
		`InspectDeliverables(ctx, absCwd, deliverables)`, `InspectDeliverables(ctx, absCwd, nil)`,
		"missing deliverable must fail verification after a successful command",
	},
	{
		"G2", "internal/supervisor/outcome.go", "TestSupervisorMissingBinaryLaunchFailed",
		`case execRes.LaunchFailed:`, `case false:`,
		"missing binary must be launch_failed, never complete",
	},
	{
		"G3", "internal/supervisor/supervisor.go", "TestRotationExactStreakG3",
		`return wave.LastStopAttemptID`, `return store.NewAttemptID()`,
		"expected exact streak == 2 after 2 stops and 2 turns",
	},
	{
		"G3-inv", "internal/supervisor/supervisor.go", "TestNewAttemptIncrementsStreakG3Inv",
		`if streamRes.NumTurns > wave.LastStopTurns || wave.LastStopAttemptID == "" {`, `if wave.LastStopAttemptID == "" {`,
		"expected exact streak == 2 after 1 stops and 2 turns",
	},
	{
		"G4", "internal/hooks/hooks.go", "TestStopNonIdleNoop",
		`if !in.FullyIdle || in.ContinuationActive {`, `if in.ContinuationActive {`,
		"non-idle Stop mutated goal or emitted a decision",
	},
	{
		"G5", "internal/hooks/hooks.go", "TestArmedStopCompletesOnPass",
		`if res.Passed {`, `if res.Passed && armed == nil {`,
		"armed pass did not complete goal",
	},
	{
		"M-P0-01", "internal/verify/plan.go", "TestOrderedVerifyStopsOnFirstFailure",
		`res.FailedCmdIndex = i
			break`,
		`if i+1 < len(opts.Plan.VerifyCmds) {
				res.ExitCode = 0
				continue
			}
			res.FailedCmdIndex = i
			break`,
		"first failing command must stop ordered verification",
	},
	{
		"M-P0-02", "internal/verify/artifacts.go", "TestDeliverableDirGoodSiblingPlusEscapingLink",
		`nonempty = nonempty || hasBytes`,
		`nonempty = nonempty || hasBytes
		if !w.auxiliary && nonempty { break }`,
		"escaping sibling after a good file must fail the artifact audit",
	},
	{
		"M-P0-03", "internal/store/settlement.go", "TestStaleArmedStopCannotOverwriteNewerFailure",
		`return goal.RunGen == row.RunGen && goal.Status == StatusActive && goal.SettlementEpoch == row.SettlementEpoch && goal.ArmedBindingID == row.BindingID && !row.Revoked`,
		`return true`,
		"stale armed Stop overwrote newer failure",
	},
	{
		"M-P0-04", "internal/hooks/hooks.go", "TestCancelTerminatesInFlightVerifier",
		`if err := hc.store.TerminateVerifiers(ctx, snaps); err != nil {`,
		`if reason == "USER_CANCELED" { snaps = nil }
	if err := hc.store.TerminateVerifiers(ctx, snaps); err != nil {`,
		"USER_CANCELED left verifier group alive",
	},
	{
		"M-P0-05", "internal/supervisor/outcome.go", "TestFailedExecutionNeverCompletes",
		`AllowsOuterCompletion: false`, `AllowsOuterCompletion: true`,
		"failed execution allowed outer completion",
	},
	{
		"M-P0-06", "internal/store/wall_lease.go", "TestSIGKILLNeverRefundsWallBudget",
		`conservative.Seconds()`, `0 * conservative.Seconds()`,
		"SIGKILL refunded wall budget",
	},
	{
		"M-P0-07", "internal/safety/env.go", "TestVerifierEnvStripsControlAndProviderSecrets",
		`if strings.HasPrefix(key, "AGY_PERSIST_") {
			continue
		}`, ``,
		"verifier environment leaked control/provider secrets or lost build variables",
	},
}

// Copy the Go module, including uncommitted source and tests, not .git or build outputs.
func copyModule(repo string) error {
	for _, dir := range []string{"cmd", "internal"} {
		if err := os.CopyFS(filepath.Join(repo, dir), os.DirFS(dir)); err != nil {
			return err
		}
	}
	for _, file := range []string{"go.mod", "go.sum"} {
		data, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(repo, file), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (m mutant) overlay(repo, scratch string) (string, error) {
	source := filepath.Join(repo, m.file)
	data, err := os.ReadFile(source)
	if err != nil {
		return "", err
	}
	text := string(data)
	if count := strings.Count(text, m.before); count != 1 {
		return "", fmt.Errorf("%s: %s: expected exactly one source anchor, found %d", m.id, m.file, count)
	}
	replacement := filepath.Join(scratch, m.id+".go")
	if err := os.WriteFile(replacement, []byte(strings.Replace(text, m.before, m.after, 1)), 0o600); err != nil {
		return "", err
	}
	config, err := json.Marshal(map[string]map[string]string{"Replace": {source: replacement}})
	if err != nil {
		return "", err
	}
	file := filepath.Join(scratch, m.id+".json")
	return file, os.WriteFile(file, config, 0o600)
}

func (m mutant) testOnce(repo, overlay string) (string, error) {
	args := []string{"test", "-v", "-count=1"}
	if overlay != "" {
		args = append(args, "-overlay="+overlay)
	}
	args = append(args, "-run", "^"+m.test+"$", "./"+path.Dir(m.file))
	cmd := exec.Command("go", args...)
	cmd.Dir = repo
	cmd.Env = append(cmd.Environ(), "GOWORK=off", "GOFLAGS=", "AGY_TEST_WALL_LEASE_CHILD=")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Match complete top-level test names, not a similarly named test or a subtest.
// Only assertions emitted between that test's RUN and FAIL count as evidence.
func (m mutant) verdict(out string, err error) string {
	_, body, ran := strings.Cut("\n"+out, "\n=== RUN   "+m.test+"\n")
	if (!ran && err != nil) || strings.Contains(out, "[build failed]") || strings.Contains(out, "[setup failed]") {
		return "BUILD_ERR"
	}
	if !ran {
		return "NOT_RUN"
	}
	if strings.Contains(out, "--- SKIP") {
		return "SKIPPED"
	}
	body = "\n" + body
	if err == nil && strings.Contains(body, "\n--- PASS: "+m.test+" (") {
		return "PASS"
	}
	var exit *exec.ExitError
	before, after, failed := strings.Cut(body, "\n--- FAIL: "+m.test+" (")
	if errors.As(err, &exit) && exit.ExitCode() == 1 && failed && strings.Contains(before, m.assertion) && strings.Contains(after, "\nFAIL\n") {
		return "KILLED"
	}
	return "UNEXPECTED"
}

func run() error {
	scratch, err := os.MkdirTemp("", "agy-persist-mutants-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(scratch)
	scratch, err = filepath.Abs(scratch)
	if err != nil {
		return err
	}
	repo := filepath.Join(scratch, "repo")
	if err := copyModule(repo); err != nil {
		return err
	}
	if len(mutants) != 13 {
		return fmt.Errorf("expected 13 mutants, found %d", len(mutants))
	}
	seen := make(map[string]bool)
	for _, m := range mutants {
		if seen[m.id] || seen[m.test] || m.assertion == "" {
			return fmt.Errorf("%s %s: duplicate target or missing assertion", m.id, m.test)
		}
		seen[m.id], seen[m.test] = true, true
		out, err := m.testOnce(repo, "")
		if got := m.verdict(out, err); got != "PASS" {
			return fmt.Errorf("baseline %s %s: %s (%v)\n%s", m.id, m.test, got, err, out)
		}
	}
	fmt.Printf("Baseline: %d/%d PASS, 0 skipped\n", len(mutants), len(mutants))

	// Check all anchors against the same pristine copy before running any mutant.
	overlays := make([]string, len(mutants))
	for i, m := range mutants {
		overlays[i], err = m.overlay(repo, scratch)
		if err != nil {
			return err
		}
	}
	const row = "%-8s %-35s %-48s %s\n"
	fmt.Printf(row, "ID", "File", "Test", "Result")
	killed := 0
	for i, m := range mutants {
		out, err := m.testOnce(repo, overlays[i])
		result := m.verdict(out, err)
		if result == "KILLED" {
			killed++
		} else {
			fmt.Fprintf(os.Stderr, "%s: %s (%v), expected assertion %q\n%s\n", m.id, result, err, m.assertion, out)
			if result != "BUILD_ERR" {
				result = "SURVIVED"
			}
		}
		fmt.Printf(row, m.id, m.file, m.test, result)
	}
	fmt.Printf("Mutants: %d/%d KILLED\n", killed, len(mutants))
	if killed != len(mutants) {
		return errors.New("mutation gate failed")
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
