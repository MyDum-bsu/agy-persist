package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"agy-persistent/internal/hooks"
	"agy-persistent/internal/mcp"
	"agy-persistent/internal/safety"
	"agy-persistent/internal/store"
	"agy-persistent/internal/supervisor"
	"agy-persistent/internal/verify"
)

var (
	version = "0.3.0"
	commit  = "dev"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	if strings.TrimSpace(val) == "" {
		return errors.New("gate cannot be empty or whitespace")
	}
	*s = append(*s, val)
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), shutdownSignals...)
	defer stop()

	code := runCLI(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	os.Exit(code)
}

type diagnosticWriter struct{ io.Writer }

func (w diagnosticWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(w.Writer, safety.SanitizeText(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

func runCLI(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	stderr = diagnosticWriter{stderr}
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}

	switch args[0] {
	case "run":
		return cmdRun(ctx, args[1:], stdout, stderr)
	case "resume":
		return cmdResume(ctx, args[1:], stdout, stderr)
	case "status":
		return cmdStatus(args[1:], stdout, stderr)
	case "list":
		return cmdList(args[1:], stdout, stderr)
	case "pause", "cancel":
		return cmdStop(ctx, args[0], args[1:], stdout, stderr)
	case "report":
		return cmdReport(args[1:], stdout, stderr)
	case "hook":
		return cmdHook(ctx, args[1:], stdin, stdout, stderr)
	case "mcp":
		return cmdMCP(ctx, args[1:], stdin, stdout, stderr)
	case "version", "--version", "-v":
		if len(args) != 1 {
			fmt.Fprintln(stderr, "usage: agy-persistent version")
			return 1
		}
		fmt.Fprintf(stdout, "agy-persistent %s (%s, %s %s/%s)\n", version, commit, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	case "help", "--help", "-h":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 1
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `agy-persistent — Two-layer persistent execution harness for Antigravity

Usage:
  agy-persistent <command> [flags]

Commands:
  run       Start a new persistent goal and execute the supervisor wave loop
  resume    Resume a paused, crashed, usage_limited, budget_limited, or blocked goal
  status    Show telemetry, token/cache breakdown, and verification state
  list      List recent persistent goals
  pause     Safely pause an active or usage_limited goal and signal running workers
  cancel    Cancel a non-complete goal and signal running workers
  report    Emit a Markdown telemetry report suitable for A/B comparison
  hook      Antigravity lifecycle hook handler (session-start|post-tool-use|stop)
  mcp       Run native stdio JSON-RPC 2.0 MCP server for Antigravity
  version   Print version and build info`)
}

func reorderFlags(args []string, boolFlags map[string]bool) []string {
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			if strings.Contains(a, "=") {
				flagArgs = append(flagArgs, a)
				continue
			}
			name := strings.TrimLeft(a, "-")
			if boolFlags[name] {
				flagArgs = append(flagArgs, a)
				continue
			}
			flagArgs = append(flagArgs, a)
			if i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		posArgs = append(posArgs, a)
	}
	return append(append(flagArgs, "--"), posArgs...)
}

func exitCodeForGoal(g *store.Goal) int {
	if g == nil {
		return 1
	}
	switch g.Status {
	case store.StatusComplete:
		return 0
	case store.StatusPaused:
		return 130
	case store.StatusUsageLimited:
		return 3
	default:
		return 2
	}
}

func writeJSONOut(w io.Writer, v any) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return 1
	}
	return 0
}

func validateWholeSecondsFlag(name string, d time.Duration) error {
	if d < 0 {
		return fmt.Errorf("--%s cannot be negative (%s)", name, d)
	}
	if d > 0 && d < time.Second {
		return fmt.Errorf("--%s must be 0 (unlimited) or at least 1s (got %s; sub-second precision is not supported)", name, d)
	}
	if d > 0 && d%time.Second != 0 {
		return fmt.Errorf("--%s must be a whole number of seconds (got %s)", name, d)
	}
	return nil
}

// openExistingValidatedCLIStore resolves an absolute disk DB path, validates file/dir/sidecar
// safety BEFORE opening SQLite, rejects ledgers inside explicitCwd (and invocation cwd when
// checkCallerWD is true), inspects recorded goal workspace(s) strictly read-only BEFORE any
// SQLite write/migration/execution, and finally opens the ledger.
func openExistingValidatedCLIStore(dbPath, goalID, explicitCwd string, forWrite, checkCallerWD bool) (*store.Store, string, error) {
	resolvedDB, err := store.ResolveDBPath(dbPath)
	if err != nil {
		return nil, "", err
	}
	absDB, err := store.ValidateDBPath(resolvedDB, true)
	if err != nil {
		return nil, "", err
	}
	if checkCallerWD {
		if err := store.ValidateDBOutsideWorkingDir(absDB); err != nil {
			return nil, "", err
		}
	}
	if strings.TrimSpace(explicitCwd) != "" && store.PathWithinDir(absDB, explicitCwd) {
		return nil, "", fmt.Errorf("%w: ledger path %q must be outside workspace %q", store.ErrInvalidPath, absDB, explicitCwd)
	}
	if forWrite {
		if err := store.InspectExistingDBWorkspacesReadOnly(absDB, goalID); err != nil {
			return nil, "", err
		}
		st, err := store.Open(absDB)
		return st, absDB, err
	}
	if checkCallerWD {
		st, err := store.OpenExistingReadOnly(absDB, goalID)
		return st, absDB, err
	}
	st, err := store.OpenExistingForGoal(absDB, goalID)
	return st, absDB, err
}

func validateRunDBPath(dbPath, absCwd string) (string, error) {
	resolvedDB, err := store.ResolveDBPath(dbPath)
	if err != nil {
		return "", err
	}
	isMem := resolvedDB == ":memory:" || strings.HasPrefix(resolvedDB, "file::memory:")
	if isMem {
		return "", fmt.Errorf("%w: in-memory db is not permitted for CLI ledger", store.ErrInvalidPath)
	}
	if store.PathWithinDir(resolvedDB, absCwd) {
		return "", fmt.Errorf("%w: ledger path %q must be outside workspace %q", store.ErrInvalidPath, resolvedDB, absCwd)
	}
	if err := store.ValidateDBOutsideWorkingDir(resolvedDB); err != nil {
		return "", err
	}
	if _, statErr := os.Lstat(resolvedDB); statErr == nil {
		if _, vErr := store.ValidateDBPath(resolvedDB, true); vErr != nil {
			return "", vErr
		}
		if rErr := store.InspectExistingDBWorkspacesReadOnly(resolvedDB, ""); rErr != nil {
			return "", rErr
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return "", fmt.Errorf("%w: stat db %s: %w", store.ErrStorageIO, resolvedDB, statErr)
	}
	return resolvedDB, nil
}

var uuidV4 = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$`)

type admissionFlags struct {
	intent string
	prev   int64
}

func (a *admissionFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&a.intent, "intent-id", "", "Existing detached admission UUID")
	fs.Int64Var(&a.prev, "expected-prev-gen", -1, "Expected generation before detached admission")
}

func (a admissionFlags) valid(fs *flag.FlagSet) bool {
	var specified bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "intent-id" || f.Name == "expected-prev-gen" {
			specified = true
		}
	})
	return !specified || uuidV4.MatchString(a.intent) && a.prev >= 0
}

func cmdRun(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		goalText                string
		goalFile                string
		verifyCmds              stringSliceFlag
		admission               admissionFlags
		cwd                     string
		model                   string
		effort                  string
		deliverables            stringSliceFlag
		maxWaves                int
		maxContinuationsPerWave int
		maxNoProgress           int
		verifyTimeout           time.Duration
		waveTimeout             time.Duration
		wallBudget              time.Duration
		tokenBudget             int64
		maskBytes               int
		quotaBackoff            time.Duration
		maxQuotaWaits           int
		name                    string
		goalID                  string
		dbPath                  string
		agyBin                  string
		useNativeGoal           bool
		yolo                    bool
		asJSON                  bool
		quiet                   bool
	)

	fs.StringVar(&goalText, "goal", "", "Objective text for the persistent goal")
	fs.StringVar(&goalFile, "goal-file", "", "Path to a file containing the objective text")
	fs.Var(&verifyCmds, "verify", "Mechanical verification shell command (repeatable, run in order; each must exit 0)")
	admission.register(fs)
	fs.StringVar(&cwd, "cwd", "", "Working directory for the goal (defaults to current directory)")
	fs.StringVar(&model, "model", "gemini-4-neon", "Antigravity model name")
	fs.StringVar(&effort, "effort", "xhigh", "Reasoning effort (empty omits --effort)")
	fs.Var(&deliverables, "deliverable", "Required non-empty deliverable path relative to cwd (repeatable)")
	fs.IntVar(&maxWaves, "max-waves", 10, "Maximum fresh-context waves")
	fs.IntVar(&maxContinuationsPerWave, "max-continuations-per-wave", 5, "Maximum Stop-hook continuations before rotating wave")
	fs.IntVar(&maxNoProgress, "max-no-progress", 3, "Consecutive identical failures before tripping blocked circuit breaker")
	fs.DurationVar(&verifyTimeout, "verify-timeout", 120*time.Second, "Timeout for verify command execution")
	fs.DurationVar(&waveTimeout, "wave-timeout", 20*time.Minute, "Per-wave timeout passed to agy --print-timeout")
	fs.DurationVar(&wallBudget, "wall-budget", 4*time.Hour, "Total wall-clock budget across all waves")
	fs.Int64Var(&tokenBudget, "token-budget", 0, "Maximum cumulative total tokens across waves (0 = unlimited)")
	fs.IntVar(&maskBytes, "mask-bytes", 6144, "PostToolUse observation masking threshold in bytes (0 = disabled)")
	fs.DurationVar(&quotaBackoff, "quota-backoff", 5*time.Minute, "Base backoff duration when resting on 429/quota limits")
	fs.IntVar(&maxQuotaWaits, "max-quota-waits", 6, "Maximum quota rest cycles before stopping as usage_limited")
	fs.StringVar(&name, "name", "", "Optional short human-readable goal name")
	fs.StringVar(&goalID, "goal-id", "", "Optional explicit goal ID (alphanumeric, '-', '_')")
	fs.StringVar(&dbPath, "db", "", "Path to SQLite WAL ledger")
	fs.StringVar(&agyBin, "agy-bin", "agy", "Path to agy binary")
	fs.BoolVar(&useNativeGoal, "use-native-goal", false, "Prefix wave prompts with /goal")
	fs.BoolVar(&yolo, "yolo", false, "Pass --dangerously-skip-permissions to agy (explicit opt-in)")
	fs.BoolVar(&asJSON, "json", false, "Emit final goal status as JSON")
	fs.BoolVar(&quiet, "quiet", false, "Suppress live progress output")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	if fs.NArg() != 0 || !admission.valid(fs) {
		fmt.Fprintln(stderr, "run requires zero positional arguments and paired admission flags")
		return 1
	}
	if admission.intent != "" {
		// The MCP parent has already persisted the complete contract. Never
		// let arguments silently replace it on the detached child path.
		valid := admission.prev == 0 && isValidGoalID(goalID)
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "goal-id", "db", "intent-id", "expected-prev-gen", "json", "quiet":
			default:
				valid = false
			}
		})
		if !valid {
			fmt.Fprintln(stderr, "invalid detached run flags")
			return 1
		}
		return runExistingIntent(ctx, dbPath, goalID, admission, store.ResumeOverrides{}, asJSON, quiet, stdout, stderr)
	}

	if strings.TrimSpace(goalText) == "" && strings.TrimSpace(goalFile) != "" {
		b, err := os.ReadFile(goalFile)
		if err != nil {
			fmt.Fprintf(stderr, "error reading --goal-file: %v\n", err)
			return 1
		}
		goalText = string(b)
	}
	if goalID != "" {
		goalID = strings.TrimSpace(goalID)
		if !isValidGoalID(goalID) {
			fmt.Fprintf(stderr, "error: invalid --goal-id %q (only ASCII letters, digits, '-', '_' allowed, max 128 chars)\n", goalID)
			return 1
		}
	}
	if strings.TrimSpace(goalText) == "" {
		fmt.Fprintln(stderr, "error: --goal or --goal-file is required")
		return 1
	}
	if len(verifyCmds) == 0 && len(deliverables) == 0 {
		fmt.Fprintln(stderr, "error: at least one verification gate is required (--verify or --deliverable)")
		return 1
	}
	if err := (verify.GatePlan{VerifyCmds: verifyCmds, Deliverables: deliverables}).Validate(); err != nil {
		fmt.Fprintf(stderr, "error: invalid verification gate: %v\n", err)
		return 1
	}
	if err := supervisor.ValidateModel(model); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err := validateWholeSecondsFlag("wall-budget", wallBudget); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err := validateWholeSecondsFlag("verify-timeout", verifyTimeout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err := validateWholeSecondsFlag("wave-timeout", waveTimeout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if tokenBudget < 0 {
		fmt.Fprintf(stderr, "error: --token-budget cannot be negative (%d)\n", tokenBudget)
		return 1
	}
	if quotaBackoff < 0 {
		fmt.Fprintf(stderr, "error: --quota-backoff cannot be negative (%s)\n", quotaBackoff)
		return 1
	}

	if strings.TrimSpace(cwd) == "" {
		wd, err := os.Getwd()
		if err != nil {
			fmt.Fprintf(stderr, "error resolving cwd: %v\n", err)
			return 1
		}
		cwd = wd
	}
	absCwd, err := filepath.Abs(cwd)
	if err != nil {
		fmt.Fprintf(stderr, "error resolving cwd: %v\n", err)
		return 1
	}
	if info, err := os.Stat(absCwd); err != nil || !info.IsDir() {
		fmt.Fprintf(stderr, "error: --cwd %q is not an accessible directory\n", absCwd)
		return 1
	}

	resolvedDB, err := validateRunDBPath(dbPath, absCwd)
	if err != nil {
		fmt.Fprintf(stderr, "error validating ledger path: %v\n", err)
		return 1
	}

	st, err := store.Open(resolvedDB)
	if err != nil {
		fmt.Fprintf(stderr, "error opening ledger: %v\n", err)
		return 1
	}
	defer st.Close()

	goal, err := st.BeginAdmission(ctx, store.CreateGoalParams{
		ID:                      goalID,
		Name:                    name,
		Objective:               goalText,
		Cwd:                     absCwd,
		VerifyCmds:              verifyCmds,
		Deliverables:            deliverables,
		Model:                   model,
		Effort:                  effort,
		UseNativeGoal:           useNativeGoal,
		Yolo:                    yolo,
		AgyBin:                  agyBin,
		MaxWaves:                maxWaves,
		MaxContinuationsPerWave: maxContinuationsPerWave,
		MaxNoProgress:           maxNoProgress,
		VerifyTimeoutSec:        int(verifyTimeout / time.Second),
		WaveTimeoutSec:          int(waveTimeout / time.Second),
		WallBudgetSec:           int(wallBudget / time.Second),
		TokenBudget:             tokenBudget,
		MaskBytes:               maskBytes,
		QuotaBackoffMS:          quotaBackoff.Milliseconds(),
		MaxQuotaWaits:           maxQuotaWaits,
	})
	if err != nil {
		fmt.Fprintf(stderr, "error creating goal: %v\n", err)
		return 1
	}

	return runPending(ctx, st, goal, store.ResumeOverrides{}, asJSON, quiet, stdout, stderr)
}

func runExistingIntent(ctx context.Context, dbPath, id string, admission admissionFlags, opts store.ResumeOverrides, asJSON, quiet bool, stdout, stderr io.Writer) int {
	st, _, err := openExistingValidatedCLIStore(dbPath, id, "", true, true)
	if err != nil {
		fmt.Fprintf(stderr, "error opening ledger: %v\n", err)
		return 1
	}
	defer st.Close()
	g, err := st.GetGoal(id)
	if err != nil {
		fmt.Fprintf(stderr, "error reading admission: %v\n", err)
		return 1
	}
	if g.Status != store.StatusStarting || g.AdmissionIntentID != admission.intent || g.AdmissionPrevGen != admission.prev || g.RunGen != admission.prev || g.ExecutionMode != store.ModeSupervised || g.ArmedBindingID != "" {
		fmt.Fprintln(stderr, store.ErrAdmissionLost)
		return 1
	}
	return runPending(ctx, st, g, opts, asJSON, quiet, stdout, stderr)
}

func runPending(ctx context.Context, st *store.Store, pending *store.Goal, opts store.ResumeOverrides, asJSON, quiet bool, stdout, stderr io.Writer) int {
	var logger io.Writer
	if !quiet {
		logger = stdout
		if asJSON {
			logger = stderr
		}
	}
	sup := supervisor.New(st, logger)
	sup.EnableOSC = !quiet && !asJSON && supervisor.IsTerminal(logger)
	finalGoal, err := runSupervised(ctx, sup, pending, opts)
	if err != nil {
		fmt.Fprintf(stderr, "supervisor error: %v\n", err)
		return 1
	}
	if asJSON {
		if writeJSONOut(stdout, mcp.SafeGoal(finalGoal)) != 0 {
			return 1
		}
	} else {
		waves, err := st.ListWaves(finalGoal.ID)
		if err != nil {
			fmt.Fprintf(stderr, "error listing waves: %v\n", err)
			return 1
		}
		printGoalStatus(stdout, mcp.SafeGoal(finalGoal), len(waves))
	}
	return exitCodeForGoal(finalGoal)
}

func runSupervised(ctx context.Context, sup *supervisor.Supervisor, pending *store.Goal, opts store.ResumeOverrides) (final *store.Goal, err error) {
	st := sup.Store
	promoted := false
	defer func() {
		if !promoted {
			cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err = errors.Join(err, st.FailAdmission(cleanup, pending.ID, pending.AdmissionIntentID))
		}
	}()
	if err := supervisor.ValidateModel(pending.Model); err != nil {
		return nil, err
	}
	if err := pending.GatePlan().Validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	stateDir, err := store.ResolveStateDir()
	if err != nil {
		return nil, err
	}
	bootID, err := store.CurrentBootID()
	if err != nil {
		return nil, err
	}
	pid := os.Getpid()
	ticks := store.ProcessStartTicks(pid)
	if ticks == "" {
		return nil, store.ErrUnresolvedProcessOwnership
	}
	lock, err := store.AcquireWorkspaceLock(pending.Cwd)
	if err != nil {
		return nil, err
	}
	defer lock.Release()
	g, err := st.PromoteAdmission(ctx, lock, pending.ID, pending.AdmissionIntentID, opts)
	if err != nil {
		return nil, err
	}
	promoted = true
	if g.AdmissionIntentID != pending.AdmissionIntentID || g.RunGen != pending.RunGen+1 {
		return nil, store.ErrAdmissionLost
	}
	// After promotion a cancellation must reach the drive loop, not strand
	// a generation in the short window before its PID becomes visible.
	attach, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	pgid := 0
	if runtime.GOOS == "windows" {
		pgid = pid
	}
	err = st.AttachSupervisor(attach, g.ID, g.AdmissionIntentID, g.RunGen, pid, pgid, ticks)
	cancel()
	if err == nil {
		final, err = sup.RunAdmitted(ctx, g.ID, stateDir, bootID, g.RunToken, g.RunGen)
	} else {
		current, readErr := st.GetGoal(g.ID)
		if readErr == nil && current.RunGen == g.RunGen && current.AdmissionIntentID == g.AdmissionIntentID {
			final = current
			if current.Status == store.StatusActive && current.SupervisorPID == 0 {
				final, _, readErr = mcp.StopGoal(context.Background(), st, g.ID, store.StatusPaused)
			}
		}
		err = errors.Join(err, readErr)
	}
	if final != nil && final.Status != store.StatusActive && final.Status != store.StatusUsageLimited {
		err = errors.Join(err, st.ReleaseClaim(lock, g.ID, g.AdmissionIntentID))
	}
	return final, err
}

func cmdResume(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("resume", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		admission     admissionFlags
		reconcileMode string
		dbPath        string
		agyBin        string
		maxWaves      int
		quotaBackoff  time.Duration
		verifyTimeout time.Duration
		waveTimeout   time.Duration
		wallBudget    time.Duration
		tokenBudget   int64
		yolo          bool
		asJSON        bool
		quiet         bool
	)
	fs.StringVar(&dbPath, "db", "", "Path to SQLite WAL ledger")
	admission.register(fs)
	fs.StringVar(&reconcileMode, "reconcile-mode", "", "Reconcile an unknown legacy mode as supervised (separate from --yolo)")
	fs.StringVar(&agyBin, "agy-bin", "", "Optional override for agy binary path")
	fs.IntVar(&maxWaves, "max-waves", 0, "Optional override for max waves")
	fs.DurationVar(&quotaBackoff, "quota-backoff", 0, "Optional override for quota backoff")
	fs.DurationVar(&verifyTimeout, "verify-timeout", 0, "Optional override for verify timeout")
	fs.DurationVar(&waveTimeout, "wave-timeout", 0, "Optional override for wave timeout")
	fs.DurationVar(&wallBudget, "wall-budget", 0, "Optional override for wall budget")
	fs.Int64Var(&tokenBudget, "token-budget", 0, "Optional override for token budget")
	fs.BoolVar(&yolo, "yolo", false, "Explicitly confirm or disable --dangerously-skip-permissions (required for legacy yolo=true goals)")
	fs.BoolVar(&asJSON, "json", false, "Emit final goal status as JSON")
	fs.BoolVar(&quiet, "quiet", false, "Suppress live progress output")

	reordered := reorderFlags(args, map[string]bool{"json": true, "yolo": true, "quiet": true})
	if err := fs.Parse(reordered); err != nil {
		return 1
	}
	if fs.NArg() != 1 || !isValidGoalID(fs.Arg(0)) || !admission.valid(fs) || (reconcileMode != "" && reconcileMode != store.ModeSupervised) {
		fmt.Fprintln(stderr, "usage: agy-persistent resume <goal-id> [--reconcile-mode=supervised] [flags]")
		return 1
	}
	goalID := fs.Arg(0)

	if err := validateWholeSecondsFlag("wall-budget", wallBudget); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err := validateWholeSecondsFlag("verify-timeout", verifyTimeout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err := validateWholeSecondsFlag("wave-timeout", waveTimeout); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if tokenBudget < 0 {
		fmt.Fprintf(stderr, "error: --token-budget cannot be negative (%d)\n", tokenBudget)
		return 1
	}
	if quotaBackoff < 0 {
		fmt.Fprintf(stderr, "error: --quota-backoff cannot be negative (%s)\n", quotaBackoff)
		return 1
	}

	yoloExplicitlySet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "yolo" {
			yoloExplicitlySet = true
		}
	})

	overrides := store.ResumeOverrides{
		AgyBin:           agyBin,
		MaxWaves:         maxWaves,
		QuotaBackoffMS:   quotaBackoff.Milliseconds(),
		VerifyTimeoutSec: int(verifyTimeout / time.Second),
		WaveTimeoutSec:   int(waveTimeout / time.Second),
		WallBudgetSec:    int(wallBudget / time.Second),
		TokenBudget:      tokenBudget,
	}
	if yoloExplicitlySet {
		y := yolo
		overrides.Yolo = &y
	}

	if admission.intent != "" {
		return runExistingIntent(ctx, dbPath, goalID, admission, overrides, asJSON, quiet, stdout, stderr)
	}
	st, _, err := openExistingValidatedCLIStore(dbPath, goalID, "", true, true)
	if err != nil {
		fmt.Fprintf(stderr, "error opening ledger: %v\n", err)
		return 1
	}
	defer st.Close()
	g, err := st.GetGoal(goalID)
	if err != nil {
		fmt.Fprintf(stderr, "error loading goal: %v\n", err)
		return 1
	}
	pending, err := mcp.BeginResume(ctx, st, g, reconcileMode, overrides)
	if err != nil {
		fmt.Fprintf(stderr, "error resuming goal: %v\n", err)
		return 1
	}
	return runPending(ctx, st, pending, overrides, asJSON, quiet, stdout, stderr)
}

func cmdStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		dbPath string
		cwd    string
		asJSON bool
	)
	fs.StringVar(&dbPath, "db", "", "Path to SQLite WAL ledger")
	fs.StringVar(&cwd, "cwd", "", "Workspace directory to look up latest goal in private ledger when goal-id is omitted")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")

	reordered := reorderFlags(args, map[string]bool{"json": true})
	if err := fs.Parse(reordered); err != nil {
		return 1
	}

	if fs.NArg() > 1 || fs.NArg() == 1 && !isValidGoalID(fs.Arg(0)) {
		fmt.Fprintln(stderr, "usage: agy-persistent status [goal-id] [flags]")
		return 1
	}
	goalID := ""
	if fs.NArg() > 0 {
		goalID = fs.Arg(0)
	}

	st, absDB, err := openExistingValidatedCLIStore(dbPath, goalID, cwd, false, false)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, store.ErrNotFound) {
			fmt.Fprintln(stderr, "no goal found")
			return 1
		}
		fmt.Fprintf(stderr, "error opening ledger: %v\n", err)
		return 1
	}
	defer st.Close()

	var g *store.Goal
	if goalID != "" {
		g, err = st.GetGoal(goalID)
	} else if strings.TrimSpace(cwd) != "" {
		g, err = st.LatestGoalForCwd(cwd)
	} else {
		wd, wdErr := os.Getwd()
		if wdErr == nil && !store.PathWithinDir(absDB, wd) {
			g, err = st.LatestGoalForCwd(wd)
		}
		if g == nil && (wdErr != nil || store.PathWithinDir(absDB, wd) || errors.Is(err, store.ErrNotFound)) {
			g, err = st.LatestGoal()
		}
	}
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			fmt.Fprintln(stderr, "no goal found")
		} else {
			fmt.Fprintf(stderr, "error loading goal: %v\n", err)
		}
		return 1
	}

	history, err := mcp.ReadHistory(st, g, 15)
	if err != nil {
		fmt.Fprintf(stderr, "error reading status: %v\n", err)
		return 1
	}
	if asJSON {
		return writeJSONOut(stdout, map[string]any{"goal": mcp.SafeGoal(g), "waves": history.Waves, "events": history.Events, "receipts": history.Receipts})
	}
	printGoalStatus(stdout, mcp.SafeGoal(g), len(history.Waves))
	return 0
}

func printGoalStatus(w io.Writer, g mcp.SafeGoalDTO, waveCount int) {
	fmt.Fprintf(w, "Goal ID:               %s\n", g.ID)
	if g.Name != "" {
		fmt.Fprintf(w, "Name:                  %s\n", g.Name)
	}
	fmt.Fprintf(w, "Status:                %s\n", g.Status)
	fmt.Fprintf(w, "Cwd:                   %s\n", g.Cwd)
	fmt.Fprintf(w, "Model / Effort:        %s / %s\n", g.Model, g.Effort)
	fmt.Fprintf(w, "Waves:                 %d / %d (total records: %d)\n", g.CurrentWave, g.MaxWaves, waveCount)
	fmt.Fprintf(w, "Wall Time:             %.1fs\n", g.WallSeconds)
	fmt.Fprintf(w, "Tokens:                input=%d cache_read=%d (cache_hit_pct=%.1f%%) output=%d thinking=%d total=%d effective=%d\n",
		g.InputTokens, g.CacheReadTokens, g.CacheHitPct, g.OutputTokens, g.ThinkingTokens, g.TotalTokens, g.EffectiveTokens)
	fmt.Fprintf(w, "False-Done Intercepts: %d\n", g.FalseDoneIntercepts)
	fmt.Fprintf(w, "Observation Masking:   %d outputs masked (%d bytes saved)\n", g.MaskedToolOutputs, g.MaskedBytesSaved)
	fmt.Fprintf(w, "Quota Waits:           %d / %d\n", g.QuotaWaits, g.MaxQuotaWaits)
	fmt.Fprintf(w, "No-Progress Streak:    %d / %d\n", g.NoProgressStreak, g.MaxNoProgress)
	verifyStr := g.LastVerifyStatus
	if verifyStr == "" {
		verifyStr = "pending"
	}
	if g.LastVerifySummary != "" {
		verifyStr = fmt.Sprintf("%s (%s)", verifyStr, g.LastVerifySummary)
	}
	fmt.Fprintf(w, "Last Verify:           %s\n", verifyStr)
}

func cmdList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		dbPath string
		limit  int
		asJSON bool
	)
	fs.StringVar(&dbPath, "db", "", "Path to SQLite WAL ledger")
	fs.IntVar(&limit, "limit", 20, "Maximum number of goals to show")
	fs.BoolVar(&asJSON, "json", false, "Output JSON")

	if err := fs.Parse(args); err != nil {
		return 1
	}

	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: agy-persistent list [flags]")
		return 1
	}
	resolvedDB, err := store.ResolveDBPath(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "error opening ledger: %v\n", err)
		return 1
	}
	if resolvedDB == ":memory:" || strings.HasPrefix(resolvedDB, "file::memory:") {
		fmt.Fprintf(stderr, "error opening ledger: %v: in-memory db is not permitted\n", store.ErrInvalidPath)
		return 1
	}
	if _, statErr := os.Lstat(resolvedDB); errors.Is(statErr, os.ErrNotExist) {
		if asJSON {
			return writeJSONOut(stdout, []mcp.SafeGoalDTO{})
		}
		fmt.Fprintln(stdout, "No goals recorded.")
		return 0
	}
	st, _, err := openExistingValidatedCLIStore(resolvedDB, "", "", false, false)
	if err != nil {
		fmt.Fprintf(stderr, "error opening ledger: %v\n", err)
		return 1
	}
	defer st.Close()

	rows, err := st.ListGoals(limit)
	if err != nil {
		fmt.Fprintf(stderr, "error listing goals: %v\n", err)
		return 1
	}
	goals := mcp.SafeGoals(rows)
	if asJSON {
		return writeJSONOut(stdout, goals)
	}

	if len(goals) == 0 {
		fmt.Fprintln(stdout, "No goals recorded.")
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATUS\tWAVES\tTOKENS\tCACHE%\tVERIFY\tNAME")
	for _, g := range goals {
		vstat := g.LastVerifyStatus
		if vstat == "" {
			vstat = "-"
		}
		name := g.Name
		if name == "" {
			name = truncateOneLine(g.Objective, 36)
		}
		fmt.Fprintf(tw, "%s\t%s\t%d/%d\t%d\t%.1f%%\t%s\t%s\n",
			g.ID, g.Status, g.CurrentWave, g.MaxWaves, g.TotalTokens, g.CacheHitPct, vstat, name)
	}
	_ = tw.Flush()
	return 0
}

func cmdStop(ctx context.Context, command string, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "", "Path to SQLite WAL ledger")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"json": true})); err != nil {
		return 1
	}
	if fs.NArg() != 1 || !isValidGoalID(fs.Arg(0)) {
		fmt.Fprintf(stderr, "usage: agy-persistent %s <goal-id> [--db ...]\n", command)
		return 1
	}
	st, _, err := openExistingValidatedCLIStore(*dbPath, fs.Arg(0), "", true, false)
	if err != nil {
		fmt.Fprintf(stderr, "error opening ledger: %v\n", err)
		return 1
	}
	defer st.Close()
	target, label := store.StatusPaused, "Paused"
	if command == "cancel" {
		target, label = store.StatusCanceled, "Canceled"
	}
	row, _, err := mcp.StopGoal(ctx, st, fs.Arg(0), target)
	if err != nil {
		fmt.Fprintf(stderr, "error stopping goal: %v\n", err)
		return 1
	}
	g := mcp.SafeGoal(row)
	if *asJSON {
		return writeJSONOut(stdout, g)
	}
	fmt.Fprintf(stdout, "%s goal %s (status=%s)\n", label, g.ID, g.Status)
	return 0
}

func cmdReport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var dbPath string
	fs.StringVar(&dbPath, "db", "", "Path to SQLite WAL ledger")

	reordered := reorderFlags(args, map[string]bool{})
	if err := fs.Parse(reordered); err != nil {
		return 1
	}
	if fs.NArg() != 1 || !isValidGoalID(fs.Arg(0)) {
		fmt.Fprintln(stderr, "usage: agy-persistent report <goal-id> [--db ...]")
		return 1
	}
	goalID := fs.Arg(0)

	st, _, err := openExistingValidatedCLIStore(dbPath, goalID, "", false, false)
	if err != nil {
		fmt.Fprintf(stderr, "error opening ledger: %v\n", err)
		return 1
	}
	defer st.Close()

	g, err := st.GetGoal(goalID)
	if err != nil {
		fmt.Fprintf(stderr, "error loading goal: %v\n", err)
		return 1
	}
	history, err := mcp.ReadHistory(st, g, 15)
	if err != nil {
		fmt.Fprintf(stderr, "error reading report: %v\n", err)
		return 1
	}
	writeMarkdownReport(stdout, mcp.SafeGoal(g), history)
	return 0
}

func writeMarkdownReport(w io.Writer, g mcp.SafeGoalDTO, history mcp.History) {
	waves, events := history.Waves, history.Events
	title := g.ID
	if g.Name != "" {
		title = fmt.Sprintf("%s (%s)", g.Name, g.ID)
	}
	fmt.Fprintf(w, "# `agy-persistent` Telemetry Report: %s\n\n", title)
	fmt.Fprintln(w, "## Summary")
	fmt.Fprintln(w, "| Metric | Value |")
	fmt.Fprintln(w, "| :--- | :--- |")
	fmt.Fprintf(w, "| Goal ID | `%s` |\n", g.ID)
	fmt.Fprintf(w, "| Status | **%s** |\n", g.Status)
	fmt.Fprintf(w, "| Model / Effort | `%s` / `%s` |\n", g.Model, g.Effort)
	fmt.Fprintf(w, "| Waves Used | %d / %d |\n", g.CurrentWave, g.MaxWaves)
	fmt.Fprintf(w, "| Wall Time | %.1fs |\n", g.WallSeconds)
	fmt.Fprintf(w, "| Input Tokens | %d |\n", g.InputTokens)
	fmt.Fprintf(w, "| Cache Read Tokens | %d (%.1f%%) |\n", g.CacheReadTokens, g.CacheHitPct)
	fmt.Fprintf(w, "| Output Tokens | %d |\n", g.OutputTokens)
	fmt.Fprintf(w, "| Thinking Tokens | %d |\n", g.ThinkingTokens)
	fmt.Fprintf(w, "| Total Tokens | %d |\n", g.TotalTokens)
	fmt.Fprintf(w, "| Effective Tokens | %d |\n", g.EffectiveTokens)
	fmt.Fprintf(w, "| False-Done Intercepts | %d |\n", g.FalseDoneIntercepts)
	fmt.Fprintf(w, "| Masked Tool Outputs | %d (%d bytes saved) |\n", g.MaskedToolOutputs, g.MaskedBytesSaved)
	fmt.Fprintf(w, "| Quota Waits | %d / %d |\n", g.QuotaWaits, g.MaxQuotaWaits)
	fmt.Fprintf(w, "| No-Progress Streak | %d / %d |\n", g.NoProgressStreak, g.MaxNoProgress)
	verifyVal := g.LastVerifyStatus
	if verifyVal == "" {
		verifyVal = "pending"
	}
	fmt.Fprintf(w, "| Last Verify | %s (exit=%d) |\n\n", verifyVal, g.LastVerifyExitCode)

	if len(waves) > 0 {
		fmt.Fprintln(w, "## Waves")
		fmt.Fprintln(w, "| Wave | Status | Turns | Hook Conts | Input | Cache Read | Output | Total | Duration | Handoff / Termination | Verified |")
		fmt.Fprintln(w, "| ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- |")
		for _, wv := range waves {
			reason := wv.HandoffReason
			if reason == "" {
				reason = wv.TerminationReason
			}
			if reason == "" {
				reason = "-"
			}
			ver := "no"
			if wv.VerifyPassed {
				ver = "yes"
			}
			fmt.Fprintf(w, "| %d | %s | %d | %d | %d | %d | %d | %d | %.1fs | %s | %s |\n",
				wv.WaveNum, wv.Status, wv.NumTurns, wv.HookContinuations,
				wv.InputTokens, wv.CacheReadTokens, wv.OutputTokens, wv.TotalTokens,
				wv.DurationSeconds, reason, ver)
		}
		fmt.Fprintln(w)
	}

	if len(waves) > 0 {
		fmt.Fprintln(w, "## Wave Receipts")
		for _, r := range history.Receipts {
			fmt.Fprintf(w, "- Wave %d: %s; artifacts: %s; usage: %s; reset: %s\n", r.WaveNum, r.ExecutionOutcome, r.ArtifactVerdict, r.UsageEvidence, r.ResetReason)
		}
		if n := len(waves) - len(history.Receipts); n > 0 {
			fmt.Fprintf(w, "- No receipt recorded for %d wave(s).\n", n)
		}
		fmt.Fprintln(w)
	}
	if len(events) > 0 {
		fmt.Fprintln(w, "## Recent Events")
		for _, ev := range events {
			fmt.Fprintf(w, "- `[%s]` wave=%d **%s**: %s\n", ev.CreatedAt, ev.WaveNum, ev.EventType, ev.Message)
		}
	}
}

func cmdHook(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: agy-persistent hook <session-start|post-tool-use|stop>")
		_, _ = io.WriteString(stdout, "{}\n")
		return 1
	}
	if err := hooks.Dispatch(ctx, args[0], stdin, stdout); err != nil {
		fmt.Fprintf(stderr, "hook %s error: %v\n", args[0], err)
		_, _ = io.WriteString(stdout, "{}\n")
		return 1
	}
	return 0
}

func cmdMCP(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var dbPath string
	fs.StringVar(&dbPath, "db", "", "Optional default path to SQLite WAL ledger")
	if err := fs.Parse(args); err != nil {
		return 1
	}

	if fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: agy-persistent mcp [--db ...]")
		return 1
	}
	srv := mcp.NewServer(version, stderr)
	srv.DefaultDB = dbPath
	if err := srv.Serve(ctx, stdin, stdout); err != nil {
		fmt.Fprintf(stderr, "mcp server error: %v\n", err)
		return 1
	}
	return 0
}

func isValidGoalID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func truncateOneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return safety.TruncateUTF8(s, max)
	}
	return safety.TruncateUTF8(s, max-3) + "..."
}
