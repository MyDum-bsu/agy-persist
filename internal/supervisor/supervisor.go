package supervisor

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"agy-persist/internal/hooks"
	"agy-persist/internal/safety"
	"agy-persist/internal/store"
	"agy-persist/internal/verify"
)

const (
	maxStderrCapture = 64 * 1024
	pipeDrainTimeout = 2 * time.Second
)

// Supervisor orchestrates multi-wave execution, fail-closed verification, quota resting,
// hard budgets, workspace locking, and crash/signal recovery for persistent goals.
type Supervisor struct {
	Store     *store.Store
	Logger    io.Writer
	EnableOSC bool // Emit OSC 7501 status sequences (set ONLY for real TTY output, never --json/--quiet/pipes).

	logMu sync.Mutex
}

// New creates a Supervisor backed by st.
func New(st *store.Store, logger io.Writer) *Supervisor {
	return &Supervisor{
		Store:  st,
		Logger: logger,
	}
}

func (s *Supervisor) writeLine(line string) {
	if s.Logger == nil {
		return
	}
	s.logMu.Lock()
	defer s.logMu.Unlock()
	_, _ = io.WriteString(s.Logger, line+"\n")
}

func (s *Supervisor) logf(format string, args ...any) {
	if s.Logger == nil {
		return
	}
	msg := SanitizeTerminalText(fmt.Sprintf(format, args...))
	s.writeLine("[agy-persist] " + msg)
}

func (s *Supervisor) emitOSC7501(state, phase string) {
	if !s.EnableOSC || s.Logger == nil {
		return
	}
	state, phase = SanitizeTerminalText(state), SanitizeTerminalText(phase)
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if phase != "" {
		_, _ = fmt.Fprintf(s.Logger, "\x1b]7501;state=%s:app=agy-persist:phase=%s\x1b\\", state, phase)
	} else {
		_, _ = fmt.Fprintf(s.Logger, "\x1b]7501;state=%s:app=agy-persist\x1b\\", state)
	}
}

// BuildAgyArgs constructs the exact `agy` CLI flags verified for agy v1.5.30.
func BuildAgyArgs(g *store.Goal, prompt, resumeConvID string) []string {
	return buildAgyArgsWithTimeout(g, prompt, resumeConvID, time.Duration(g.WaveTimeoutSec)*time.Second)
}

func buildAgyArgsWithTimeout(g *store.Goal, prompt, resumeConvID string, waveTimeout time.Duration) []string {
	model := g.Model
	if model == "" {
		model = "gemini-4-neon"
	}
	args := []string{
		"-p", prompt,
		"--output-format", "stream-json",
		"--model", model,
	}
	if strings.TrimSpace(g.Effort) != "" {
		args = append(args, "--effort", strings.TrimSpace(g.Effort))
	}
	if g.Yolo {
		args = append(args, "--dangerously-skip-permissions")
	}
	if strings.TrimSpace(resumeConvID) != "" {
		args = append(args, "--resume", strings.TrimSpace(resumeConvID))
	}
	if waveTimeout > 0 {
		rounded := waveTimeout.Round(time.Second)
		if rounded <= 0 {
			rounded = time.Second
		}
		args = append(args, "--print-timeout", rounded.String())
	}
	return args
}

func validateGoalForExecution(dbPath string, goal *store.Goal, overrides *store.ResumeOverrides) error {
	if dbPath != "" && dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file::memory:") {
		if store.PathWithinDir(dbPath, goal.Cwd) {
			return fmt.Errorf("%w: ledger path %q must be outside goal workspace %q", store.ErrInvalidPath, dbPath, goal.Cwd)
		}
	}
	if err := ValidateModel(goal.Model); err != nil {
		return err
	}
	if goal.ExecutionMode != store.ModeSupervised || goal.ArmedBindingID != "" {
		return store.ErrModeMismatch
	}
	if err := goal.GatePlan().Validate(); err != nil {
		return fmt.Errorf("invalid goal verification gate: %w", err)
	}
	if goal.Yolo && !goal.YoloExplicit && (overrides == nil || overrides.Yolo == nil) {
		return fmt.Errorf("goal %s has legacy yolo=true without explicit consent; pass --yolo explicitly to confirm permission bypass (or --yolo=false to disable)", goal.ID)
	}
	return nil
}

// RunGoal and ResumeGoal keep the existing CLI contract. The workspace lock
// covers recovery, generation publication, every wave, and final cleanup.
func (s *Supervisor) RunGoal(ctx context.Context, goalID string) (*store.Goal, error) {
	goal, _, err := s.start(ctx, goalID, nil)
	return goal, err
}

func (s *Supervisor) ResumeGoal(ctx context.Context, goalID string, overrides store.ResumeOverrides) (*store.Goal, int, error) {
	return s.start(ctx, goalID, &overrides)
}

// RunAdmitted drives an already promoted and attached generation. The caller
// holds the workspace lock through this call and remains responsible for the
// claim. Do not reacquire the lock or increment the generation a second time.
func (s *Supervisor) RunAdmitted(ctx context.Context, goalID, stateDir, bootID, runToken string, runGen int64) (*store.Goal, error) {
	// Check ownership before drive installs its deferred supervisor cleanup.
	g, err := s.Store.GetGoal(goalID)
	if err != nil {
		return nil, err
	}
	if g.ExecutionMode != store.ModeSupervised || g.ArmedBindingID != "" {
		return nil, store.ErrModeMismatch
	}
	if g.AdmissionIntentID == "" || runGen <= 0 || g.RunGen != runGen || g.SupervisorPID != os.Getpid() ||
		runToken == "" || subtle.ConstantTimeCompare([]byte(g.RunToken), []byte(runToken)) != 1 {
		return nil, store.ErrAdmissionLost
	}
	r := &goalRun{Supervisor: s, ctx: ctx, id: goalID, stateDir: stateDir, bootID: bootID, token: runToken, gen: runGen}
	return r.drive()
}

func (s *Supervisor) start(ctx context.Context, goalID string, overrides *store.ResumeOverrides) (*store.Goal, int, error) {
	g, err := s.Store.GetGoal(goalID)
	if err != nil {
		return nil, 0, err
	}
	if err := validateGoalForExecution(s.Store.DBPath(), g, overrides); err != nil {
		return nil, 0, err
	}
	if g.AdmissionIntentID != "" || g.Status == store.StatusStarting {
		return nil, 0, store.ErrAdmissionLost
	}
	lock, err := store.AcquireWorkspaceLock(g.Cwd)
	if err != nil {
		return nil, 0, err
	}
	defer lock.Release()
	stateDir, err := store.ResolveStateDir()
	if err != nil {
		return nil, 0, err
	}
	bootID, bootErr := store.CurrentBootID()
	r := &goalRun{Supervisor: s, ctx: ctx, id: goalID, stateDir: stateDir, bootID: bootID}
	current, recovered, err := r.recoverLocked(g, overrides, bootErr)
	if err != nil || current.Status != store.StatusActive {
		return current, recovered, err
	}
	r.gen, r.token, err = s.Store.StartSupervisorRun(goalID, os.Getpid(), currentProcessGroupID(), store.ProcessStartTicks(os.Getpid()))
	if errors.Is(err, store.ErrGoalNotActive) {
		current, err = s.Store.GetGoal(goalID)
		return current, recovered, err
	}
	if err != nil {
		return nil, recovered, err
	}
	final, err := r.drive()
	return final, recovered, err
}

// All state below belongs to one workspace-locked generation. Context is the
// operator's signal; wallCtx additionally carries one non-renewable deadline.
type goalRun struct {
	*Supervisor
	ctx, wallCtx                context.Context
	id, stateDir, bootID, token string
	gen                         int64
	deadline, leaseStart        time.Time
}

func (r *goalRun) recoverLocked(before *store.Goal, overrides *store.ResumeOverrides, bootErr error) (*store.Goal, int, error) {
	// Serialize recovery with any surviving gated verifier. Never acquire a
	// file lock while holding a transaction, or wait for an OS process in one.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.ctx), 10*time.Second)
	defer cancel()
	if before.CurrentWave != 0 || before.ActiveLeaseStartedAt != "" {
		gate, err := store.AcquireVerifyGateLockContext(ctx, r.stateDir, r.id)
		if err != nil {
			return nil, 0, err
		}
		defer gate.Release()
	}
	g, err := r.Store.GetGoal(r.id)
	if err != nil {
		return nil, 0, err
	}
	if g.ExecutionMode != store.ModeSupervised || g.ArmedBindingID != "" {
		return nil, 0, store.ErrModeMismatch
	}
	if g.RunGen != before.RunGen || g.Status != before.Status || g.AdmissionIntentID != "" {
		return nil, 0, store.ErrStaleGeneration
	}
	// A missing boot identity must still reach recovery: it charges the
	// conservative deadline and fails closed instead of refunding time.
	if err := r.Store.ReconcileWallLease(r.id, time.Now().UTC(), r.bootID); err != nil {
		return nil, 0, err
	}
	current, err := r.Store.GetGoal(r.id)
	if err != nil {
		return nil, 0, err
	}
	waves, err := r.Store.ListWaves(r.id)
	if err != nil {
		return nil, 0, err
	}
	for _, w := range waves {
		if w.Status != store.WaveActive || current.Status != store.StatusActive || w.WaveNum != current.CurrentWave || w.RunGen != current.RunGen {
			continue
		}
		snaps, err := r.Store.RevokeAndSnapshotVerifiers(ctx, r.id, current.RunGen, "", "", "supervisor recovery")
		if err != nil {
			return nil, 0, err
		}
		if err := r.Store.TerminateVerifiers(ctx, snaps); err != nil {
			return nil, 0, err
		}
	}
	var recovered int
	recoveryLimited := g.ActiveLeaseStartedAt != "" && current.Status == store.StatusBudgetLimited
	switch {
	case recoveryLimited || bootErr != nil || overrides == nil:
		recovered, err = r.Store.RecoverOrphanedWaves(r.id)
	case current.Status != g.Status:
		return current, 0, store.ErrStaleGeneration
	default:
		// PrepareResume fences the original status during child cleanup.
		current, recovered, err = r.Store.PrepareResume(r.id, *overrides)
	}
	if err != nil {
		return nil, recovered, err
	}
	for _, w := range waves {
		// An open v6 lease also covers a crash just after FinishWave.
		if w.Status == store.WaveActive || (g.ActiveLeaseStartedAt != "" && w.WaveNum == g.CurrentWave && w.RunGen == g.RunGen) {
			if err := r.recordInterruptedReceipt(g, w); err != nil {
				return nil, recovered, err
			}
		}
	}
	if recoveryLimited {
		if err := r.Store.ClearSupervisorProcessContext(ctx, g.ID, g.RunGen); err != nil {
			return nil, recovered, err
		}
		if _, err := r.saveHandoff(r.ctx, r.stateDir, r.id, nil); err != nil {
			return nil, recovered, err
		}
		current, err = r.Store.GetGoal(r.id)
		return current, recovered, err
	}
	return current, recovered, bootErr
}

func (r *goalRun) drive() (final *store.Goal, runErr error) {
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := r.Store.ClearSupervisorProcessContext(ctx, r.id, r.gen); err != nil && !errors.Is(err, store.ErrStaleGeneration) {
			runErr = errors.Join(runErr, fmt.Errorf("clear supervisor process: %w", err))
		}
		var err error
		final, err = r.Store.GetGoal(r.id)
		runErr = errors.Join(runErr, err)
		if final != nil {
			r.logf("goal %s: finished status=%s waves=%d/%d cache=%.1f%% tok=%s wall=%.1fs", final.ID, final.Status, final.CurrentWave, final.MaxWaves, final.CacheHitPct, formatCompactTokens(final.EffectiveTokens), final.WallSeconds)
		}
		r.emitOSC7501(osc7501StateForGoal(final, runErr), "")
	}()
	g, err := r.Store.GetGoal(r.id)
	if err != nil {
		return nil, err
	}
	r.wallCtx = r.ctx
	if g.WallBudgetSec > 0 {
		remaining := max(0, float64(g.WallBudgetSec)-g.WallSeconds)
		r.deadline = time.Now().Add(time.Duration(remaining * float64(time.Second)))
		var cancel context.CancelFunc
		r.wallCtx, cancel = context.WithDeadline(r.ctx, r.deadline)
		defer cancel()
	}
	for {
		g, err = r.Store.GetGoal(r.id)
		if err != nil {
			return nil, err
		}
		if g.RunGen != r.gen || (g.Status != store.StatusActive && g.Status != store.StatusUsageLimited) {
			return g, nil
		}
		if r.ctx.Err() != nil {
			return nil, r.pause()
		}
		if r.expired() {
			return nil, r.budget(nil, "wall_budget_exceeded", "Wall budget exhausted before next wave")
		}
		if g.TokenBudget > 0 && g.EffectiveTokens >= g.TokenBudget {
			return nil, r.budget(nil, "token_budget_exceeded", "Token budget exhausted before next wave")
		}
		if g.Status == store.StatusUsageLimited {
			if g.QuotaWaits > g.MaxQuotaWaits {
				return g, nil
			}
			err = r.leased(func() error { return r.backoff(g) })
			if err == nil {
				// An operator pause or an exhausted wait changes the ledger
				// head without starting another wave to publish it.
				current, readErr := r.Store.GetGoal(r.id)
				if readErr != nil {
					return nil, readErr
				}
				if current.RunGen == r.gen && current.Status != store.StatusActive {
					_, err = r.saveHandoff(r.wallCtx, r.stateDir, r.id, nil)
				}
			}
		} else {
			count, countErr := r.Store.CountWorkWaves(r.id)
			if countErr != nil {
				return nil, countErr
			}
			if count >= g.MaxWaves {
				if err := r.block(g.CurrentWave, "max_waves_reached", fmt.Sprintf("Reached max waves limit (%d/%d) without passing verification", count, g.MaxWaves)); err != nil {
					return nil, err
				}
				_, err = r.saveHandoff(r.wallCtx, r.stateDir, r.id, nil)
				return nil, err
			}
			err = r.leased(func() error { return r.runWave(g) })
		}
		if err != nil {
			return nil, err
		}
	}
}

func (r *goalRun) expired() bool { return !r.deadline.IsZero() && !time.Now().Before(r.deadline) }

// Each wave (setup through outer verification) and each active quota wait
// gets one lease. The live ticker, explicit checkpoints and close all report
// elapsed time from the SAME monotonic origin. Join before reopening a lease.
func (r *goalRun) leased(work func() error) (err error) {
	r.leaseStart = time.Now()
	deadline := r.deadline
	if deadline.IsZero() {
		// Unlimited runs still need a finite crash-accounting horizon.
		deadline = r.leaseStart.Add(24 * time.Hour)
	} else if !deadline.After(r.leaseStart) {
		return r.budget(nil, "wall_budget_exceeded", "Wall budget exhausted before lease")
	}
	err = r.Store.BeginWallLeaseContext(r.wallCtx, r.id, r.gen, r.leaseStart, deadline, r.bootID)
	if err != nil {
		switch {
		case r.ctx.Err() != nil:
			return r.pause()
		case errors.Is(err, store.ErrWallBudgetExceeded) || r.expired():
			return r.budget(nil, "wall_budget_exceeded", "Wall budget exhausted opening lease")
		case errors.Is(err, store.ErrStaleGeneration):
			return nil
		default:
			return err
		}
	}
	live, stop := context.WithCancel(r.wallCtx)
	done := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-live.Done():
				done <- nil
				return
			case <-ticker.C:
				if syncErr := r.syncWall(live); syncErr != nil && live.Err() == nil && !errors.Is(syncErr, context.DeadlineExceeded) {
					done <- syncErr
					return
				}
			}
		}
	}()
	defer func() {
		stop()
		syncErr := <-done
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		closeErr := r.Store.CloseWallLeaseContext(cleanup, r.id, r.gen, time.Since(r.leaseStart))
		err = errors.Join(err, syncErr, closeErr)
	}()
	return work()
}

func (r *goalRun) syncWall(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return r.Store.SyncWallLeaseContext(ctx, r.id, r.gen, time.Since(r.leaseStart))
}

func (r *goalRun) budget(w *waveRun, reason, message string) error {
	var num int
	var duration float64
	var term string
	if w != nil {
		num, duration, term = w.wave.WaveNum, w.duration, w.term
		w.receipt.ResetReason = reason
	}
	_, err := r.Store.TransitionToBudgetLimited(r.id, num, r.gen, reason, term, message, duration, reason, message)
	return err
}

func (r *goalRun) block(wave int, event, message string) error {
	changed, err := r.Store.TransitionGoalStatusIf(r.id, r.gen, []string{store.StatusActive}, store.StatusBlocked)
	if err != nil || !changed {
		return err
	}
	return r.Store.LogEvent(r.id, wave, event, safety.SanitizeText(message), nil)
}

// Revoke under the same gate as the verifier's final release. Cleanup uses a
// fresh bounded context even when the operator context has already expired.
func (r *goalRun) revoke(status, reason string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	gate, err := store.AcquireVerifyGateLockContext(ctx, r.stateDir, r.id)
	if err != nil {
		return err
	}
	defer gate.Release()
	snaps, err := r.Store.RevokeAndSnapshotVerifiers(ctx, r.id, r.gen, "", status, reason)
	if errors.Is(err, store.ErrStaleGeneration) {
		// A quota wait has no verifier. Never resurrect or overwrite a
		// concurrent cancel, pause, terminal status, or newer generation.
		_, err = r.Store.TransitionGoalStatusIf(r.id, r.gen, []string{store.StatusUsageLimited}, status)
		return err
	}
	if err != nil {
		return err
	}
	return r.Store.TerminateVerifiers(ctx, snaps)
}

func (r *goalRun) pause() error {
	return r.revoke(store.StatusPaused, "Supervisor received signal; paused cleanly")
}

func (r *goalRun) backoff(g *store.Goal) error {
	wait := time.Duration(g.QuotaBackoffMS) * time.Millisecond * time.Duration(min(g.QuotaWaits, 4))
	if !r.deadline.IsZero() && wait >= time.Until(r.deadline) {
		return r.budget(nil, "wall_budget_exceeded", fmt.Sprintf("Quota backoff (%s) exceeds remaining wall budget", wait))
	}
	r.logf("goal %s: usage_limited (%d/%d), resting %s", r.id, g.QuotaWaits, g.MaxQuotaWaits, wait)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	poll := time.NewTicker(100 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-r.wallCtx.Done():
			if r.ctx.Err() != nil {
				return r.pause()
			}
			return r.budget(nil, "wall_budget_exceeded", "Wall budget exhausted during quota backoff")
		case <-poll.C:
			current, err := r.Store.GetGoal(r.id)
			if err != nil {
				return err
			}
			if current.RunGen != r.gen || current.Status != store.StatusUsageLimited {
				return nil
			}
		case <-timer.C:
			if r.expired() {
				return r.budget(nil, "wall_budget_exceeded", "Wall budget exhausted after quota backoff")
			}
			_, err := r.Store.ResumeFromUsageLimited(r.id, g.CurrentWave, r.gen, wait)
			return err
		}
	}
}

type waveRun struct {
	*goalRun
	wave          *store.Wave
	receipt       store.WaveReceipt
	artifacts     *verify.ArtifactReport
	term, errText string
	duration      float64 // Wave telemetry only; never added to the goal's wall clock.
}

func (r *goalRun) runWave(g *store.Goal) (err error) {
	prompt, err := r.wavePrompt(r.wallCtx, r.stateDir, g)
	if err != nil {
		return err
	}
	if err := r.syncWall(context.Background()); err != nil {
		return err
	}
	if r.ctx.Err() != nil {
		return r.pause()
	}
	if r.expired() {
		return r.budget(nil, "wall_budget_exceeded", "Wall budget exhausted during wave setup")
	}
	wave, err := r.Store.StartWave(r.id, r.gen)
	if errors.Is(err, store.ErrGoalNotActive) || errors.Is(err, store.ErrStaleGeneration) {
		return nil
	}
	if err != nil {
		return err
	}
	w := &waveRun{goalRun: r, wave: wave, receipt: newWaveReceipt(g, wave, prompt)}
	defer func() {
		if w.receipt.ResetReason == "" {
			w.receipt.ResetReason = w.receipt.ExecutionOutcome
		}
		receiptErr := r.Store.RecordWaveReceipt(w.receipt)
		_, handoffErr := r.saveHandoff(r.wallCtx, r.stateDir, r.id, w.artifacts)
		err = errors.Join(err, receiptErr, handoffErr)
	}()
	timeout := time.Duration(g.WaveTimeoutSec) * time.Second
	capped := false
	if !r.deadline.IsZero() {
		remaining := time.Until(r.deadline)
		if remaining <= 0 {
			w.receipt.ExecutionOutcome = "timeout"
			return r.budget(w, "wall_budget_exceeded", "Wall budget exhausted before child launch")
		}
		if timeout <= 0 || remaining <= timeout {
			timeout, capped = remaining, true
		}
	}
	if r.ctx.Err() != nil {
		return w.interrupt()
	}
	r.emitOSC7501("working", fmt.Sprintf("wave-%d", wave.WaveNum))
	r.logf("goal %s: starting wave %d/%d (gen=%d model=%s effort=%s)", g.ID, wave.WaveNum, g.MaxWaves, r.gen, g.Model, g.Effort)
	started := time.Now()
	res := r.runWaveProcess(r.ctx, g, wave, r.gen, r.token, prompt, "", timeout, capped, g.EffectiveTokens, !r.deadline.IsZero(), r.deadline)
	w.duration = time.Since(started).Seconds()
	return w.settle(res, g)
}

func (w *waveRun) finish(status, reason string) error {
	w.receipt.ResetReason = safety.SanitizeText(reason)
	return w.Store.FinishWave(w.id, w.wave.WaveNum, w.gen, status, w.receipt.ResetReason, w.term, w.errText, false, w.duration)
}

func (w *waveRun) interrupt() error {
	w.receipt.ExecutionOutcome = "canceled"
	if err := w.pause(); err != nil {
		return err
	}
	return w.externalStop()
}

func (w *waveRun) externalStop() error {
	g, err := w.Store.GetGoal(w.id)
	if err != nil {
		return err
	}
	if g.RunGen != w.gen || g.Status == store.StatusActive {
		return store.ErrStaleGeneration
	}
	if g.Status == store.StatusPaused || g.Status == store.StatusCanceled {
		w.receipt.ExecutionOutcome = "canceled"
	}
	if g.Status == store.StatusBlocked {
		return w.finish(store.WaveCompleted, "blocked")
	}
	return w.finish(store.WaveInterrupted, g.Status)
}

func (w *waveRun) settle(execRes waveExecResult, initial *store.Goal) error {
	input := ExecOutcomeInput{
		ContextErr: w.ctx.Err(), LaunchFailed: execRes.LaunchFailed, TimedOut: execRes.TimedOut,
		ExitCode: execRes.ExitCode, Stderr: execRes.Stderr,
	}
	stream := execRes.Summary
	w.term, w.errText = safety.SanitizeText(stream.FinishedReason), safety.SanitizeText(execRes.ErrText)
	// Keep host evidence even if the cleanup or persistence path itself fails.
	observeExecution(&w.receipt, stream, ClassifyExecution(input, stream, initial))
	if execRes.UnconfirmedShutdown {
		return fmt.Errorf("wave %d child shutdown unconfirmed (retaining active wave for orphan recovery): %w", w.wave.WaveNum, execRes.PersistErr)
	}
	cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	cleanErr := w.Store.CleanupDeadStopVerifiers(cleanup, w.id, w.wave.WaveNum, w.gen)
	cancel()
	if cleanErr != nil {
		return fmt.Errorf("wave %d orphaned stop verify cleanup failed: %w", w.wave.WaveNum, cleanErr)
	}
	if execRes.PersistErr != nil {
		return errors.Join(fmt.Errorf("wave %d state persistence failed: %w", w.wave.WaveNum, execRes.PersistErr), w.finish(store.WaveFailed, "persistence_error"))
	}
	if err := w.syncWall(context.Background()); err != nil {
		return err
	}
	g, err := w.Store.GetGoal(w.id)
	if err != nil {
		return err
	}
	if g.RunGen != w.gen || g.CurrentWave != w.wave.WaveNum {
		return store.ErrStaleGeneration
	}
	w.wave, err = w.Store.GetWave(w.id, g.CurrentWave)
	if err != nil {
		return err
	}
	input.ContextErr = w.ctx.Err()
	input.UserCanceled = g.Status == store.StatusCanceled || userCanceled(w.wave.TerminationReason)
	classification := ClassifyExecution(input, stream, g)
	w.receipt.ExecutionOutcome = classification.ExecutionOutcome
	if classification.SuggestedGoalStatus == store.StatusCanceled {
		if g.Status == store.StatusActive {
			if err := w.revoke(store.StatusCanceled, "Child reported USER_CANCELED"); err != nil {
				return err
			}
		}
		w.receipt.ResetReason = "user_canceled"
		_, err := w.Store.CancelGoalFromSupervisor(w.id, g.CurrentWave, w.gen, w.errText, w.duration)
		return err
	}
	if classification.SuggestedGoalStatus == store.StatusPaused {
		return w.interrupt()
	}
	if g.Status != store.StatusActive {
		return w.externalStop()
	}
	if execRes.TokenBudgetExceeded || (g.TokenBudget > 0 && g.EffectiveTokens >= g.TokenBudget) {
		return w.budget(w, "token_budget_exceeded", fmt.Sprintf("Token budget exhausted during wave %d (effective=%d >= %d)", g.CurrentWave, g.EffectiveTokens, g.TokenBudget))
	}
	if execRes.WallBudgetExceeded || w.expired() {
		return w.budget(w, "wall_budget_exceeded", "Wall budget exhausted during wave")
	}
	if !classification.AllowsOuterCompletion {
		return w.reject(g, classification)
	}
	return w.verifyOuter(g, stream)
}

func (w *waveRun) reject(g *store.Goal, classification ExecutionClassification) error {
	reason := classification.ExecutionOutcome
	if w.errText == "" {
		w.errText = reason
	}
	if classification.SuggestedGoalStatus == store.StatusUsageLimited {
		w.receipt.ResetReason = "usage_limited"
		_, _, err := w.Store.TransitionToUsageLimited(w.id, g.CurrentWave, w.gen, w.term, truncateText(w.errText, 300), w.duration, g.MaxQuotaWaits)
		return err
	}
	if err := w.finish(store.WaveFailed, reason); err != nil {
		return err
	}
	changed, err := w.Store.TransitionGoalStatusIf(w.id, w.gen, []string{store.StatusActive}, classification.SuggestedGoalStatus)
	if err != nil || !changed {
		return err
	}
	if err := w.Store.LogEvent(w.id, g.CurrentWave, "wave_"+reason, w.errText, nil); err != nil {
		return err
	}
	if reason == "launch_failed" {
		return fmt.Errorf("launch wave %d failed: %s", g.CurrentWave, w.errText)
	}
	return nil
}

// Each plan captures one epoch. Registration precedes the gate lock; the
// release check and actual OS release are serialized by verify.RunPlan.
func (r *goalRun) gateHooks(ref store.StopExecutionRecord) verify.GateHooks {
	var proc store.ProcessIdentity
	return verify.GateHooks{
		BeforeCommandStart: func(ctx context.Context, _ int) error { return r.Store.CheckVerifyCurrent(ctx, ref) },
		OnProcessStart: func(ctx context.Context, _ int, id verify.ProcIdentity) error {
			proc = store.ProcessIdentity(id)
			return r.Store.RegisterVerifyProcess(ctx, ref, proc)
		},
		AcquireGateLock: func(ctx context.Context) (func(), error) {
			gate, err := store.AcquireVerifyGateLockContext(ctx, r.stateDir, ref.GoalID)
			if err != nil {
				return nil, err
			}
			return func() { _ = gate.Release() }, nil
		},
		ConfirmRelease: func(ctx context.Context, _ int) error { return r.Store.ConfirmVerifyRelease(ctx, ref, proc) },
		OnCommandFinish: func(ctx context.Context, _ int, cleanupErr error) error {
			if cleanupErr != nil {
				// RunPlan aborts; retain unresolved evidence.
				return nil
			}
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			err := r.Store.ClearVerifySlot(cleanup, ref, proc)
			if errors.Is(err, store.ErrStaleGeneration) {
				// A revoker can already have cleared this exact slot.
				return nil
			}
			return err
		},
	}
}

func outerAttemptID(wave *store.Wave, streamRes StreamSummary, vres verify.Result) string {
	// New assistant turns take unconditional priority, even on wave rotation.
	if streamRes.NumTurns > wave.LastStopTurns || wave.LastStopAttemptID == "" {
		return store.NewAttemptID()
	}
	matching := vres.PostFPComplete && vres.PostWorkspaceFP == wave.LastStopFP && vres.ErrorHash == wave.LastStopErrorHash
	if (wave.LastStopFP == "" && wave.HandoffReason == "wave_rotation") || (wave.LastStopFP != "" && matching) {
		return wave.LastStopAttemptID
	}
	return store.NewAttemptID()
}

func (w *waveRun) verifyOuter(g *store.Goal, stream StreamSummary) error {
	ref := store.OuterVerifySlot(g)
	timeout := time.Duration(g.VerifyTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	vres := verify.RunPlan(w.wallCtx, verify.PlanOptions{Cwd: g.Cwd, Plan: g.GatePlan(), Timeout: timeout, Hooks: w.gateHooks(ref)})
	if vres.CleanupErr != nil {
		return fmt.Errorf("outer verify process group cleanup unconfirmed (retaining active wave for orphan recovery): %w", vres.CleanupErr)
	}
	if w.ctx.Err() != nil {
		return w.interrupt()
	}
	if vres.RegisterErr != nil {
		switch {
		case errors.Is(vres.RegisterErr, store.ErrStaleGeneration):
			return w.externalStop()
		case w.expired():
			return w.budget(w, "wall_budget_exceeded", "Wall budget exhausted during outer verify registration")
		case errors.Is(vres.RegisterErr, context.DeadlineExceeded):
			// A shorter plan deadline is not a wall budget failure.
			vres.Summary = fmt.Sprintf("FAIL: verify_cmd timed out after %s during process registration", timeout)
		default:
			w.errText = safety.SanitizeText(vres.RegisterErr.Error())
			return errors.Join(fmt.Errorf("register outer verify process: %w", vres.RegisterErr), w.finish(store.WaveFailed, "verify_register_error"))
		}
	}
	if vres.ArtifactReport.Passed || len(vres.ArtifactReport.Issues) > 0 {
		w.artifacts = &vres.ArtifactReport
	}
	w.receipt.ArtifactVerdict = "fail"
	if vres.Passed {
		w.receipt.ArtifactVerdict = "pass"
	}
	if err := w.syncWall(context.Background()); err != nil {
		return err
	}
	if w.ctx.Err() != nil {
		return w.interrupt()
	}
	if w.expired() {
		return w.budget(w, "wall_budget_exceeded", "Wall budget exhausted during outer verify")
	}
	ref.AttemptID = outerAttemptID(w.wave, stream, vres)
	var err error
	if vres.Passed {
		err = w.Store.CommitOuterVerifyPass(w.wallCtx, ref, vres.PostWorkspaceFP, w.term, w.duration, w.deadline)
		if err == nil {
			w.receipt.ResetReason = "verified"
			w.logf("goal %s: outer verification PASSED on wave %d; complete", w.id, g.CurrentWave)
			return nil
		}
	} else {
		err = w.recordFailure(g, ref, vres)
		if err == nil {
			return nil
		}
	}
	switch {
	case errors.Is(err, store.ErrGoalNotActive), errors.Is(err, store.ErrStaleGeneration):
		return w.externalStop()
	case errors.Is(err, store.ErrTokenBudgetExceeded):
		return w.budget(w, "token_budget_exceeded", "Token budget exhausted at outer commit")
	case errors.Is(err, store.ErrWallBudgetExceeded), errors.Is(err, context.DeadlineExceeded) && w.expired():
		return w.budget(w, "wall_budget_exceeded", "Wall budget exhausted at outer commit")
	case w.ctx.Err() != nil && errors.Is(err, w.ctx.Err()):
		return w.interrupt()
	default:
		return err
	}
}

func (w *waveRun) recordFailure(g *store.Goal, ref store.StopExecutionRecord, vres verify.Result) error {
	streak, err := w.Store.RecordOuterVerifyAttempt(w.wallCtx, ref, store.StopFailParams{
		WorkspaceFP: vres.PostWorkspaceFP, UnknownProgress: !vres.PostFPComplete,
		ErrorHash: vres.ErrorHash, ErrorTail: safety.SanitizeText(vres.Tail), Summary: safety.SanitizeText(vres.Summary), ExitCode: vres.ExitCode,
	})
	if err != nil {
		return err
	}
	current, err := w.Store.GetGoal(w.id)
	if err != nil {
		return err
	}
	if current.Status != store.StatusActive || current.RunGen != w.gen {
		return w.externalStop()
	}
	if err := w.Store.LogEvent(w.id, g.CurrentWave, "outer_verify_fail", fmt.Sprintf("Outer verification failed after wave %d: %s (streak %d/%d)", g.CurrentWave, safety.SanitizeText(vres.Summary), streak, g.MaxNoProgress), map[string]any{
		"exit_code": vres.ExitCode, "error_hash": vres.ErrorHash, "streak": streak, "unknown_progress_streak": current.UnknownProgressStreak, "failed_cmd_index": vres.FailedCmdIndex,
	}); err != nil {
		return err
	}
	if w.term == "MAX_INVOCATIONS" || w.term == "STOP_WAVE_ROTATION" {
		w.receipt.ExecutionOutcome = "wave_rotated"
	}
	if streak >= g.MaxNoProgress || current.UnknownProgressStreak >= max(g.MaxNoProgress, 3) {
		if err := w.finish(store.WaveCompleted, "blocked"); err != nil {
			return err
		}
		return w.block(g.CurrentWave, "goal_blocked", fmt.Sprintf("Outer circuit breaker tripped (identical %d/%d, unknown %d/%d)", streak, g.MaxNoProgress, current.UnknownProgressStreak, max(g.MaxNoProgress, 3)))
	}
	status, reason := store.WaveCompleted, "outer_verify_fail"
	if w.wave.HandoffReason == "wave_rotation" {
		status, reason = store.WaveRotated, "wave_rotation"
	} else if w.receipt.ExecutionOutcome == "wave_rotated" {
		status, reason = store.WaveRotated, w.term
	} else if w.term != "" && w.term != "NO_TOOL_CALL" {
		reason = w.term
	}
	w.logf("goal %s: wave %d ended (%s); outer verify failed (%s)", w.id, g.CurrentWave, reason, vres.Summary)
	return w.finish(status, reason)
}

func buildChildEnv(base []string, g *store.Goal, waveNum int, runGen int64, runToken, dbPath string) []string {
	filtered := make([]string, 0, len(base)+5)
	for _, kv := range base {
		key, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(key, "AGY_PERSIST_") || (runtime.GOOS == "windows" && strings.HasPrefix(strings.ToUpper(key), "AGY_PERSIST_")) {
			continue
		}
		filtered = append(filtered, kv)
	}
	return append(filtered,
		hooks.EnvGoalID+"="+g.ID,
		hooks.EnvWave+"="+strconv.Itoa(waveNum),
		hooks.EnvGen+"="+strconv.FormatInt(runGen, 10),
		hooks.EnvToken+"="+runToken,
		hooks.EnvDBPath+"="+dbPath,
	)
}

type waveExecResult struct {
	Summary             StreamSummary
	Stderr              string
	ErrText             string
	ExitCode            int
	TimedOut            bool
	LaunchFailed        bool
	TokenBudgetExceeded bool
	WallBudgetExceeded  bool
	UnconfirmedShutdown bool
	PersistErr          error
}

func (s *Supervisor) runWaveProcess(
	ctx context.Context,
	g *store.Goal,
	w *store.Wave,
	runGen int64,
	runToken string,
	prompt string,
	resumeConvID string,
	effWaveTimeout time.Duration,
	cappedByWallBudget bool,
	priorEffectiveTokens int64,
	hasWallBudget bool,
	wallDeadline time.Time,
) waveExecResult {
	var res waveExecResult

	args := buildAgyArgsWithTimeout(g, prompt, resumeConvID, effWaveTimeout)
	agyBin := g.AgyBin
	if agyBin == "" {
		agyBin = "agy"
	}
	resolvedBin, err := exec.LookPath(agyBin)
	if err != nil {
		res.LaunchFailed = true
		res.ErrText = fmt.Sprintf("start %s: %v", agyBin, err)
		res.ExitCode = 127
		return res
	}
	absBin, err := filepath.Abs(resolvedBin)
	if err != nil {
		res.LaunchFailed = true
		res.ErrText = fmt.Sprintf("resolve %s: %v", agyBin, err)
		res.ExitCode = 127
		return res
	}
	if err := checkExecutableAccessible(absBin); err != nil {
		res.LaunchFailed = true
		res.ErrText = fmt.Sprintf("start %s: %v", agyBin, err)
		res.ExitCode = 127
		return res
	}

	childEnv := buildChildEnv(os.Environ(), g, w.WaveNum, runGen, runToken, s.Store.DBPath())
	proc, err := startGatedWaveProcess(absBin, args, g.Cwd, childEnv)
	if err != nil {
		res.LaunchFailed = true
		res.ErrText = fmt.Sprintf("start %s: %v", agyBin, err)
		res.ExitCode = 127
		return res
	}

	cmd := proc.cmd
	stdoutR := proc.stdoutR
	stderrR := proc.stderrR
	childPID := proc.pid
	childPGID := proc.pgid
	childTicks := store.ProcessStartTicks(childPID)

	var waveCtx context.Context
	var waveCancel context.CancelFunc
	if hasWallBudget {
		parentWallCtx, parentWallCancel := context.WithDeadline(ctx, wallDeadline)
		defer parentWallCancel()
		if effWaveTimeout > 0 && !cappedByWallBudget {
			waveCtx, waveCancel = context.WithTimeout(parentWallCtx, effWaveTimeout)
		} else {
			waveCtx, waveCancel = context.WithCancel(parentWallCtx)
		}
	} else if effWaveTimeout > 0 {
		waveCtx, waveCancel = context.WithTimeout(ctx, effWaveTimeout)
	} else {
		waveCtx, waveCancel = context.WithCancel(ctx)
	}
	defer waveCancel()

	// Context dedicated to live stream SQLite persistence: cancelled immediately when waveCtx
	// cancels OR when pipeDrainTimeout expires so callbacks never stall shutdown or cancellation.
	streamPersistCtx, streamPersistCancel := context.WithCancel(waveCtx)
	defer streamPersistCancel()

	var (
		tokenExceeded atomic.Bool
		persistMu     sync.Mutex
		persistErr    error
	)
	recordPersistErr := func(e error) {
		if e == nil {
			return
		}
		persistMu.Lock()
		if persistErr == nil {
			persistErr = e
		}
		persistMu.Unlock()
	}

	// Start cancellation/deadline watcher BEFORE blocking child registration so slow registration
	// can NEVER let a quiet child exceed wallDeadline or survive cancellation!
	procDone := make(chan struct{})
	var killerWG sync.WaitGroup
	var pgidKillErr error
	killerWG.Add(1)
	go func() {
		defer killerWG.Done()
		select {
		case <-procDone:
			// Leader exited on its own; verify no stray descendants outlive the wave.
			pgidKillErr = proc.cleanupAfterNormalExit(500 * time.Millisecond)
			return
		case <-waveCtx.Done():
			proc.closeGate()
			pgidKillErr = proc.terminateGroup(1500 * time.Millisecond)
		}
	}()

	// Durably register child process identity BEFORE releasing the execution gate!
	if regErr := s.Store.SetWaveProcessContext(waveCtx, g.ID, w.WaveNum, runGen, childPID, childPGID, childTicks); regErr != nil {
		proc.closeGate()
		proc.forceKillNow()
		_ = cmd.Wait()
		close(procDone)
		killerWG.Wait()
		if pgidKillErr == nil {
			pgidKillErr = proc.terminateGroup(200 * time.Millisecond)
		}
		_ = stdoutR.Close()
		_ = stderrR.Close()
		if pgidKillErr != nil {
			res.UnconfirmedShutdown = true
			res.PersistErr = fmt.Errorf("register child process pid=%d pgid=%d failed (%v) and shutdown unconfirmed: %w", childPID, childPGID, regErr, pgidKillErr)
			res.ExitCode = 1
			res.ErrText = res.PersistErr.Error()
			return res
		}
		if errors.Is(regErr, context.DeadlineExceeded) && ctx.Err() == nil {
			res.TimedOut = true
			res.ExitCode = 124
			if cappedByWallBudget || (hasWallBudget && !time.Now().Before(wallDeadline)) {
				res.WallBudgetExceeded = true
				res.ErrText = fmt.Sprintf("wall budget exceeded during child registration (%ds)", g.WallBudgetSec)
			} else {
				res.ErrText = fmt.Sprintf("wave timed out during child registration (%s)", effWaveTimeout)
			}
			return res
		}
		if ctx.Err() != nil {
			res.ExitCode = 130
			res.ErrText = "canceled during child registration"
			return res
		}
		res.PersistErr = fmt.Errorf("register child process pid=%d pgid=%d: %w", childPID, childPGID, regErr)
		res.ExitCode = 1
		res.ErrText = res.PersistErr.Error()
		return res
	}

	if err := proc.releaseGate(); err != nil {
		proc.forceKillNow()
		if waveCtx.Err() == nil {
			res.LaunchFailed = true
			res.ErrText = fmt.Sprintf("release wave process: %v", err)
		}
	}

	var (
		stderrText string
		summary    StreamSummary
		scanErr    error
	)

	readersDone := make(chan struct{})
	go func() {
		var rwg sync.WaitGroup
		rwg.Add(2)

		go func() {
			defer rwg.Done()
			buf := safety.NewSanitizingBuffer(maxStderrCapture)
			_, _ = io.Copy(buf, stderrR)
			stderrText = buf.String()
		}()

		go func() {
			defer rwg.Done()
			var lastConvID string
			var onEvent func(StreamEvent, StreamSummary)
			if s.Logger != nil {
				isTTY := IsTerminal(s.Logger) && os.Getenv("NO_COLOR") == ""
				obs := newWaveProgressObserver(w.WaveNum, g.Cwd, isTTY, s.writeLine)
				onEvent = obs.Observe
			}
			summary, scanErr = ParseStreamWithObserver(stdoutR, func(sum StreamSummary) {
				// 1. Check live effective token budget FIRST — BEFORE any blocking SQLite writes!
				if g.TokenBudget > 0 && sum.EffectiveTokens >= g.TokenBudget-priorEffectiveTokens {
					if tokenExceeded.CompareAndSwap(false, true) {
						waveCancel()
					}
					return
				}
				// 2. Skip live blocking writes once wave cancellation, wall budget, or pipe drain fired.
				if waveCtx.Err() != nil || streamPersistCtx.Err() != nil {
					return
				}
				if hasWallBudget && !time.Now().Before(wallDeadline) {
					waveCancel()
					return
				}

				writeBudget := 1500 * time.Millisecond
				if hasWallBudget {
					if rw := time.Until(wallDeadline); rw <= 0 {
						waveCancel()
						return
					} else if rw < writeBudget {
						writeBudget = rw
					}
				}
				writeCtx, writeCancel := context.WithTimeout(streamPersistCtx, writeBudget)
				defer writeCancel()

				if sum.ConversationID != "" && sum.ConversationID != lastConvID {
					lastConvID = sum.ConversationID
					if wErr := s.Store.SetWaveConversationIDContext(writeCtx, g.ID, w.WaveNum, runGen, sum.ConversationID); wErr != nil {
						if errors.Is(wErr, store.ErrStaleGeneration) {
							waveCancel()
							return
						}
						if waveCtx.Err() == nil && streamPersistCtx.Err() == nil && !errors.Is(wErr, context.Canceled) {
							recordPersistErr(fmt.Errorf("persist wave conversation_id: %w", wErr))
							waveCancel()
							return
						}
					}
				}
				if hasUsage(sum.Usage) || sum.NumTurns > 0 {
					if wErr := s.Store.UpdateWaveUsageContext(writeCtx, g.ID, w.WaveNum, runGen, sum.Usage, sum.EffectiveTokens, sum.NumTurns, sum.DurationSeconds); wErr != nil {
						if errors.Is(wErr, store.ErrStaleGeneration) {
							waveCancel()
							return
						}
						if waveCtx.Err() == nil && streamPersistCtx.Err() == nil && !errors.Is(wErr, context.Canceled) {
							recordPersistErr(fmt.Errorf("persist wave usage: %w", wErr))
							waveCancel()
							return
						}
					}
				}
			}, onEvent)
		}()

		rwg.Wait()
		close(readersDone)
	}()

	waitErr := cmd.Wait()
	close(procDone)
	killerWG.Wait()

	// Bound pipe draining AND any in-flight SQLite callback after child exit so a detached
	// grandchild holding stdout/stderr or a contended DB can NEVER hang pipe shutdown.
	select {
	case <-readersDone:
	case <-time.After(pipeDrainTimeout):
		streamPersistCancel()
		_ = stdoutR.Close()
		_ = stderrR.Close()
		<-readersDone
	}
	streamPersistCancel()
	_ = stdoutR.Close()
	_ = stderrR.Close()

	res.Summary = summary
	res.Stderr = stderrText
	res.TokenBudgetExceeded = tokenExceeded.Load()

	if pgidKillErr != nil {
		res.UnconfirmedShutdown = true
		recordPersistErr(fmt.Errorf("terminate child process group %d: %w", childPGID, pgidKillErr))
	}

	// Final bounded persistence pass for conversation_id and authoritative usage.
	finalTimeout := 1500 * time.Millisecond
	if ctx.Err() != nil || (hasWallBudget && !time.Now().Before(wallDeadline)) {
		finalTimeout = 500 * time.Millisecond
	}
	finalCtx, finalCancel := context.WithTimeout(context.Background(), finalTimeout)
	defer finalCancel()
	if summary.ConversationID != "" {
		if fErr := s.Store.SetWaveConversationIDContext(finalCtx, g.ID, w.WaveNum, runGen, summary.ConversationID); fErr != nil && !errors.Is(fErr, store.ErrStaleGeneration) {
			recordPersistErr(fmt.Errorf("persist final conversation_id: %w", fErr))
		}
	}
	if hasUsage(summary.Usage) || summary.NumTurns > 0 {
		if fErr := s.Store.UpdateWaveUsageContext(finalCtx, g.ID, w.WaveNum, runGen, summary.Usage, summary.EffectiveTokens, summary.NumTurns, summary.DurationSeconds); fErr != nil && !errors.Is(fErr, store.ErrStaleGeneration) {
			recordPersistErr(fmt.Errorf("persist final wave usage: %w", fErr))
		}
	}

	persistMu.Lock()
	res.PersistErr = persistErr
	persistMu.Unlock()
	if res.PersistErr != nil {
		res.ExitCode = 1
		res.ErrText = res.PersistErr.Error()
		return res
	}

	if res.TokenBudgetExceeded {
		res.ExitCode = 125
		res.ErrText = fmt.Sprintf("token budget exceeded (effective %d + %d >= %d)", priorEffectiveTokens, summary.EffectiveTokens, g.TokenBudget)
		return res
	}

	if errors.Is(waveCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		res.TimedOut = true
		res.ExitCode = 124
		if cappedByWallBudget {
			res.WallBudgetExceeded = true
			res.ErrText = fmt.Sprintf("wall budget exceeded (%ds)", g.WallBudgetSec)
		} else {
			res.ErrText = fmt.Sprintf("wave timed out after %s", effWaveTimeout)
		}
		return res
	}

	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = 1
		}
		if summary.Error != "" {
			res.ErrText = summary.Error
		} else if strings.TrimSpace(stderrText) != "" {
			res.ErrText = strings.TrimSpace(stderrText)
		} else {
			res.ErrText = waitErr.Error()
		}
	} else if summary.Status == "ERROR" && summary.Error != "" {
		res.ErrText = summary.Error
	} else if scanErr != nil && !errors.Is(scanErr, os.ErrClosed) {
		res.ErrText = scanErr.Error()
	}

	return res
}
