package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"agy-persist/internal/hooks"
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
	Store  *store.Store
	Logger io.Writer
}

// New creates a Supervisor backed by st.
func New(st *store.Store, logger io.Writer) *Supervisor {
	return &Supervisor{
		Store:  st,
		Logger: logger,
	}
}

func (s *Supervisor) logf(format string, args ...any) {
	if s.Logger == nil {
		return
	}
	_, _ = fmt.Fprintf(s.Logger, "[agy-persist] "+format+"\n", args...)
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
	if strings.TrimSpace(goal.VerifyCmd) == "" && len(goal.Deliverables) == 0 {
		return fmt.Errorf("goal %s has neither verify_cmd nor deliverables configured", goal.ID)
	}
	if err := verify.ValidateDeliverables(goal.Deliverables); err != nil {
		return fmt.Errorf("invalid goal deliverables: %w", err)
	}
	if goal.Yolo && !goal.YoloExplicit && (overrides == nil || overrides.Yolo == nil) {
		return fmt.Errorf("goal %s has legacy yolo=true without explicit consent; pass --yolo explicitly to confirm permission bypass (or --yolo=false to disable)", goal.ID)
	}
	return nil
}

// ResumeGoal validates the goal gate and legacy yolo consent BEFORE PrepareResume, acquires the
// exclusive per-workspace lock FIRST, reconciles & terminates any surviving orphaned child/verify
// process groups, prepares resume in SQLite with CAS protection, and drives the supervisor loop
// while holding the same lock.
func (s *Supervisor) ResumeGoal(ctx context.Context, goalID string, overrides store.ResumeOverrides) (*store.Goal, int, error) {
	goal, err := s.Store.GetGoal(goalID)
	if err != nil {
		return nil, 0, err
	}
	if err := validateGoalForExecution(s.Store.DBPath(), goal, &overrides); err != nil {
		return nil, 0, err
	}
	lock, err := store.AcquireWorkspaceLock(goal.Cwd)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		_ = lock.Release()
	}()

	resumed, recovered, err := s.Store.PrepareResume(goalID, overrides)
	if err != nil {
		return nil, recovered, err
	}
	finalGoal, runErr := s.runGoalLocked(ctx, resumed.ID)
	return finalGoal, recovered, runErr
}

// RunGoal validates the goal gate and acquires the exclusive per-workspace lock to drive a goal
// until completion, block, pause/cancel, budget exhaustion, launch failure, or quota wait exhaustion.
func (s *Supervisor) RunGoal(ctx context.Context, goalID string) (*store.Goal, error) {
	goal, err := s.Store.GetGoal(goalID)
	if err != nil {
		return nil, err
	}
	if err := validateGoalForExecution(s.Store.DBPath(), goal, nil); err != nil {
		return nil, err
	}

	lock, err := store.AcquireWorkspaceLock(goal.Cwd)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = lock.Release()
	}()

	return s.runGoalLocked(ctx, goalID)
}

func (s *Supervisor) runGoalLocked(ctx context.Context, goalID string) (finalGoal *store.Goal, runErr error) {
	supPID := os.Getpid()
	supPGID := syscall.Getpgrp()
	supTicks := store.ProcessStartTicks(supPID)

	runGen, runToken, err := s.Store.StartSupervisorRun(goalID, supPID, supPGID, supTicks)
	if err != nil {
		if errors.Is(err, store.ErrGoalNotActive) {
			return s.Store.GetGoal(goalID)
		}
		return nil, err
	}
	defer func() {
		clearCtx, clearCancel := context.WithTimeout(context.Background(), 5*time.Second)
		clearErr := s.Store.ClearSupervisorProcessContext(clearCtx, goalID, runGen)
		clearCancel()
		if clearErr != nil && !errors.Is(clearErr, store.ErrStaleGeneration) {
			if runErr == nil {
				finalGoal = nil
				runErr = fmt.Errorf("clear supervisor process: %w", clearErr)
			} else {
				runErr = fmt.Errorf("%w (also failed to clear supervisor process: %v)", runErr, clearErr)
			}
		}
	}()

	// Establish ONE single absolute wallDeadline from (wall_budget_sec - wall_used_sec) covering
	// setup, prompt git snapshots, waves, quota backoff, and outer verification.
	runStart := time.Now()
	lastWallSync := runStart
	initialGoal, err := s.Store.GetGoal(goalID)
	if err != nil {
		return nil, err
	}
	hasWallBudget := initialGoal.WallBudgetSec > 0
	var wallDeadline time.Time
	wallCtx := ctx
	var wallCancel context.CancelFunc
	if hasWallBudget {
		remSec := float64(initialGoal.WallBudgetSec) - initialGoal.WallSeconds
		if remSec <= 0 {
			wallDeadline = runStart
		} else {
			wallDeadline = runStart.Add(time.Duration(remSec * float64(time.Second)))
		}
		wallCtx, wallCancel = context.WithDeadline(ctx, wallDeadline)
		defer wallCancel()
	}
	remWall := func() time.Duration {
		if !hasWallBudget {
			return 0
		}
		return time.Until(wallDeadline)
	}
	wallExceeded := func() bool {
		return hasWallBudget && !time.Now().Before(wallDeadline)
	}
	syncWallCtx := func(opCtx context.Context) error {
		now := time.Now()
		delta := now.Sub(lastWallSync).Seconds()
		if delta <= 0 {
			return nil
		}
		if err := s.Store.AddWallSecondsContext(opCtx, goalID, delta); err != nil {
			return err
		}
		lastWallSync = now
		return nil
	}
	syncWallCleanup := func() error {
		cCtx, cCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cCancel()
		return syncWallCtx(cCtx)
	}
	syncWallLive := func() error {
		if ctx.Err() != nil {
			return syncWallCleanup()
		}
		if hasWallBudget {
			err := syncWallCtx(wallCtx)
			if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
				return store.ErrWallBudgetExceeded
			}
			if errors.Is(err, context.Canceled) && ctx.Err() != nil {
				return syncWallCleanup()
			}
			return err
		}
		return syncWallCleanup()
	}
	transitionWallBudgetLimited := func(waveNum int, termReason, waveErrMsg string, durationSec float64, eventMsg string) (*store.Goal, error) {
		if err := syncWallCleanup(); err != nil {
			return nil, err
		}
		gCur, gErr := s.Store.GetGoal(goalID)
		if gErr != nil {
			return nil, gErr
		}
		if waveErrMsg == "" {
			waveErrMsg = fmt.Sprintf("wall budget exceeded (%.2fs >= %ds)", gCur.WallSeconds, gCur.WallBudgetSec)
		}
		if eventMsg == "" {
			eventMsg = fmt.Sprintf("Wall budget exhausted (%.2fs >= %ds)", gCur.WallSeconds, gCur.WallBudgetSec)
		}
		if _, err := s.Store.TransitionToBudgetLimited(
			goalID, waveNum, runGen, "wall_budget_exceeded", termReason,
			waveErrMsg, durationSec,
			"wall_budget_exceeded",
			eventMsg,
		); err != nil {
			return nil, err
		}
		s.logf("goal %s: %s; stopping as budget_limited", goalID, eventMsg)
		return s.Store.GetGoal(goalID)
	}

	for {
		if ctx.Err() != nil {
			if err := syncWallCleanup(); err != nil {
				return nil, fmt.Errorf("persist wall seconds on interrupt: %w", err)
			}
			if err := s.handleInterruptPause(goalID, 0, runGen, 0); err != nil {
				return nil, fmt.Errorf("persist interrupt pause: %w", err)
			}
			return s.Store.GetGoal(goalID)
		}

		goal, err := s.Store.GetGoal(goalID)
		if err != nil {
			return nil, err
		}

		// Stop immediately if terminal or externally paused/canceled/blocked.
		if goal.Status != store.StatusActive || goal.RunGen != runGen {
			return goal, nil
		}

		// Enforce hard wall & effective token budgets before launching a wave.
		if wallExceeded() {
			return transitionWallBudgetLimited(0, "", "", 0, "")
		}
		if goal.TokenBudget > 0 && goal.EffectiveTokens >= goal.TokenBudget {
			_, err := s.Store.TransitionToBudgetLimited(
				goalID, 0, runGen, "", "", "", 0,
				"token_budget_exceeded",
				fmt.Sprintf("Token budget exhausted (effective=%d >= %d)", goal.EffectiveTokens, goal.TokenBudget),
			)
			if err != nil {
				return nil, err
			}
			s.logf("goal %s reached token budget (effective=%d >= %d); stopping as budget_limited", goalID, goal.EffectiveTokens, goal.TokenBudget)
			return s.Store.GetGoal(goalID)
		}

		workWaves, err := s.Store.CountWorkWaves(goalID)
		if err != nil {
			return nil, err
		}
		if workWaves >= goal.MaxWaves {
			if _, err := s.Store.TransitionGoalStatusIf(goalID, runGen, []string{store.StatusActive}, store.StatusBlocked); err != nil {
				return nil, err
			}
			if err := s.Store.LogEvent(goalID, goal.CurrentWave, "max_waves_reached",
				fmt.Sprintf("Reached max waves limit (%d/%d) without passing verification", workWaves, goal.MaxWaves), nil); err != nil {
				return nil, err
			}
			s.logf("goal %s reached max waves (%d); marking blocked", goalID, goal.MaxWaves)
			return s.Store.GetGoal(goalID)
		}

		prevWaves, err := s.Store.ListWaves(goalID)
		if err != nil {
			return nil, err
		}

		// Build prompt (including git snapshot) strictly under the single absolute wallCtx/wallDeadline.
		prompt := BuildWavePromptContext(wallCtx, goal, goal.CurrentWave+1, prevWaves)
		if err := syncWallLive(); err != nil {
			if errors.Is(err, store.ErrWallBudgetExceeded) {
				return transitionWallBudgetLimited(0, "", "", 0, "Wall budget exhausted during wave setup")
			}
			return nil, err
		}
		if ctx.Err() != nil {
			if err := s.handleInterruptPause(goalID, 0, runGen, 0); err != nil {
				return nil, fmt.Errorf("persist interrupt pause: %w", err)
			}
			return s.Store.GetGoal(goalID)
		}
		if wallExceeded() {
			return transitionWallBudgetLimited(0, "", "", 0, "Wall budget exhausted during wave setup")
		}

		wave, err := s.Store.StartWave(goalID, runGen)
		if err != nil {
			if errors.Is(err, store.ErrGoalNotActive) || errors.Is(err, store.ErrStaleGeneration) {
				return s.Store.GetGoal(goalID)
			}
			return nil, err
		}

		// Derive per-wave timeout as min(wave_timeout, remaining_wall_budget).
		effWaveTimeout := time.Duration(goal.WaveTimeoutSec) * time.Second
		cappedByWallBudget := false
		if hasWallBudget {
			rw := remWall()
			if rw <= 0 {
				if _, err := s.Store.TransitionToBudgetLimited(
					goalID, wave.WaveNum, runGen, "wall_budget_exceeded", "",
					"wall budget exhausted before child launch", 0,
					"wall_budget_exceeded",
					fmt.Sprintf("Wall budget exhausted before launching wave %d", wave.WaveNum),
				); err != nil {
					return nil, err
				}
				return s.Store.GetGoal(goalID)
			}
			if effWaveTimeout <= 0 || rw <= effWaveTimeout {
				effWaveTimeout = rw
				cappedByWallBudget = true
			}
		}

		priorEffectiveTokens := goal.EffectiveTokens
		s.logf("goal %s: starting wave %d/%d (gen=%d model=%s effort=%s)", goal.ID, wave.WaveNum, goal.MaxWaves, runGen, goal.Model, goal.Effort)

		waveStart := time.Now()
		execRes := s.runWaveProcess(ctx, goal, wave, runGen, runToken, prompt, "", effWaveTimeout, cappedByWallBudget, priorEffectiveTokens, hasWallBudget, wallDeadline)
		wallDelta := time.Since(waveStart).Seconds()
		if !execRes.UnconfirmedShutdown {
			cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
			stopCleanErr := s.Store.CleanupDeadStopVerifiers(cleanCtx, goalID, wave.WaveNum, runGen)
			cleanCancel()
			if stopCleanErr != nil {
				return nil, fmt.Errorf("wave %d orphaned stop verify cleanup failed (retaining active wave for recovery): %w", wave.WaveNum, stopCleanErr)
			}
		}
		syncWallHitDeadline := false
		if err := syncWallLive(); err != nil {
			if errors.Is(err, store.ErrWallBudgetExceeded) {
				syncWallHitDeadline = true
			} else {
				return nil, err
			}
		}

		// Critical persistence / child registration / process-group shutdown failures MUST propagate.
		// If process shutdown was unconfirmed, retain wave as active (with child_pgid intact) for orphan recovery!
		if execRes.PersistErr != nil {
			if execRes.UnconfirmedShutdown {
				return nil, fmt.Errorf("wave %d child shutdown unconfirmed (retaining active wave for orphan recovery): %w", wave.WaveNum, execRes.PersistErr)
			}
			if finishErr := s.Store.FinishWave(goalID, wave.WaveNum, runGen, store.WaveFailed, "persistence_error", execRes.Summary.FinishedReason, execRes.PersistErr.Error(), false, wallDelta); finishErr != nil && !errors.Is(finishErr, store.ErrStaleGeneration) {
				return nil, fmt.Errorf("wave %d state persistence failed: %w (and failed to mark wave failed: %v)", wave.WaveNum, execRes.PersistErr, finishErr)
			}
			return nil, fmt.Errorf("wave %d state persistence failed: %w", wave.WaveNum, execRes.PersistErr)
		}

		// Explicit handling of missing/unlaunchable agy binary: fail immediately, NEVER run outer verify or mark complete.
		if execRes.LaunchFailed {
			if err := s.Store.FinishWave(goalID, wave.WaveNum, runGen, store.WaveFailed, "launch_failed", "", execRes.ErrText, false, wallDelta); err != nil {
				return nil, err
			}
			if _, err := s.Store.TransitionGoalStatusIf(goalID, runGen, []string{store.StatusActive}, store.StatusFailed); err != nil {
				return nil, err
			}
			if err := s.Store.LogEvent(goalID, wave.WaveNum, "wave_launch_failed", execRes.ErrText, nil); err != nil {
				return nil, err
			}
			failedGoal, _ := s.Store.GetGoal(goalID)
			return failedGoal, fmt.Errorf("launch wave %d failed: %s", wave.WaveNum, execRes.ErrText)
		}

		// Reload state in case hooks or external CLI updated SQLite during wave execution.
		goal, err = s.Store.GetGoal(goalID)
		if err != nil {
			return nil, err
		}
		curWave, err := s.Store.GetWave(goalID, wave.WaveNum)
		if err != nil {
			return nil, err
		}

		// 1. Cancellation ALWAYS takes precedence over outer verify, retries, and signal pause:
		// detect USER_CANCELED from Stop hook OR stream-json finished_reason (case-insensitive).
		streamCanceled := strings.EqualFold(strings.TrimSpace(execRes.Summary.FinishedReason), "USER_CANCELED")
		waveCanceled := curWave != nil && strings.EqualFold(strings.TrimSpace(curWave.TerminationReason), "USER_CANCELED")
		if goal.Status == store.StatusCanceled || streamCanceled || waveCanceled {
			if _, err := s.Store.CancelGoalFromSupervisor(goalID, wave.WaveNum, runGen, execRes.ErrText, wallDelta); err != nil {
				return nil, err
			}
			return s.Store.GetGoal(goalID)
		}

		// 2. Handle SIGINT/SIGTERM gracefully: preserve canceled/paused, else pause cleanly.
		if ctx.Err() != nil {
			if err := s.handleInterruptPause(goalID, wave.WaveNum, runGen, wallDelta); err != nil {
				return nil, fmt.Errorf("persist interrupt pause: %w", err)
			}
			return s.Store.GetGoal(goalID)
		}

		// 3. Respect external pause BEFORE budgets/quota/verify/retry.
		if goal.Status == store.StatusPaused {
			if err := s.Store.FinishWave(goalID, wave.WaveNum, runGen, store.WaveInterrupted, goal.Status, execRes.Summary.FinishedReason, execRes.ErrText, false, wallDelta); err != nil && !errors.Is(err, store.ErrStaleGeneration) {
				return nil, err
			}
			return goal, nil
		}

		// 4. Hard effective token budget enforcement (live mid-wave cancel OR cumulative effective tokens).
		if execRes.TokenBudgetExceeded || (goal.TokenBudget > 0 && goal.EffectiveTokens >= goal.TokenBudget) {
			if _, err := s.Store.TransitionToBudgetLimited(
				goalID, wave.WaveNum, runGen,
				"token_budget_exceeded", execRes.Summary.FinishedReason,
				fmt.Sprintf("token budget exceeded (effective=%d >= %d)", goal.EffectiveTokens, goal.TokenBudget),
				wallDelta,
				"token_budget_exceeded",
				fmt.Sprintf("Token budget exhausted during wave %d (effective=%d >= %d)", wave.WaveNum, goal.EffectiveTokens, goal.TokenBudget),
			); err != nil {
				return nil, err
			}
			s.logf("goal %s: token budget exceeded (effective=%d >= %d); stopping as budget_limited", goalID, goal.EffectiveTokens, goal.TokenBudget)
			return s.Store.GetGoal(goalID)
		}

		// 5. Hard wall budget enforcement (wave timed out against wall budget OR single wallDeadline elapsed).
		if execRes.WallBudgetExceeded || wallExceeded() || syncWallHitDeadline {
			return transitionWallBudgetLimited(wave.WaveNum, execRes.Summary.FinishedReason, "", wallDelta,
				fmt.Sprintf("Wall budget exhausted during wave %d", wave.WaveNum))
		}

		// 6. Detect genuine provider quota / HTTP 429 / throttling errors -> rest with zero tokens burned.
		if IsQuotaError(execRes.Summary, execRes.Stderr) {
			errMsg := strings.TrimSpace(execRes.Summary.Error)
			if errMsg == "" {
				errMsg = strings.TrimSpace(execRes.Stderr)
			}
			waits, transitioned, err := s.Store.TransitionToUsageLimited(
				goalID, wave.WaveNum, runGen, execRes.Summary.FinishedReason, truncateText(errMsg, 300), wallDelta, goal.MaxQuotaWaits,
			)
			if err != nil {
				return nil, err
			}
			if !transitioned {
				// External pause/cancel happened concurrently; never override it.
				return s.Store.GetGoal(goalID)
			}

			if waits > goal.MaxQuotaWaits {
				s.logf("goal %s: exceeded max quota waits (%d/%d); stopping as usage_limited", goalID, waits, goal.MaxQuotaWaits)
				return s.Store.GetGoal(goalID)
			}

			base := time.Duration(goal.QuotaBackoffMS) * time.Millisecond
			if base <= 0 {
				base = 5 * time.Minute
			}
			mult := waits
			if mult > 4 {
				mult = 4
			}
			backoff := base * time.Duration(mult)

			// Never sleep past the single absolute wallDeadline.
			if hasWallBudget {
				rw := remWall()
				if rw <= 0 || backoff >= rw {
					if _, err := s.Store.TransitionToBudgetLimited(
						goalID, 0, runGen, "", "", "", 0,
						"wall_budget_exceeded",
						fmt.Sprintf("Quota backoff (%s) exceeds remaining wall budget (%s)", backoff, rw.Round(time.Millisecond)),
					); err != nil {
						return nil, err
					}
					s.logf("goal %s: quota backoff (%s) exceeds remaining wall budget (%s); stopping as budget_limited", goalID, backoff, rw.Round(time.Millisecond))
					return s.Store.GetGoal(goalID)
				}
			}

			s.logf("goal %s: usage_limited (%d/%d), resting %s with 0 tokens burned", goalID, waits, goal.MaxQuotaWaits, backoff)
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				if err := syncWallCleanup(); err != nil {
					return nil, fmt.Errorf("persist wall seconds on backoff interrupt: %w", err)
				}
				if err := s.handleInterruptPause(goalID, 0, runGen, 0); err != nil {
					return nil, fmt.Errorf("persist interrupt pause during backoff: %w", err)
				}
				return s.Store.GetGoal(goalID)
			case <-timer.C:
				if err := syncWallLive(); err != nil {
					if errors.Is(err, store.ErrWallBudgetExceeded) {
						return transitionWallBudgetLimited(0, "", "", 0, "Wall budget exhausted after quota backoff")
					}
					return nil, err
				}
			}

			if wallExceeded() {
				if _, err := s.Store.TransitionToBudgetLimited(
					goalID, 0, runGen, "", "", "", 0,
					"wall_budget_exceeded",
					"Wall budget exhausted after quota backoff",
				); err != nil {
					return nil, err
				}
				return s.Store.GetGoal(goalID)
			}

			// Atomically resume usage_limited -> active ONLY if not externally paused/canceled during sleep!
			resumed, err := s.Store.ResumeFromUsageLimited(goalID, wave.WaveNum, runGen, backoff)
			if err != nil {
				return nil, err
			}
			if !resumed {
				return s.Store.GetGoal(goalID)
			}
			continue
		}

		// 7. Respect Stop-hook circuit breaker if it already marked goal blocked.
		if goal.Status == store.StatusBlocked {
			if err := s.Store.FinishWave(goalID, wave.WaveNum, runGen, store.WaveCompleted, "blocked", execRes.Summary.FinishedReason, execRes.ErrText, false, wallDelta); err != nil {
				return nil, err
			}
			s.logf("goal %s: blocked by no-progress circuit breaker (%d/%d)", goalID, goal.NoProgressStreak, goal.MaxNoProgress)
			return goal, nil
		}

		// 8. Re-read goal status right BEFORE outer verify (never verify or commit if paused/canceled).
		goal, err = s.Store.GetGoal(goalID)
		if err != nil {
			return nil, err
		}
		if goal.Status != store.StatusActive || goal.RunGen != runGen {
			if err := s.Store.FinishWave(goalID, wave.WaveNum, runGen, store.WaveInterrupted, goal.Status, execRes.Summary.FinishedReason, execRes.ErrText, false, wallDelta); err != nil && !errors.Is(err, store.ErrStaleGeneration) {
				return nil, err
			}
			return goal, nil
		}

		// 9. FAIL-CLOSED OUTER VERIFICATION: ALWAYS execute verify.Run fresh under the single wallDeadline
		// and record its process group in SQLite so SIGKILL during verification is cleaned up on resume.
		verifyTimeout := time.Duration(goal.VerifyTimeoutSec) * time.Second
		if verifyTimeout <= 0 {
			verifyTimeout = 120 * time.Second
		}
		if hasWallBudget {
			rw := remWall()
			if rw <= 0 {
				if _, err := s.Store.TransitionToBudgetLimited(
					goalID, wave.WaveNum, runGen, "wall_budget_exceeded", execRes.Summary.FinishedReason,
					"wall budget exhausted before outer verification", wallDelta,
					"wall_budget_exceeded",
					fmt.Sprintf("Wall budget exhausted before outer verify on wave %d", wave.WaveNum),
				); err != nil {
					return nil, err
				}
				return s.Store.GetGoal(goalID)
			}
			if rw < verifyTimeout {
				verifyTimeout = rw
			}
		}

		verifyRegistered := false
		var regVerifyPID, regVerifyPGID int
		var regVerifyTicks string
		vres := verify.Run(wallCtx, verify.Options{
			Cwd:          goal.Cwd,
			VerifyCmd:    goal.VerifyCmd,
			Deliverables: goal.Deliverables,
			Timeout:      verifyTimeout,
			OnProcessStart: func(regCtx context.Context, pid, pgid int) error {
				ticks := store.ProcessStartTicks(pid)
				if err := s.Store.SetWaveVerifyProcessContext(regCtx, goalID, wave.WaveNum, runGen, pid, pgid, ticks); err != nil {
					return err
				}
				regVerifyPID = pid
				regVerifyPGID = pgid
				regVerifyTicks = ticks
				verifyRegistered = true
				return nil
			},
		})
		if vres.CleanupErr != nil {
			// NEVER clear verify process metadata or commit complete if -pgid was not confirmed gone (ESRCH)!
			return nil, fmt.Errorf("outer verify process group cleanup unconfirmed (retaining active wave for orphan recovery): %w", vres.CleanupErr)
		}
		if verifyRegistered {
			clearCtx, clearCancel := context.WithTimeout(context.Background(), 5*time.Second)
			clearErr := s.Store.ClearWaveVerifyProcessContext(clearCtx, goalID, wave.WaveNum, runGen, regVerifyPID, regVerifyPGID, regVerifyTicks)
			clearCancel()
			if clearErr != nil && !errors.Is(clearErr, store.ErrStaleGeneration) {
				return nil, fmt.Errorf("clear outer verify process: %w", clearErr)
			}
		}
		if vres.RegisterErr != nil {
			if errors.Is(vres.RegisterErr, store.ErrStaleGeneration) {
				return s.Store.GetGoal(goalID)
			}
			if ctx.Err() != nil {
				if err := syncWallCleanup(); err != nil {
					return nil, fmt.Errorf("persist wall seconds on verify register interrupt: %w", err)
				}
				if err := s.handleInterruptPause(goalID, wave.WaveNum, runGen, wallDelta); err != nil {
					return nil, fmt.Errorf("persist interrupt pause on verify register: %w", err)
				}
				return s.Store.GetGoal(goalID)
			}
			// Mark budget_limited ONLY when the actual wall budget has expired — NEVER when a shorter
			// verify_timeout expired during registration while wall budget still remains!
			if hasWallBudget && (wallExceeded() || errors.Is(wallCtx.Err(), context.DeadlineExceeded)) {
				return transitionWallBudgetLimited(wave.WaveNum, execRes.Summary.FinishedReason,
					"wall budget exceeded during outer verify registration", wallDelta,
					fmt.Sprintf("Wall budget exhausted during outer verify registration on wave %d", wave.WaveNum))
			}
			if errors.Is(vres.RegisterErr, context.DeadlineExceeded) {
				// Short verify_timeout expired during registration while wall budget remains:
				// record a normal outer verify timeout failure and allow subsequent waves to proceed.
				vres.Passed = false
				vres.TimedOut = true
				vres.ExitCode = 124
				vres.Summary = fmt.Sprintf("FAIL: verify_cmd timed out after %s during process registration", verifyTimeout)
				vres.RegisterErr = nil
			} else {
				if finishErr := s.Store.FinishWave(goalID, wave.WaveNum, runGen, store.WaveFailed, "verify_register_error", execRes.Summary.FinishedReason, vres.RegisterErr.Error(), false, wallDelta); finishErr != nil && !errors.Is(finishErr, store.ErrStaleGeneration) {
					return nil, fmt.Errorf("register outer verify process: %w (and failed to mark wave failed: %v)", vres.RegisterErr, finishErr)
				}
				return nil, fmt.Errorf("register outer verify process: %w", vres.RegisterErr)
			}
		}
		if err := syncWallLive(); err != nil {
			if errors.Is(err, store.ErrWallBudgetExceeded) {
				return transitionWallBudgetLimited(wave.WaveNum, execRes.Summary.FinishedReason, "", wallDelta,
					fmt.Sprintf("Wall budget exhausted during outer verify on wave %d", wave.WaveNum))
			}
			return nil, err
		}

		if ctx.Err() != nil {
			if err := s.handleInterruptPause(goalID, wave.WaveNum, runGen, wallDelta); err != nil {
				return nil, fmt.Errorf("persist interrupt pause after verify: %w", err)
			}
			return s.Store.GetGoal(goalID)
		}

		// Recheck single absolute wallDeadline RIGHT BEFORE committing complete:
		// never commit complete if the hard wall budget was exceeded!
		if wallExceeded() {
			return transitionWallBudgetLimited(wave.WaveNum, execRes.Summary.FinishedReason, "", wallDelta,
				fmt.Sprintf("Wall budget exhausted during outer verify on wave %d", wave.WaveNum))
		}

		if vres.Passed {
			// Single atomic SQLite transaction committing wave completed + verify_passed=1 + goal complete + completed_at,
			// honoring wallCtx AND re-checking wallDeadline INSIDE BEGIN IMMEDIATE after acquiring the write lock!
			if err := s.Store.CommitWaveAndGoalCompleteContext(wallCtx, goalID, wave.WaveNum, runGen, vres.WorkspaceFP, execRes.Summary.FinishedReason, wallDelta, wallDeadline); err != nil {
				if errors.Is(err, store.ErrWallBudgetExceeded) || (hasWallBudget && errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil) {
					return transitionWallBudgetLimited(wave.WaveNum, execRes.Summary.FinishedReason,
						"wall budget exceeded before atomic completion commit", wallDelta,
						fmt.Sprintf("Wall budget exhausted before completion commit on wave %d", wave.WaveNum))
				}
				if errors.Is(err, store.ErrGoalNotActive) || errors.Is(err, store.ErrStaleGeneration) {
					// Goal was paused or canceled while outer verification was running; preserve that state!
					latest, gErr := s.Store.GetGoal(goalID)
					if gErr != nil {
						return nil, gErr
					}
					handoff := "interrupted"
					if latest != nil {
						handoff = latest.Status
					}
					if fErr := s.Store.FinishWave(goalID, wave.WaveNum, runGen, store.WaveInterrupted, handoff, execRes.Summary.FinishedReason, "", false, wallDelta); fErr != nil && !errors.Is(fErr, store.ErrStaleGeneration) {
						return nil, fErr
					}
					return latest, nil
				}
				return nil, err
			}
			s.logf("goal %s: outer verification PASSED on wave %d; complete", goalID, wave.WaveNum)
			return s.Store.GetGoal(goalID)
		}

		// Outer verify FAILED — re-read goal to respect any pause/cancel issued during verify.
		goal, err = s.Store.GetGoal(goalID)
		if err != nil {
			return nil, err
		}
		if goal.Status != store.StatusActive || goal.RunGen != runGen {
			if err := s.Store.FinishWave(goalID, wave.WaveNum, runGen, store.WaveInterrupted, goal.Status, execRes.Summary.FinishedReason, execRes.ErrText, false, wallDelta); err != nil && !errors.Is(err, store.ErrStaleGeneration) {
				return nil, err
			}
			return goal, nil
		}

		hookRotatedSameState := curWave != nil &&
			curWave.HandoffReason == "wave_rotation" &&
			vres.WorkspaceFP != "" &&
			vres.WorkspaceFP == goal.LastWorkspaceFP &&
			vres.ErrorHash == goal.LastErrorHash

		newStreak := goal.NoProgressStreak
		if !hookRotatedSameState {
			var recErr error
			newStreak, recErr = s.Store.RecordOuterVerifyFail(
				goalID,
				wave.WaveNum,
				runGen,
				vres.WorkspaceFP,
				vres.ErrorHash,
				vres.Tail,
				vres.Summary,
				vres.ExitCode,
				true, // update no_progress_streak
			)
			if recErr != nil {
				if errors.Is(recErr, store.ErrGoalNotActive) || errors.Is(recErr, store.ErrStaleGeneration) {
					return s.Store.GetGoal(goalID)
				}
				return nil, recErr
			}
		}

		if err := s.Store.LogEvent(goalID, wave.WaveNum, "outer_verify_fail",
			fmt.Sprintf("Outer verification failed after wave %d: %s (streak %d/%d)", wave.WaveNum, vres.Summary, newStreak, goal.MaxNoProgress),
			map[string]any{
				"exit_code":  vres.ExitCode,
				"error_hash": vres.ErrorHash,
				"streak":     newStreak,
			}); err != nil {
			return nil, err
		}

		if newStreak >= goal.MaxNoProgress {
			if err := s.Store.FinishWave(goalID, wave.WaveNum, runGen, store.WaveCompleted, "blocked", execRes.Summary.FinishedReason, execRes.ErrText, false, wallDelta); err != nil {
				return nil, err
			}
			if _, err := s.Store.TransitionGoalStatusIf(goalID, runGen, []string{store.StatusActive}, store.StatusBlocked); err != nil {
				return nil, err
			}
			if err := s.Store.LogEvent(goalID, wave.WaveNum, "goal_blocked",
				fmt.Sprintf("Outer circuit breaker tripped (%d/%d identical failures)", newStreak, goal.MaxNoProgress), nil); err != nil {
				return nil, err
			}
			s.logf("goal %s: blocked after %d/%d identical failures", goalID, newStreak, goal.MaxNoProgress)
			return s.Store.GetGoal(goalID)
		}

		waveStatus := store.WaveCompleted
		handoffReason := "outer_verify_fail"
		if curWave != nil && curWave.HandoffReason == "wave_rotation" {
			waveStatus = store.WaveRotated
			handoffReason = "wave_rotation"
		} else if execRes.TimedOut {
			waveStatus = store.WaveFailed
			handoffReason = "wave_timeout"
		} else if execRes.Summary.FinishedReason != "" && execRes.Summary.FinishedReason != "NO_TOOL_CALL" {
			handoffReason = execRes.Summary.FinishedReason
		} else if curWave != nil && curWave.TerminationReason != "" && curWave.TerminationReason != "NO_TOOL_CALL" {
			handoffReason = curWave.TerminationReason
		} else if execRes.ErrText != "" {
			waveStatus = store.WaveFailed
		}

		if err := s.Store.FinishWave(goalID, wave.WaveNum, runGen, waveStatus, handoffReason, execRes.Summary.FinishedReason, execRes.ErrText, false, wallDelta); err != nil {
			return nil, err
		}
		s.logf("goal %s: wave %d ended (%s); outer verify failed (%s) -> shifting to fresh wave %d",
			goalID, wave.WaveNum, handoffReason, vres.Summary, wave.WaveNum+1)
	}
}

func (s *Supervisor) handleInterruptPause(goalID string, waveNum int, runGen int64, wallDelta float64) error {
	g, err := s.Store.GetGoal(goalID)
	if err != nil {
		return err
	}
	handoff := "signal_pause"
	if g.Status == store.StatusCanceled {
		handoff = "canceled"
	} else if g.Status == store.StatusPaused {
		handoff = "paused"
	}
	if waveNum > 0 {
		if err := s.Store.FinishWave(goalID, waveNum, runGen, store.WaveInterrupted, handoff, "", "interrupted by signal", false, wallDelta); err != nil && !errors.Is(err, store.ErrStaleGeneration) {
			return err
		}
	}
	// Only transition active or usage_limited -> paused; NEVER overwrite canceled, complete, blocked, or already paused.
	transitioned, err := s.Store.TransitionGoalStatusIf(goalID, runGen, []string{store.StatusActive, store.StatusUsageLimited}, store.StatusPaused)
	if err != nil {
		return err
	}
	if transitioned {
		if err := s.Store.LogEvent(goalID, waveNum, "goal_paused", "Supervisor received signal; paused cleanly", nil); err != nil {
			return err
		}
	}
	return nil
}

func buildChildEnv(base []string, g *store.Goal, waveNum int, runGen int64, runToken, dbPath string) []string {
	filtered := make([]string, 0, len(base)+5)
	for _, kv := range base {
		if strings.HasPrefix(kv, "AGY_PERSIST_") {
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
	if binfo, statErr := os.Stat(absBin); statErr != nil || binfo.IsDir() || binfo.Mode().Perm()&0o111 == 0 {
		res.LaunchFailed = true
		res.ErrText = fmt.Sprintf("start %s: executable not accessible", agyBin)
		res.ExitCode = 127
		return res
	}

	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		res.LaunchFailed = true
		res.ErrText = fmt.Sprintf("stdout pipe: %v", err)
		res.ExitCode = 1
		return res
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		res.LaunchFailed = true
		res.ErrText = fmt.Sprintf("stderr pipe: %v", err)
		res.ExitCode = 1
		return res
	}
	gateR, gateW, err := os.Pipe()
	if err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		res.LaunchFailed = true
		res.ErrText = fmt.Sprintf("gate pipe: %v", err)
		res.ExitCode = 1
		return res
	}

	gateArgs := make([]string, 0, len(args)+4)
	gateArgs = append(gateArgs, "-c", `IFS= read -r g <&3 || exit 125; [ "$g" = "go" ] || exit 125; exec 3<&-; exec "$@"`, "agy-gate", absBin)
	gateArgs = append(gateArgs, args...)
	cmd := exec.Command("sh", gateArgs...)
	cmd.Dir = g.Cwd
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = pipeDrainTimeout
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	cmd.ExtraFiles = []*os.File{gateR}
	cmd.Env = buildChildEnv(os.Environ(), g, w.WaveNum, runGen, runToken, s.Store.DBPath())

	if err := cmd.Start(); err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		_ = gateR.Close()
		_ = gateW.Close()
		res.LaunchFailed = true
		res.ErrText = fmt.Sprintf("start %s: %v", agyBin, err)
		res.ExitCode = 127
		return res
	}

	// Close parent write ends (and child gate read end) immediately so EOF propagates cleanly.
	_ = stdoutW.Close()
	_ = stderrW.Close()
	_ = gateR.Close()

	childPID := cmd.Process.Pid
	childPGID := childPID
	childTicks := store.ProcessStartTicks(childPID)

	var gateMu sync.Mutex
	gateClosed := false
	closeGate := func() {
		gateMu.Lock()
		if !gateClosed {
			gateClosed = true
			_ = gateW.Close()
		}
		gateMu.Unlock()
	}
	releaseGate := func() error {
		gateMu.Lock()
		defer gateMu.Unlock()
		if gateClosed {
			return os.ErrClosed
		}
		_, wErr := gateW.Write([]byte("go\n"))
		gateClosed = true
		cErr := gateW.Close()
		if wErr != nil {
			return wErr
		}
		return cErr
	}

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
			// Leader exited on its own; verify no stray same-pgid descendants outlive the wave.
			if store.ProcessGroupAlive(childPGID) {
				pgidKillErr = store.TerminateOwnedProcessGroup(childPGID, 500*time.Millisecond)
			}
			return
		case <-waveCtx.Done():
			closeGate()
			pgidKillErr = store.TerminateOwnedProcessGroup(childPGID, 1500*time.Millisecond)
		}
	}()

	// Durably register child process identity BEFORE releasing the execution gate!
	if regErr := s.Store.SetWaveProcessContext(waveCtx, g.ID, w.WaveNum, runGen, childPID, childPGID, childTicks); regErr != nil {
		closeGate()
		_ = syscall.Kill(-childPGID, syscall.SIGKILL)
		_ = cmd.Wait()
		close(procDone)
		killerWG.Wait()
		if pgidKillErr == nil {
			pgidKillErr = store.TerminateOwnedProcessGroup(childPGID, 200*time.Millisecond)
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

	if err := releaseGate(); err != nil {
		_ = syscall.Kill(-childPGID, syscall.SIGKILL)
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
			limited := io.LimitReader(stderrR, maxStderrCapture)
			b, _ := io.ReadAll(limited)
			_, _ = io.Copy(io.Discard, stderrR)
			stderrText = string(b)
		}()

		go func() {
			defer rwg.Done()
			var lastConvID string
			summary, scanErr = ParseStream(stdoutR, func(sum StreamSummary) {
				// 1. Check live effective token budget FIRST — BEFORE any blocking SQLite writes!
				if g.TokenBudget > 0 && priorEffectiveTokens+sum.EffectiveTokens >= g.TokenBudget {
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
			})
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
