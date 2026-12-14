package supervisor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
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

// ResumeGoal acquires the exclusive per-workspace lock FIRST, reconciles & terminates any surviving
// orphaned child process groups, prepares resume in SQLite, and drives the supervisor loop while
// holding the same lock.
func (s *Supervisor) ResumeGoal(ctx context.Context, goalID string, overrides store.ResumeOverrides) (*store.Goal, int, error) {
	goal, err := s.Store.GetGoal(goalID)
	if err != nil {
		return nil, 0, err
	}
	if err := ValidateModel(goal.Model); err != nil {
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

// RunGoal acquires the exclusive per-workspace lock and drives a goal until completion, block,
// pause/cancel, budget exhaustion, launch failure, or quota wait exhaustion.
func (s *Supervisor) RunGoal(ctx context.Context, goalID string) (*store.Goal, error) {
	goal, err := s.Store.GetGoal(goalID)
	if err != nil {
		return nil, err
	}
	if err := ValidateModel(goal.Model); err != nil {
		return nil, err
	}
	if strings.TrimSpace(goal.VerifyCmd) == "" && len(goal.Deliverables) == 0 {
		return nil, errors.New("goal has neither verify_cmd nor deliverables configured")
	}
	if err := verify.ValidateDeliverables(goal.Deliverables); err != nil {
		return nil, fmt.Errorf("invalid goal deliverables: %w", err)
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

func remainingWallBudget(g *store.Goal) (time.Duration, bool) {
	if g.WallBudgetSec <= 0 {
		return 0, false
	}
	remSec := float64(g.WallBudgetSec) - g.WallSeconds
	if remSec <= 0 {
		return 0, true
	}
	return time.Duration(remSec * float64(time.Second)), true
}

func (s *Supervisor) runGoalLocked(ctx context.Context, goalID string) (*store.Goal, error) {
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
		_ = s.Store.ClearSupervisorProcess(goalID, runGen)
	}()

	for {
		if ctx.Err() != nil {
			s.handleInterruptPause(goalID, 0, runGen, 0)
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

		// Enforce hard wall & token budgets before launching a wave.
		remWall, hasWallBudget := remainingWallBudget(goal)
		if hasWallBudget && remWall <= 0 {
			_, err := s.Store.TransitionToBudgetLimited(
				goalID, 0, runGen, "", "", "", 0,
				"wall_budget_exceeded",
				fmt.Sprintf("Wall budget exhausted (%.1fs >= %ds)", goal.WallSeconds, goal.WallBudgetSec),
			)
			if err != nil {
				return nil, err
			}
			s.logf("goal %s reached wall budget (%ds); stopping as budget_limited", goalID, goal.WallBudgetSec)
			return s.Store.GetGoal(goalID)
		}
		if goal.TokenBudget > 0 && goal.TotalTokens >= goal.TokenBudget {
			_, err := s.Store.TransitionToBudgetLimited(
				goalID, 0, runGen, "", "", "", 0,
				"token_budget_exceeded",
				fmt.Sprintf("Token budget exhausted (%d >= %d)", goal.TotalTokens, goal.TokenBudget),
			)
			if err != nil {
				return nil, err
			}
			s.logf("goal %s reached token budget (%d); stopping as budget_limited", goalID, goal.TokenBudget)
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
			_ = s.Store.LogEvent(goalID, goal.CurrentWave, "max_waves_reached",
				fmt.Sprintf("Reached max waves limit (%d/%d) without passing verification", workWaves, goal.MaxWaves), nil)
			s.logf("goal %s reached max waves (%d); marking blocked", goalID, goal.MaxWaves)
			return s.Store.GetGoal(goalID)
		}

		prevWaves, err := s.Store.ListWaves(goalID)
		if err != nil {
			return nil, err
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
			if effWaveTimeout <= 0 || remWall <= effWaveTimeout {
				effWaveTimeout = remWall
				cappedByWallBudget = true
			}
		}

		priorTokens := goal.TotalTokens
		prompt := BuildWavePrompt(goal, wave.WaveNum, prevWaves)
		s.logf("goal %s: starting wave %d/%d (gen=%d model=%s effort=%s)", goal.ID, wave.WaveNum, goal.MaxWaves, runGen, goal.Model, goal.Effort)

		waveStart := time.Now()
		execRes := s.runWaveProcess(ctx, goal, wave, runGen, runToken, prompt, "", effWaveTimeout, cappedByWallBudget, priorTokens)
		wallDelta := time.Since(waveStart).Seconds()
		if err := s.Store.AddWallSeconds(goal.ID, wallDelta); err != nil {
			return nil, err
		}

		// Explicit handling of missing/unlaunchable agy binary: fail immediately, NEVER run outer verify or mark complete.
		if execRes.LaunchFailed {
			if err := s.Store.FinishWave(goalID, wave.WaveNum, runGen, store.WaveFailed, "launch_failed", "", execRes.ErrText, false, wallDelta); err != nil {
				return nil, err
			}
			if _, err := s.Store.TransitionGoalStatusIf(goalID, runGen, []string{store.StatusActive}, store.StatusFailed); err != nil {
				return nil, err
			}
			_ = s.Store.LogEvent(goalID, wave.WaveNum, "wave_launch_failed", execRes.ErrText, nil)
			failedGoal, _ := s.Store.GetGoal(goalID)
			return failedGoal, fmt.Errorf("launch wave %d failed: %s", wave.WaveNum, execRes.ErrText)
		}

		// Reload state in case hooks or external CLI updated SQLite during wave execution.
		goal, err = s.Store.GetGoal(goalID)
		if err != nil {
			return nil, err
		}
		curWave, _ := s.Store.GetWave(goalID, wave.WaveNum)

		// 1. Handle SIGINT/SIGTERM gracefully: preserve canceled/paused, else pause cleanly.
		if ctx.Err() != nil {
			s.handleInterruptPause(goalID, wave.WaveNum, runGen, wallDelta)
			return s.Store.GetGoal(goalID)
		}

		// 2. Respect external pause/cancel (or Stop hook USER_CANCELED) BEFORE quota/verify/retry.
		if goal.Status == store.StatusPaused || goal.Status == store.StatusCanceled {
			_ = s.Store.FinishWave(goalID, wave.WaveNum, runGen, store.WaveInterrupted, goal.Status, execRes.Summary.FinishedReason, execRes.ErrText, false, wallDelta)
			return goal, nil
		}

		// 3. Hard token budget enforcement (live mid-wave cancel OR post-wave total).
		if execRes.TokenBudgetExceeded || (goal.TokenBudget > 0 && goal.TotalTokens >= goal.TokenBudget) {
			if _, err := s.Store.TransitionToBudgetLimited(
				goalID, wave.WaveNum, runGen,
				"token_budget_exceeded", execRes.Summary.FinishedReason,
				fmt.Sprintf("token budget exceeded (%d >= %d)", goal.TotalTokens, goal.TokenBudget),
				wallDelta,
				"token_budget_exceeded",
				fmt.Sprintf("Token budget exhausted during wave %d (%d >= %d)", wave.WaveNum, goal.TotalTokens, goal.TokenBudget),
			); err != nil {
				return nil, err
			}
			s.logf("goal %s: token budget exceeded (%d >= %d); stopping as budget_limited", goalID, goal.TotalTokens, goal.TokenBudget)
			return s.Store.GetGoal(goalID)
		}

		// 4. Hard wall budget enforcement (wave timed out against wall budget OR total wall exhausted).
		remWallAfterWave, hasWallAfterWave := remainingWallBudget(goal)
		if execRes.WallBudgetExceeded || (hasWallAfterWave && remWallAfterWave <= 0) {
			if _, err := s.Store.TransitionToBudgetLimited(
				goalID, wave.WaveNum, runGen,
				"wall_budget_exceeded", execRes.Summary.FinishedReason,
				fmt.Sprintf("wall budget exceeded (%.1fs >= %ds)", goal.WallSeconds, goal.WallBudgetSec),
				wallDelta,
				"wall_budget_exceeded",
				fmt.Sprintf("Wall budget exhausted during wave %d (%.1fs >= %ds)", wave.WaveNum, goal.WallSeconds, goal.WallBudgetSec),
			); err != nil {
				return nil, err
			}
			s.logf("goal %s: wall budget exceeded (%.1fs >= %ds); stopping as budget_limited", goalID, goal.WallSeconds, goal.WallBudgetSec)
			return s.Store.GetGoal(goalID)
		}

		// 5. Detect genuine provider quota / HTTP 429 / rate-limit errors -> rest with zero tokens burned.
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

			// Never sleep past the remaining wall budget.
			if hasWallAfterWave && backoff >= remWallAfterWave {
				if _, err := s.Store.TransitionToBudgetLimited(
					goalID, 0, runGen, "", "", "", 0,
					"wall_budget_exceeded",
					fmt.Sprintf("Quota backoff (%s) exceeds remaining wall budget (%s)", backoff, remWallAfterWave.Round(time.Millisecond)),
				); err != nil {
					return nil, err
				}
				s.logf("goal %s: quota backoff (%s) exceeds remaining wall budget (%s); stopping as budget_limited", goalID, backoff, remWallAfterWave.Round(time.Millisecond))
				return s.Store.GetGoal(goalID)
			}

			s.logf("goal %s: usage_limited (%d/%d), resting %s with 0 tokens burned", goalID, waits, goal.MaxQuotaWaits, backoff)
			sleepStart := time.Now()
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				_ = s.Store.AddWallSeconds(goal.ID, time.Since(sleepStart).Seconds())
				s.handleInterruptPause(goalID, 0, runGen, 0)
				return s.Store.GetGoal(goalID)
			case <-timer.C:
				if err := s.Store.AddWallSeconds(goal.ID, time.Since(sleepStart).Seconds()); err != nil {
					return nil, err
				}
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

		// 6. Respect Stop-hook circuit breaker if it already marked goal blocked.
		if goal.Status == store.StatusBlocked {
			if err := s.Store.FinishWave(goalID, wave.WaveNum, runGen, store.WaveCompleted, "blocked", execRes.Summary.FinishedReason, execRes.ErrText, false, wallDelta); err != nil {
				return nil, err
			}
			s.logf("goal %s: blocked by no-progress circuit breaker (%d/%d)", goalID, goal.NoProgressStreak, goal.MaxNoProgress)
			return goal, nil
		}

		// 7. Re-read goal status right BEFORE outer verify (never verify or commit if paused/canceled).
		goal, err = s.Store.GetGoal(goalID)
		if err != nil {
			return nil, err
		}
		if goal.Status != store.StatusActive || goal.RunGen != runGen {
			_ = s.Store.FinishWave(goalID, wave.WaveNum, runGen, store.WaveInterrupted, goal.Status, execRes.Summary.FinishedReason, execRes.ErrText, false, wallDelta)
			return goal, nil
		}

		// 8. FAIL-CLOSED OUTER VERIFICATION: ALWAYS execute verify.Run fresh after every wave!
		verifyTimeout := time.Duration(goal.VerifyTimeoutSec) * time.Second
		if verifyTimeout <= 0 {
			verifyTimeout = 120 * time.Second
		}
		if remWall, hasBudget := remainingWallBudget(goal); hasBudget {
			if remWall <= 0 {
				_, err := s.Store.TransitionToBudgetLimited(
					goalID, wave.WaveNum, runGen, "wall_budget_exceeded", execRes.Summary.FinishedReason,
					"wall budget exhausted before outer verification", wallDelta,
					"wall_budget_exceeded",
					fmt.Sprintf("Wall budget exhausted before outer verify on wave %d", wave.WaveNum),
				)
				if err != nil {
					return nil, err
				}
				return s.Store.GetGoal(goalID)
			}
			if remWall < verifyTimeout {
				verifyTimeout = remWall
			}
		}

		verifyStart := time.Now()
		vres := verify.Run(ctx, verify.Options{
			Cwd:          goal.Cwd,
			VerifyCmd:    goal.VerifyCmd,
			Deliverables: goal.Deliverables,
			Timeout:      verifyTimeout,
		})
		verifyDelta := time.Since(verifyStart).Seconds()
		if err := s.Store.AddWallSeconds(goal.ID, verifyDelta); err != nil {
			return nil, err
		}

		if ctx.Err() != nil {
			s.handleInterruptPause(goalID, wave.WaveNum, runGen, wallDelta)
			return s.Store.GetGoal(goalID)
		}

		if vres.Passed {
			// Single atomic SQLite transaction committing wave completed + verify_passed=1 + goal complete + completed_at.
			if err := s.Store.CommitWaveAndGoalComplete(goalID, wave.WaveNum, runGen, vres.WorkspaceFP, execRes.Summary.FinishedReason, wallDelta); err != nil {
				if errors.Is(err, store.ErrGoalNotActive) || errors.Is(err, store.ErrStaleGeneration) {
					// Goal was paused or canceled while outer verification was running; preserve that state!
					latest, _ := s.Store.GetGoal(goalID)
					handoff := "interrupted"
					if latest != nil {
						handoff = latest.Status
					}
					_ = s.Store.FinishWave(goalID, wave.WaveNum, runGen, store.WaveInterrupted, handoff, execRes.Summary.FinishedReason, "", false, wallDelta)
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
			_ = s.Store.FinishWave(goalID, wave.WaveNum, runGen, store.WaveInterrupted, goal.Status, execRes.Summary.FinishedReason, execRes.ErrText, false, wallDelta)
			return goal, nil
		}

		// If outer verify pushed wall time over budget, stop as budget_limited instead of spinning another wave.
		if remAfterVerify, hasBudget := remainingWallBudget(goal); hasBudget && remAfterVerify <= 0 {
			if _, err := s.Store.TransitionToBudgetLimited(
				goalID, wave.WaveNum, runGen, "wall_budget_exceeded", execRes.Summary.FinishedReason,
				"wall budget exhausted after outer verification", wallDelta,
				"wall_budget_exceeded",
				fmt.Sprintf("Wall budget exhausted after outer verify on wave %d (%.1fs >= %ds)", wave.WaveNum, goal.WallSeconds, goal.WallBudgetSec),
			); err != nil {
				return nil, err
			}
			return s.Store.GetGoal(goalID)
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

		_ = s.Store.LogEvent(goalID, wave.WaveNum, "outer_verify_fail",
			fmt.Sprintf("Outer verification failed after wave %d: %s (streak %d/%d)", wave.WaveNum, vres.Summary, newStreak, goal.MaxNoProgress),
			map[string]any{
				"exit_code":  vres.ExitCode,
				"error_hash": vres.ErrorHash,
				"streak":     newStreak,
			})

		if newStreak >= goal.MaxNoProgress {
			if err := s.Store.FinishWave(goalID, wave.WaveNum, runGen, store.WaveCompleted, "blocked", execRes.Summary.FinishedReason, execRes.ErrText, false, wallDelta); err != nil {
				return nil, err
			}
			if _, err := s.Store.TransitionGoalStatusIf(goalID, runGen, []string{store.StatusActive}, store.StatusBlocked); err != nil {
				return nil, err
			}
			_ = s.Store.LogEvent(goalID, wave.WaveNum, "goal_blocked",
				fmt.Sprintf("Outer circuit breaker tripped (%d/%d identical failures)", newStreak, goal.MaxNoProgress), nil)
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

func (s *Supervisor) handleInterruptPause(goalID string, waveNum int, runGen int64, wallDelta float64) {
	g, err := s.Store.GetGoal(goalID)
	handoff := "signal_pause"
	if err == nil && g.Status == store.StatusCanceled {
		handoff = "canceled"
	} else if err == nil && g.Status == store.StatusPaused {
		handoff = "paused"
	}
	if waveNum > 0 {
		_ = s.Store.FinishWave(goalID, waveNum, runGen, store.WaveInterrupted, handoff, "", "interrupted by signal", false, wallDelta)
	}
	// Only transition active or usage_limited -> paused; NEVER overwrite canceled, complete, blocked, or already paused.
	transitioned, err := s.Store.TransitionGoalStatusIf(goalID, runGen, []string{store.StatusActive, store.StatusUsageLimited}, store.StatusPaused)
	if err == nil && transitioned {
		_ = s.Store.LogEvent(goalID, waveNum, "goal_paused", "Supervisor received signal; paused cleanly", nil)
	}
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
	priorTokens int64,
) waveExecResult {
	var res waveExecResult

	args := buildAgyArgsWithTimeout(g, prompt, resumeConvID, effWaveTimeout)
	agyBin := g.AgyBin
	if agyBin == "" {
		agyBin = "agy"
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

	cmd := exec.Command(agyBin, args...)
	cmd.Dir = g.Cwd
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = pipeDrainTimeout
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	cmd.Env = buildChildEnv(os.Environ(), g, w.WaveNum, runGen, runToken, s.Store.DBPath())

	if err := cmd.Start(); err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		res.LaunchFailed = true
		res.ErrText = fmt.Sprintf("start %s: %v", agyBin, err)
		res.ExitCode = 127
		return res
	}

	// Close parent write ends immediately so EOF propagates when child closes stdout/stderr.
	_ = stdoutW.Close()
	_ = stderrW.Close()

	childPID := cmd.Process.Pid
	childPGID := childPID
	_ = s.Store.SetWaveProcess(g.ID, w.WaveNum, runGen, childPID, childPGID, store.ProcessStartTicks(childPID))

	var waveCtx context.Context
	var waveCancel context.CancelFunc
	if effWaveTimeout > 0 {
		waveCtx, waveCancel = context.WithTimeout(ctx, effWaveTimeout)
	} else {
		waveCtx, waveCancel = context.WithCancel(ctx)
	}
	defer waveCancel()

	var tokenExceeded atomic.Bool

	// Watch context cancellation / timeout / live token budget exceedance and terminate child process group cleanly.
	procDone := make(chan struct{})
	var killerWG sync.WaitGroup
	killerWG.Add(1)
	go func() {
		defer killerWG.Done()
		select {
		case <-procDone:
			return
		case <-waveCtx.Done():
			_ = syscall.Kill(-childPGID, syscall.SIGTERM)
			select {
			case <-procDone:
				return
			case <-time.After(1500 * time.Millisecond):
				_ = syscall.Kill(-childPGID, syscall.SIGKILL)
			}
		}
	}()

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
				if sum.ConversationID != "" && sum.ConversationID != lastConvID {
					lastConvID = sum.ConversationID
					_ = s.Store.SetWaveConversationID(g.ID, w.WaveNum, runGen, sum.ConversationID)
				}
				if hasUsage(sum.Usage) || sum.NumTurns > 0 {
					_ = s.Store.UpdateWaveUsage(g.ID, w.WaveNum, runGen, sum.Usage, sum.NumTurns, sum.DurationSeconds)
				}
				if g.TokenBudget > 0 && priorTokens+EffectiveTokenCount(sum.Usage) >= g.TokenBudget {
					if tokenExceeded.CompareAndSwap(false, true) {
						waveCancel()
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

	// Bound pipe draining after child exit so a rogue detached grandchild keeping stdout/stderr open cannot hang us.
	select {
	case <-readersDone:
	case <-time.After(pipeDrainTimeout):
		_ = stdoutR.Close()
		_ = stderrR.Close()
		<-readersDone
	}
	_ = stdoutR.Close()
	_ = stderrR.Close()

	res.Summary = summary
	res.Stderr = stderrText
	res.TokenBudgetExceeded = tokenExceeded.Load()

	if summary.ConversationID != "" {
		_ = s.Store.SetWaveConversationID(g.ID, w.WaveNum, runGen, summary.ConversationID)
	}
	if hasUsage(summary.Usage) || summary.NumTurns > 0 {
		_ = s.Store.UpdateWaveUsage(g.ID, w.WaveNum, runGen, summary.Usage, summary.NumTurns, summary.DurationSeconds)
	}

	if res.TokenBudgetExceeded {
		res.ExitCode = 125
		res.ErrText = fmt.Sprintf("token budget exceeded (%d + %d >= %d)", priorTokens, EffectiveTokenCount(summary.Usage), g.TokenBudget)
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
