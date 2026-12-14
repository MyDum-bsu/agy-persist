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
	"syscall"
	"time"

	"agy-persist/internal/hooks"
	"agy-persist/internal/store"
	"agy-persist/internal/verify"
)

const maxStderrCapture = 64 * 1024

// Supervisor orchestrates multi-wave execution, fail-closed verification, quota resting,
// and crash/signal recovery for persistent goals.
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
	if g.WaveTimeoutSec > 0 {
		args = append(args, "--print-timeout", (time.Duration(g.WaveTimeoutSec) * time.Second).String())
	}
	return args
}

// RunGoal drives a goal until completion, block, pause/cancel, budget exhaustion, or quota wait exhaustion.
func (s *Supervisor) RunGoal(ctx context.Context, goalID string) (*store.Goal, error) {
	goal, err := s.Store.GetGoal(goalID)
	if err != nil {
		return nil, err
	}
	if err := ValidateModel(goal.Model); err != nil {
		return nil, err
	}

	defer func() {
		_ = hooks.RemoveActivePointer(goal.Cwd, goalID)
	}()

	for {
		if ctx.Err() != nil {
			s.handleInterruptPause(goalID, 0)
			return s.Store.GetGoal(goalID)
		}

		goal, err = s.Store.GetGoal(goalID)
		if err != nil {
			return nil, err
		}

		// Stop if terminal or externally paused/canceled/blocked.
		if goal.Status != store.StatusActive {
			return goal, nil
		}

		// Enforce budgets before starting a new wave.
		if goal.WallBudgetSec > 0 && goal.WallSeconds >= float64(goal.WallBudgetSec) {
			_ = s.Store.UpdateGoalStatus(goalID, store.StatusFailed)
			_ = s.Store.LogEvent(goalID, goal.CurrentWave, "wall_budget_exceeded",
				fmt.Sprintf("Wall budget exhausted (%.1fs >= %ds)", goal.WallSeconds, goal.WallBudgetSec), nil)
			s.logf("goal %s reached wall budget (%ds); stopping", goalID, goal.WallBudgetSec)
			return s.Store.GetGoal(goalID)
		}
		if goal.TokenBudget > 0 && goal.TotalTokens >= goal.TokenBudget {
			_ = s.Store.UpdateGoalStatus(goalID, store.StatusFailed)
			_ = s.Store.LogEvent(goalID, goal.CurrentWave, "token_budget_exceeded",
				fmt.Sprintf("Token budget exhausted (%d >= %d)", goal.TotalTokens, goal.TokenBudget), nil)
			s.logf("goal %s reached token budget (%d); stopping", goalID, goal.TokenBudget)
			return s.Store.GetGoal(goalID)
		}

		workWaves, err := s.Store.CountWorkWaves(goalID)
		if err != nil {
			return nil, err
		}
		if workWaves >= goal.MaxWaves {
			_ = s.Store.UpdateGoalStatus(goalID, store.StatusBlocked)
			_ = s.Store.LogEvent(goalID, goal.CurrentWave, "max_waves_reached",
				fmt.Sprintf("Reached max waves limit (%d/%d) without passing verification", workWaves, goal.MaxWaves), nil)
			s.logf("goal %s reached max waves (%d); marking blocked", goalID, goal.MaxWaves)
			return s.Store.GetGoal(goalID)
		}

		prevWaves, _ := s.Store.ListWaves(goalID)
		wave, err := s.Store.StartWave(goalID)
		if err != nil {
			return nil, err
		}

		if err := hooks.WriteActivePointer(goal.Cwd, hooks.ActivePointer{
			GoalID:   goal.ID,
			DBPath:   s.Store.DBPath(),
			WaveNum:  wave.WaveNum,
			StateDir: s.Store.StateDir(),
			PID:      os.Getpid(),
		}); err != nil {
			return nil, fmt.Errorf("write active pointer: %w", err)
		}

		prompt := BuildWavePrompt(goal, wave.WaveNum, prevWaves)
		s.logf("goal %s: starting wave %d/%d (model=%s effort=%s)", goal.ID, wave.WaveNum, goal.MaxWaves, goal.Model, goal.Effort)

		waveStart := time.Now()
		execRes := s.runWaveProcess(ctx, goal, wave, prompt, "")
		wallDelta := time.Since(waveStart).Seconds()
		_ = s.Store.AddWallSeconds(goal.ID, wallDelta)

		// Reload state in case hooks or external CLI updated SQLite during wave execution.
		goal, err = s.Store.GetGoal(goalID)
		if err != nil {
			return nil, err
		}
		curWave, _ := s.Store.GetWave(goalID, wave.WaveNum)

		// 1. Handle SIGINT/SIGTERM gracefully: mark wave interrupted, goal paused (unless already canceled).
		if ctx.Err() != nil {
			s.handleInterruptPause(goalID, wave.WaveNum)
			return s.Store.GetGoal(goalID)
		}

		// 2. Respect external pause/cancel issued while wave was running.
		if goal.Status == store.StatusPaused || goal.Status == store.StatusCanceled {
			_ = s.Store.FinishWave(goalID, wave.WaveNum, store.WaveInterrupted, goal.Status, execRes.Summary.FinishedReason, execRes.ErrText, false, wallDelta)
			return goal, nil
		}

		// 3. Detect quota / 429 / rate-limit errors -> rest with zero tokens burned.
		if IsQuotaError(execRes.Summary, execRes.Stderr) {
			errMsg := strings.TrimSpace(execRes.Summary.Error)
			if errMsg == "" {
				errMsg = strings.TrimSpace(execRes.Stderr)
			}
			_ = s.Store.FinishWave(goalID, wave.WaveNum, store.WaveUsageLimited, "usage_limited", execRes.Summary.FinishedReason, errMsg, false, wallDelta)

			waits, _ := s.Store.IncrementQuotaWaits(goalID)
			_ = s.Store.UpdateGoalStatus(goalID, store.StatusUsageLimited)
			_ = s.Store.LogEvent(goalID, wave.WaveNum, "usage_limited",
				fmt.Sprintf("Quota/rate limit hit (%d/%d): %s", waits, goal.MaxQuotaWaits, truncateText(errMsg, 300)),
				map[string]any{"quota_waits": waits, "max_quota_waits": goal.MaxQuotaWaits})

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
			s.logf("goal %s: usage_limited (%d/%d), resting %s with 0 tokens burned", goalID, waits, goal.MaxQuotaWaits, backoff)

			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				s.handleInterruptPause(goalID, 0)
				return s.Store.GetGoal(goalID)
			case <-timer.C:
			}

			_ = s.Store.UpdateGoalStatus(goalID, store.StatusActive)
			_ = s.Store.LogEvent(goalID, wave.WaveNum, "quota_resumed",
				fmt.Sprintf("Quota backoff (%s) finished; resuming wave loop", backoff), nil)
			continue
		}

		// 4. Respect Stop-hook circuit breaker if it already marked goal blocked.
		if goal.Status == store.StatusBlocked {
			_ = s.Store.FinishWave(goalID, wave.WaveNum, store.WaveCompleted, "blocked", execRes.Summary.FinishedReason, execRes.ErrText, false, wallDelta)
			s.logf("goal %s: blocked by no-progress circuit breaker (%d/%d)", goalID, goal.NoProgressStreak, goal.MaxNoProgress)
			return goal, nil
		}

		// 5. FAIL-CLOSED OUTER VERIFICATION: ALWAYS execute verify.Run fresh after every wave!
		verifyTimeout := time.Duration(goal.VerifyTimeoutSec) * time.Second
		if verifyTimeout <= 0 {
			verifyTimeout = 120 * time.Second
		}
		vres := verify.Run(ctx, verify.Options{
			Cwd:          goal.Cwd,
			VerifyCmd:    goal.VerifyCmd,
			Deliverables: goal.Deliverables,
			Timeout:      verifyTimeout,
		})

		if vres.Passed {
			_ = s.Store.FinishWave(goalID, wave.WaveNum, store.WaveCompleted, "verified", execRes.Summary.FinishedReason, "", true, wallDelta)
			_ = s.Store.RecordVerifyPass(goalID, wave.WaveNum, vres.WorkspaceFP, "outer_verify_pass")
			_ = s.Store.LogEvent(goalID, wave.WaveNum, "goal_complete",
				fmt.Sprintf("Goal verified complete after wave %d", wave.WaveNum), nil)
			s.logf("goal %s: outer verification PASSED on wave %d; complete", goalID, wave.WaveNum)
			return s.Store.GetGoal(goalID)
		}

		// Outer verify FAILED (fail-closed overrides any premature complete status).
		if goal.Status == store.StatusComplete {
			_ = s.Store.UpdateGoalStatus(goalID, store.StatusActive)
		}

		hookRotatedSameState := curWave != nil &&
			curWave.HandoffReason == "wave_rotation" &&
			vres.WorkspaceFP == goal.LastWorkspaceFP &&
			vres.ErrorHash == goal.LastErrorHash

		newStreak := goal.NoProgressStreak
		if !hookRotatedSameState {
			var recErr error
			newStreak, recErr = s.Store.RecordVerifyFail(
				goalID,
				wave.WaveNum,
				vres.WorkspaceFP,
				vres.ErrorHash,
				vres.Tail,
				vres.Summary,
				vres.ExitCode,
				false, // outer verify is not a Stop-hook false_done intercept
				true,  // update no_progress_streak
			)
			if recErr != nil {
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
			_ = s.Store.FinishWave(goalID, wave.WaveNum, store.WaveCompleted, "blocked", execRes.Summary.FinishedReason, execRes.ErrText, false, wallDelta)
			_ = s.Store.UpdateGoalStatus(goalID, store.StatusBlocked)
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

		_ = s.Store.FinishWave(goalID, wave.WaveNum, waveStatus, handoffReason, execRes.Summary.FinishedReason, execRes.ErrText, false, wallDelta)
		s.logf("goal %s: wave %d ended (%s); outer verify failed (%s) -> shifting to fresh wave %d",
			goalID, wave.WaveNum, handoffReason, vres.Summary, wave.WaveNum+1)
	}
}

func (s *Supervisor) handleInterruptPause(goalID string, waveNum int) {
	if waveNum > 0 {
		_ = s.Store.FinishWave(goalID, waveNum, store.WaveInterrupted, "signal_pause", "", "interrupted by signal", false, 0)
	}
	g, err := s.Store.GetGoal(goalID)
	if err == nil && g.Status != store.StatusComplete && g.Status != store.StatusCanceled {
		_ = s.Store.UpdateGoalStatus(goalID, store.StatusPaused)
		_ = s.Store.LogEvent(goalID, waveNum, "goal_paused", "Supervisor received signal; paused cleanly", nil)
	}
}

type waveExecResult struct {
	Summary  StreamSummary
	Stderr   string
	ErrText  string
	ExitCode int
	TimedOut bool
}

func (s *Supervisor) runWaveProcess(ctx context.Context, g *store.Goal, w *store.Wave, prompt, resumeConvID string) waveExecResult {
	var res waveExecResult

	args := BuildAgyArgs(g, prompt, resumeConvID)
	agyBin := g.AgyBin
	if agyBin == "" {
		agyBin = "agy"
	}

	cmd := exec.Command(agyBin, args...)
	cmd.Dir = g.Cwd
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = append(os.Environ(),
		hooks.EnvGoalID+"="+g.ID,
		hooks.EnvDBPath+"="+s.Store.DBPath(),
		hooks.EnvWave+"="+strconv.Itoa(w.WaveNum),
	)

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		res.ErrText = fmt.Sprintf("stdout pipe: %v", err)
		res.ExitCode = 1
		return res
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		res.ErrText = fmt.Sprintf("stderr pipe: %v", err)
		res.ExitCode = 1
		return res
	}

	if err := cmd.Start(); err != nil {
		res.ErrText = fmt.Sprintf("start %s: %v", agyBin, err)
		res.ExitCode = 127
		return res
	}

	pgid := cmd.Process.Pid
	_ = s.Store.SetWavePID(g.ID, w.WaveNum, pgid)

	var waveCtx context.Context
	var waveCancel context.CancelFunc
	if g.WaveTimeoutSec > 0 {
		waveCtx, waveCancel = context.WithTimeout(ctx, time.Duration(g.WaveTimeoutSec)*time.Second)
	} else {
		waveCtx, waveCancel = context.WithCancel(ctx)
	}
	defer waveCancel()

	// Watch context cancellation / wave timeout and terminate child process group cleanly.
	procDone := make(chan struct{})
	go func() {
		select {
		case <-procDone:
			return
		case <-waveCtx.Done():
			_ = syscall.Kill(-pgid, syscall.SIGTERM)
			select {
			case <-procDone:
				return
			case <-time.After(2 * time.Second):
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			}
		}
	}()

	var wg sync.WaitGroup
	var stderrText string
	wg.Add(1)
	go func() {
		defer wg.Done()
		limited := io.LimitReader(stderrPipe, maxStderrCapture)
		b, _ := io.ReadAll(limited)
		_, _ = io.Copy(io.Discard, stderrPipe)
		stderrText = string(b)
	}()

	var lastConvID string
	summary, scanErr := ParseStream(stdoutPipe, func(sum StreamSummary) {
		if sum.ConversationID != "" && sum.ConversationID != lastConvID {
			lastConvID = sum.ConversationID
			_ = s.Store.SetWaveConversationID(g.ID, w.WaveNum, sum.ConversationID)
		}
		if hasUsage(sum.Usage) || sum.NumTurns > 0 {
			_ = s.Store.UpdateWaveUsage(g.ID, w.WaveNum, sum.Usage, sum.NumTurns, sum.DurationSeconds)
		}
	})

	wg.Wait()
	waitErr := cmd.Wait()
	close(procDone)

	res.Summary = summary
	res.Stderr = stderrText

	if summary.ConversationID != "" {
		_ = s.Store.SetWaveConversationID(g.ID, w.WaveNum, summary.ConversationID)
	}
	if hasUsage(summary.Usage) || summary.NumTurns > 0 {
		_ = s.Store.UpdateWaveUsage(g.ID, w.WaveNum, summary.Usage, summary.NumTurns, summary.DurationSeconds)
	}

	if errors.Is(waveCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		res.TimedOut = true
		res.ExitCode = 124
		res.ErrText = fmt.Sprintf("wave timed out after %ds", g.WaveTimeoutSec)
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
	} else if scanErr != nil {
		res.ErrText = scanErr.Error()
	}

	return res
}
