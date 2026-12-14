package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"agy-persist/internal/store"
	"agy-persist/internal/verify"
)

const (
	EnvGoalID = "AGY_PERSIST_GOAL_ID"
	EnvDBPath = "AGY_PERSIST_DB"
	EnvWave   = "AGY_PERSIST_WAVE"

	activeDirName  = ".agy-persist"
	activeFileName = "active.json"

	maskHeadLines = 20
	maskTailLines = 35
)

// ActivePointer is stored at <cwd>/.agy-persist/active.json (mode 0600) while a goal runs.
type ActivePointer struct {
	GoalID   string `json:"goal_id"`
	DBPath   string `json:"db_path"`
	WaveNum  int    `json:"wave_num"`
	StateDir string `json:"state_dir"`
	PID      int    `json:"pid,omitempty"`
}

// ActivePointerPath returns <cwd>/.agy-persist/active.json.
func ActivePointerPath(cwd string) string {
	return filepath.Join(cwd, activeDirName, activeFileName)
}

// WriteActivePointer atomically writes <cwd>/.agy-persist/active.json with 0700/0600 permissions.
func WriteActivePointer(cwd string, ptr ActivePointer) error {
	dir := filepath.Join(cwd, activeDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("chmod %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(ptr, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal active pointer: %w", err)
	}
	data = append(data, '\n')
	tmp := filepath.Join(dir, fmt.Sprintf(".active-%d.tmp", os.Getpid()))
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return fmt.Errorf("write temp active pointer: %w", err)
	}
	target := ActivePointerPath(cwd)
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename active pointer: %w", err)
	}
	return os.Chmod(target, 0o600)
}

// ReadActivePointer reads <cwd>/.agy-persist/active.json if present.
func ReadActivePointer(cwd string) (*ActivePointer, error) {
	data, err := os.ReadFile(ActivePointerPath(cwd))
	if err != nil {
		return nil, err
	}
	var ptr ActivePointer
	if err := json.Unmarshal(data, &ptr); err != nil {
		return nil, err
	}
	return &ptr, nil
}

// RemoveActivePointer deletes <cwd>/.agy-persist/active.json if it belongs to expectedGoalID (or always if empty).
func RemoveActivePointer(cwd, expectedGoalID string) error {
	if strings.TrimSpace(cwd) == "" {
		return nil
	}
	path := ActivePointerPath(cwd)
	if expectedGoalID != "" {
		ptr, err := ReadActivePointer(cwd)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return nil
		}
		if ptr.GoalID != "" && ptr.GoalID != expectedGoalID {
			return nil
		}
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	// Best-effort cleanup of empty .agy-persist directory.
	_ = os.Remove(filepath.Join(cwd, activeDirName))
	return nil
}

// FlexString accepts a JSON string, null, or arbitrary JSON value as string.
type FlexString string

func (f *FlexString) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*f = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*f = FlexString(s)
		return nil
	}
	*f = FlexString(trimmed)
	return nil
}

// SessionStartInput is the strict camelCase protojson payload for SessionStart hooks.
type SessionStartInput struct {
	ConversationID        string   `json:"conversationId"`
	WorkspacePaths        []string `json:"workspacePaths"`
	TranscriptPath        string   `json:"transcriptPath"`
	ArtifactDirectoryPath string   `json:"artifactDirectoryPath"`
	ModelName             string   `json:"modelName"`
	Cwd                   string   `json:"cwd"`
	HookEventName         string   `json:"hookEventName"`
}

// SystemMessagePayload matches Antigravity's nested systemMessage schema.
type SystemMessagePayload struct {
	SystemMessage string `json:"systemMessage"`
}

// InjectedStep matches Antigravity's injectSteps item schema.
type InjectedStep struct {
	SystemMessage *SystemMessagePayload `json:"systemMessage,omitempty"`
}

// SessionStartOutput is the strict protojson stdout contract for SessionStart.
type SessionStartOutput struct {
	InjectSteps []InjectedStep `json:"injectSteps,omitempty"`
}

// ToolCall represents tool metadata in PostToolUse stdin.
type ToolCall struct {
	ID   string         `json:"id"`
	Name string         `json:"name"`
	Args map[string]any `json:"args"`
}

// PostToolUseInput is the strict camelCase protojson payload for PostToolUse hooks.
type PostToolUseInput struct {
	ToolCall       ToolCall   `json:"toolCall"`
	StepIdx        int        `json:"stepIdx"`
	Result         FlexString `json:"result"`
	Error          string     `json:"error"`
	Cwd            string     `json:"cwd"`
	WorkspacePaths []string   `json:"workspacePaths"`
	ConversationID string     `json:"conversationId"`
	HookEventName  string     `json:"hookEventName"`
}

// PostToolUseOutput is the strict protojson stdout contract for PostToolUse.
type PostToolUseOutput struct {
	OverwriteResult *string `json:"overwriteResult,omitempty"`
}

// StopInput is the strict camelCase protojson payload for Stop hooks.
type StopInput struct {
	ExecutionNum       int      `json:"executionNum"`
	TerminationReason  string   `json:"terminationReason"`
	Error              string   `json:"error"`
	FullyIdle          bool     `json:"fullyIdle"`
	ContinuationActive bool     `json:"continuationActive"`
	ConversationID     string   `json:"conversationId"`
	Cwd                string   `json:"cwd"`
	WorkspacePaths     []string `json:"workspacePaths"`
	TranscriptPath     string   `json:"transcriptPath"`
	HookEventName      string   `json:"hookEventName"`
}

// StopOutput is the strict protojson stdout contract for Stop.
type StopOutput struct {
	Decision string `json:"decision,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

type resolvedContext struct {
	goalID   string
	dbPath   string
	stateDir string
	cwd      string
}

// resolveActiveContext enforces the <5ms no-op invariant:
// if AGY_PERSIST_GOAL_ID is unset AND <cwd>/.agy-persist/active.json does not exist,
// returns (zero, false) immediately without touching SQLite or spawning subprocesses.
func resolveActiveContext(cwd string, workspacePaths []string) (resolvedContext, bool) {
	resolvedCwd := strings.TrimSpace(cwd)
	if resolvedCwd == "" && len(workspacePaths) > 0 {
		resolvedCwd = strings.TrimSpace(workspacePaths[0])
	}

	envGoal := strings.TrimSpace(os.Getenv(EnvGoalID))
	envDB := strings.TrimSpace(os.Getenv(EnvDBPath))

	if envGoal != "" {
		ctx := resolvedContext{
			goalID: envGoal,
			dbPath: envDB,
			cwd:    resolvedCwd,
		}
		if resolvedCwd != "" {
			if ptr, err := ReadActivePointer(resolvedCwd); err == nil && ptr.GoalID == envGoal {
				if ctx.dbPath == "" {
					ctx.dbPath = ptr.DBPath
				}
				ctx.stateDir = ptr.StateDir
			}
		}
		if ctx.dbPath == "" {
			ctx.dbPath = store.DefaultDBPath()
		}
		if ctx.stateDir == "" {
			ctx.stateDir = filepath.Dir(ctx.dbPath)
		}
		return ctx, true
	}

	if resolvedCwd == "" {
		return resolvedContext{}, false
	}
	if _, err := os.Stat(ActivePointerPath(resolvedCwd)); err != nil {
		return resolvedContext{}, false
	}
	ptr, err := ReadActivePointer(resolvedCwd)
	if err != nil || strings.TrimSpace(ptr.GoalID) == "" {
		return resolvedContext{}, false
	}
	dbPath := strings.TrimSpace(ptr.DBPath)
	if dbPath == "" {
		dbPath = store.DefaultDBPath()
	}
	stateDir := strings.TrimSpace(ptr.StateDir)
	if stateDir == "" {
		stateDir = filepath.Dir(dbPath)
	}
	return resolvedContext{
		goalID:   ptr.GoalID,
		dbPath:   dbPath,
		stateDir: stateDir,
		cwd:      resolvedCwd,
	}, true
}

func writeJSON(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

func writeEmpty(w io.Writer) error {
	_, err := io.WriteString(w, "{}\n")
	return err
}

// HandleSessionStart processes the Antigravity SessionStart hook contract.
func HandleSessionStart(ctx context.Context, r io.Reader, w io.Writer) error {
	_ = ctx
	raw, err := io.ReadAll(r)
	if err != nil {
		return writeEmpty(w)
	}
	var in SessionStartInput
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &in); err != nil {
			return writeEmpty(w)
		}
	}

	rc, active := resolveActiveContext(in.Cwd, in.WorkspacePaths)
	if !active {
		return writeEmpty(w)
	}

	st, err := store.Open(rc.dbPath)
	if err != nil {
		return writeEmpty(w)
	}
	defer st.Close()

	goal, err := st.GetGoal(rc.goalID)
	if err != nil || goal.Status != store.StatusActive {
		return writeEmpty(w)
	}

	waveNum := goal.CurrentWave
	if activeWave, err := st.GetActiveWave(goal.ID); err == nil && activeWave != nil {
		waveNum = activeWave.WaveNum
		if in.ConversationID != "" && activeWave.ConversationID == "" {
			_ = st.SetWaveConversationID(goal.ID, activeWave.WaveNum, in.ConversationID)
		}
	}
	_ = st.LogEvent(goal.ID, waveNum, "session_start", "SessionStart hook injected persistent goal context", map[string]any{
		"conversation_id": in.ConversationID,
		"model_name":      in.ModelName,
	})

	msg := buildSessionStartMessage(goal, waveNum)
	out := SessionStartOutput{
		InjectSteps: []InjectedStep{
			{
				SystemMessage: &SystemMessagePayload{
					SystemMessage: msg,
				},
			},
		},
	}
	return writeJSON(w, out)
}

func buildSessionStartMessage(g *store.Goal, waveNum int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[agy-persist active goal: %s", g.ID)
	if g.Name != "" {
		fmt.Fprintf(&b, " (%s)", g.Name)
	}
	if waveNum > 0 {
		fmt.Fprintf(&b, " | Wave %d/%d", waveNum, g.MaxWaves)
	}
	b.WriteString("]\n")
	fmt.Fprintf(&b, "Objective: %s\n", strings.TrimSpace(g.Objective))
	if len(g.Deliverables) > 0 {
		fmt.Fprintf(&b, "Required deliverables (must exist & be non-empty): %s\n", strings.Join(g.Deliverables, ", "))
	}
	if strings.TrimSpace(g.VerifyCmd) != "" {
		fmt.Fprintf(&b, "Verification command (must exit 0): %s\n", g.VerifyCmd)
	}
	fmt.Fprintf(&b, "Stop gate active: do not claim done until all deliverables exist and verification exits 0. Identical failures trip the no-progress circuit breaker after %d attempts.", g.MaxNoProgress)
	return b.String()
}

// HandlePostToolUse processes the Antigravity PostToolUse hook contract (Observation Masking).
func HandlePostToolUse(ctx context.Context, r io.Reader, w io.Writer) error {
	_ = ctx
	raw, err := io.ReadAll(r)
	if err != nil {
		return writeEmpty(w)
	}
	var in PostToolUseInput
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &in); err != nil {
			return writeEmpty(w)
		}
	}

	rc, active := resolveActiveContext(in.Cwd, in.WorkspacePaths)
	if !active {
		return writeEmpty(w)
	}

	resultText := string(in.Result)
	if resultText == "" {
		return writeEmpty(w)
	}

	st, err := store.Open(rc.dbPath)
	if err != nil {
		return writeEmpty(w)
	}
	defer st.Close()

	goal, err := st.GetGoal(rc.goalID)
	if err != nil || goal.Status != store.StatusActive {
		return writeEmpty(w)
	}
	if goal.MaskBytes <= 0 || len(resultText) <= goal.MaskBytes {
		return writeEmpty(w)
	}

	stateDir := rc.stateDir
	if stateDir == "" {
		stateDir = st.StateDir()
	}
	logDir := filepath.Join(stateDir, "tool-logs")
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		return writeEmpty(w)
	}
	_ = os.Chmod(logDir, 0o700)

	toolID := sanitizeFilenameComponent(in.ToolCall.ID)
	if toolID == "" {
		toolID = sanitizeFilenameComponent(in.ToolCall.Name)
	}
	if toolID == "" {
		toolID = "tool"
	}
	logName := fmt.Sprintf("%s-step-%d-%s.log", sanitizeFilenameComponent(goal.ID), in.StepIdx, toolID)
	logPath := filepath.Join(logDir, logName)
	if err := os.WriteFile(logPath, []byte(resultText), 0o600); err != nil {
		return writeEmpty(w)
	}
	_ = os.Chmod(logPath, 0o600)

	masked := maskToolOutput(resultText, goal.MaskBytes, logPath)
	bytesSaved := int64(len(resultText) - len(masked))
	if bytesSaved < 0 {
		bytesSaved = 0
	}

	waveNum := goal.CurrentWave
	if activeWave, err := st.GetActiveWave(goal.ID); err == nil && activeWave != nil {
		waveNum = activeWave.WaveNum
	}
	_ = st.RecordToolMask(goal.ID, waveNum, bytesSaved, in.ToolCall.Name, logPath)

	out := PostToolUseOutput{
		OverwriteResult: &masked,
	}
	return writeJSON(w, out)
}

func sanitizeFilenameComponent(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	return strings.Trim(b.String(), "_")
}

func maskToolOutput(result string, maskBytes int, logPath string) string {
	lines := strings.Split(result, "\n")
	if len(lines) > maskHeadLines+maskTailLines {
		head := strings.Join(lines[:maskHeadLines], "\n")
		tail := strings.Join(lines[len(lines)-maskTailLines:], "\n")
		omittedLines := len(lines) - (maskHeadLines + maskTailLines)
		omittedBytes := len(result) - len(head) - len(tail)
		if omittedBytes < 0 {
			omittedBytes = 0
		}
		candidate := fmt.Sprintf("%s\n\n... [agy-persist masked %d bytes / %d lines to preserve context; full log: %s] ...\n\n%s",
			head, omittedBytes, omittedLines, logPath, tail)
		if len(candidate) < len(result) {
			return candidate
		}
	}

	// Fallback for long single-line or very wide outputs where 20+35 lines still exceed original size.
	headCap := maskBytes / 3
	if headCap > 1500 {
		headCap = 1500
	}
	if headCap < 128 {
		headCap = 128
	}
	tailCap := maskBytes / 2
	if tailCap > 2500 {
		tailCap = 2500
	}
	if tailCap < 192 {
		tailCap = 192
	}
	if headCap+tailCap >= len(result) {
		headCap = len(result) / 4
		tailCap = len(result) / 3
	}

	head := trimPrefixUTF8(result, headCap)
	tail := trimSuffixUTF8(result, tailCap)
	omittedBytes := len(result) - len(head) - len(tail)
	if omittedBytes < 0 {
		omittedBytes = 0
	}
	omittedLines := strings.Count(result[len(head):len(result)-len(tail)], "\n")
	return fmt.Sprintf("%s\n\n... [agy-persist masked %d bytes / %d lines to preserve context; full log: %s] ...\n\n%s",
		head, omittedBytes, omittedLines, logPath, tail)
}

func trimPrefixUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

func trimSuffixUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	i := len(s) - maxBytes
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}

// HandleStop processes the Antigravity Stop hook contract:
// mechanical verification gate + workspace fingerprint cache + 3-turn no-progress circuit breaker + wave rotation.
func HandleStop(ctx context.Context, r io.Reader, w io.Writer) error {
	raw, err := io.ReadAll(r)
	if err != nil {
		return writeEmpty(w)
	}
	var in StopInput
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &in); err != nil {
			return writeEmpty(w)
		}
	}

	rc, active := resolveActiveContext(in.Cwd, in.WorkspacePaths)
	if !active {
		return writeEmpty(w)
	}

	st, err := store.Open(rc.dbPath)
	if err != nil {
		return writeEmpty(w)
	}
	defer st.Close()

	goal, err := st.GetGoal(rc.goalID)
	if err != nil || goal.Status != store.StatusActive {
		return writeEmpty(w)
	}

	// Rule (b): never interrupt while background tasks are still running.
	if !in.FullyIdle {
		return writeEmpty(w)
	}

	activeWave, _ := st.GetActiveWave(goal.ID)
	waveNum := goal.CurrentWave
	if activeWave != nil {
		waveNum = activeWave.WaveNum
	}

	// Rule (c): only gate normal completion (NO_TOOL_CALL); record non-normal terminations and allow stop.
	if in.TerminationReason != "NO_TOOL_CALL" {
		if waveNum > 0 {
			_ = st.SetWaveTerminationReason(goal.ID, waveNum, in.TerminationReason, in.Error)
		}
		_ = st.LogEvent(goal.ID, waveNum, "stop_termination",
			fmt.Sprintf("Allowing stop on terminationReason=%s", in.TerminationReason),
			map[string]any{
				"termination_reason": in.TerminationReason,
				"error":              in.Error,
				"execution_num":      in.ExecutionNum,
			})
		return writeEmpty(w)
	}

	workDir := goal.Cwd
	if strings.TrimSpace(workDir) == "" {
		workDir = rc.cwd
	}

	fp, _ := verify.WorkspaceFingerprint(workDir)
	var res verify.Result

	// Reuse cached failing verify result when workspace is completely unchanged.
	if fp != "" && goal.LastWorkspaceFP == fp && goal.LastVerifyStatus == "fail" {
		normTail := verify.NormalizeErrorTail(goal.LastErrorTail)
		errHash := goal.LastErrorHash
		if errHash == "" {
			errHash = verify.ErrorHash(fp, normTail)
		}
		missing, empty, _ := verify.CheckDeliverables(workDir, goal.Deliverables)
		res = verify.Result{
			Passed:              false,
			ExitCode:            goal.LastVerifyExitCode,
			MissingDeliverables: missing,
			EmptyDeliverables:   empty,
			Tail:                goal.LastErrorTail,
			NormalizedTail:      normTail,
			ErrorHash:           errHash,
			WorkspaceFP:         fp,
			Summary:             goal.LastVerifySummary,
			Cached:              true,
		}
	} else {
		verifyTimeout := time.Duration(goal.VerifyTimeoutSec) * time.Second
		if verifyTimeout <= 0 {
			verifyTimeout = 120 * time.Second
		}
		res = verify.Run(ctx, verify.Options{
			Cwd:          workDir,
			VerifyCmd:    goal.VerifyCmd,
			Deliverables: goal.Deliverables,
			Timeout:      verifyTimeout,
			WorkspaceFP:  fp,
		})
	}

	if res.Passed {
		_ = st.RecordVerifyPass(goal.ID, waveNum, res.WorkspaceFP, "stop_verify_pass")
		if waveNum > 0 {
			_ = st.SetWaveTerminationReason(goal.ID, waveNum, "NO_TOOL_CALL", "")
		}
		return writeEmpty(w)
	}

	// Verify failed or deliverable missing/empty.
	newStreak, err := st.RecordVerifyFail(
		goal.ID,
		waveNum,
		res.WorkspaceFP,
		res.ErrorHash,
		res.Tail,
		res.Summary,
		res.ExitCode,
		true, // increment false_done_intercepts
		true, // update no_progress_streak
	)
	if err != nil {
		return writeEmpty(w)
	}

	// Circuit breaker: identical failures >= max_no_progress -> blocked!
	if newStreak >= goal.MaxNoProgress {
		_ = st.UpdateGoalStatus(goal.ID, store.StatusBlocked)
		if waveNum > 0 {
			_ = st.SetWaveHandoffReason(goal.ID, waveNum, "blocked")
		}
		_ = st.LogEvent(goal.ID, waveNum, "stop_blocked",
			fmt.Sprintf("Circuit breaker tripped: identical failure %d/%d", newStreak, goal.MaxNoProgress),
			map[string]any{
				"error_hash": res.ErrorHash,
				"streak":     newStreak,
				"cached":     res.Cached,
			})
		return writeEmpty(w)
	}

	// Wave rotation: max hook continuations per wave reached -> hand off to outer supervisor for fresh context.
	currentConts := 0
	if activeWave != nil {
		currentConts = activeWave.HookContinuations
	}
	if currentConts >= goal.MaxContinuationsPerWave {
		if waveNum > 0 {
			_ = st.SetWaveHandoffReason(goal.ID, waveNum, "wave_rotation")
		}
		_ = st.LogEvent(goal.ID, waveNum, "stop_wave_rotation",
			fmt.Sprintf("Wave %d reached %d/%d hook continuations; requesting outer wave rotation", waveNum, currentConts, goal.MaxContinuationsPerWave),
			map[string]any{
				"continuations": currentConts,
				"streak":        newStreak,
			})
		return writeEmpty(w)
	}

	// Force continuation within current wave.
	nextCont := currentConts + 1
	if waveNum > 0 {
		if c, err := st.IncrementWaveContinuations(goal.ID, waveNum); err == nil {
			nextCont = c
		}
	}
	_ = st.LogEvent(goal.ID, waveNum, "stop_continue",
		fmt.Sprintf("Intercepted premature stop (continuation %d/%d, streak %d/%d)", nextCont, goal.MaxContinuationsPerWave, newStreak, goal.MaxNoProgress),
		map[string]any{
			"error_hash":    res.ErrorHash,
			"streak":        newStreak,
			"continuations": nextCont,
			"cached":        res.Cached,
		})

	reason := buildStopContinueReason(goal, res, newStreak, nextCont)
	return writeJSON(w, StopOutput{
		Decision: "continue",
		Reason:   reason,
	})
}

func buildStopContinueReason(g *store.Goal, res verify.Result, streak, contNum int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[agy-persist Stop gate: verification failed | continuation %d/%d | no-progress streak %d/%d]\n",
		contNum, g.MaxContinuationsPerWave, streak, g.MaxNoProgress)
	fmt.Fprintf(&b, "Objective: %s\n", strings.TrimSpace(g.Objective))
	if len(res.MissingDeliverables) > 0 {
		fmt.Fprintf(&b, "Missing deliverables: %s\n", strings.Join(res.MissingDeliverables, ", "))
	}
	if len(res.EmptyDeliverables) > 0 {
		fmt.Fprintf(&b, "Empty deliverables: %s\n", strings.Join(res.EmptyDeliverables, ", "))
	}
	if res.Summary != "" {
		fmt.Fprintf(&b, "Summary: %s\n", res.Summary)
	}
	if res.Cached {
		b.WriteString("Note: workspace was unchanged since the last check; inspect the root cause and make real progress before stopping again.\n")
	}
	if strings.TrimSpace(res.Tail) != "" {
		b.WriteString("Verification failure tail:\n")
		b.WriteString(strings.TrimSpace(res.Tail))
		b.WriteString("\n")
	}
	b.WriteString("Instructions: work from evidence, diagnose the root cause instead of repeating the same edit, do not weaken tests or fabricate deliverables, and verify exit 0 before stopping.")
	return b.String()
}

// Dispatch routes a hook subcommand name ("session-start", "post-tool-use", "stop").
func Dispatch(ctx context.Context, hookName string, r io.Reader, w io.Writer) error {
	switch hookName {
	case "session-start":
		return HandleSessionStart(ctx, r, w)
	case "post-tool-use":
		return HandlePostToolUse(ctx, r, w)
	case "stop":
		return HandleStop(ctx, r, w)
	default:
		return errors.New("unknown hook: " + hookName)
	}
}
