package hooks

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"agy-persist/internal/store"
	"agy-persist/internal/verify"
)

const (
	EnvGoalID = "AGY_PERSIST_GOAL_ID"
	EnvWave   = "AGY_PERSIST_WAVE"
	EnvGen    = "AGY_PERSIST_GEN"
	EnvToken  = "AGY_PERSIST_TOKEN"
	EnvDBPath = "AGY_PERSIST_DB"

	maxHookStdinBytes = 64 << 20 // 64 MiB hard cap when an active authenticated hook reads stdin
	maskHeadLines     = 20
	maskTailLines     = 35
)

// stopOpGrace is the bounded grace beyond verifyTimeout for SIGKILL confirmation,
// verify metadata cleanup, and final SQLite decision commit. Package var so tests
// can exercise full deadline enforcement without sleeping 15+ seconds.
var stopOpGrace = 15 * time.Second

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

type envAuth struct {
	goalID  string
	token   string
	waveNum int
	runGen  int64
	dbPath  string
}

// checkEnvAuth inspects ONLY trusted supervisor-supplied environment variables BEFORE reading stdin.
// Never reads or discovers anything from files inside the target workspace.
func checkEnvAuth() (envAuth, bool) {
	goalID := strings.TrimSpace(os.Getenv(EnvGoalID))
	token := strings.TrimSpace(os.Getenv(EnvToken))
	if goalID == "" || token == "" {
		return envAuth{}, false
	}
	waveStr := strings.TrimSpace(os.Getenv(EnvWave))
	genStr := strings.TrimSpace(os.Getenv(EnvGen))
	waveNum, err := strconv.Atoi(waveStr)
	if err != nil || waveNum <= 0 {
		return envAuth{}, false
	}
	runGen, err := strconv.ParseInt(genStr, 10, 64)
	if err != nil || runGen <= 0 {
		return envAuth{}, false
	}
	dbPath := strings.TrimSpace(os.Getenv(EnvDBPath))
	if dbPath == "" {
		var dbErr error
		dbPath, dbErr = store.DefaultDBPath()
		if dbErr != nil {
			return envAuth{}, false
		}
	} else if !filepath.IsAbs(dbPath) {
		return envAuth{}, false
	}
	return envAuth{
		goalID:  goalID,
		token:   token,
		waveNum: waveNum,
		runGen:  runGen,
		dbPath:  dbPath,
	}, true
}

type authenticatedHookCtx struct {
	auth           envAuth
	store          *store.Store
	goal           *store.Goal
	wave           *store.Wave
	cwd            string
	inSession      bool
	stateDir       string
	conversationID string
}

// hookAuthMode determines fast-path authentication BEFORE reading stdin.
// Returns:
//   - (auth, "", true, false) when supervisor-injected env auth is active (exact multi-wave path)
//   - (zero, stateDir, false, true) when AGY_PERSIST_GOAL_ID is unset AND <stateDir>/armed/ has armed files
//   - (zero, "", false, false) for immediate zero-overhead no-op (never reads stdin, never opens SQLite)
func checkHookFastPath() (auth envAuth, stateDir string, useEnv bool, checkArmed bool) {
	if strings.TrimSpace(os.Getenv(EnvGoalID)) != "" {
		a, ok := checkEnvAuth()
		if !ok {
			return envAuth{}, "", false, false
		}
		return a, "", true, false
	}
	sd, err := store.ResolveStateDir()
	if err != nil || !store.HasAnyArmedSessions(sd) {
		return envAuth{}, "", false, false
	}
	return envAuth{}, sd, false, true
}

func (a *authenticatedHookCtx) close() {
	if a != nil && a.store != nil {
		_ = a.store.Close()
	}
}

func (a *authenticatedHookCtx) disarmIfInSession() {
	if a != nil && a.inSession && a.stateDir != "" && a.conversationID != "" {
		_, _ = store.RemoveArmedSessionIfMatch(a.stateDir, a.conversationID, a.auth.goalID, a.auth.runGen, a.auth.token)
	}
}

func resolvePayloadCwd(cwd string, workspacePaths []string) string {
	c := strings.TrimSpace(cwd)
	if c == "" && len(workspacePaths) > 0 {
		c = strings.TrimSpace(workspacePaths[0])
	}
	return c
}

// matchArmedWorkspace requires a present, non-empty workspace (cwd or workspacePaths)
// resolving to normTarget. Rejects fail-closed when both cwd and workspacePaths are absent/empty.
func matchArmedWorkspace(normTarget, rawCwd string, workspacePaths []string) (string, bool) {
	if c := strings.TrimSpace(rawCwd); c != "" {
		normC, err := store.NormalizeWorkspacePath(c)
		if err != nil || !store.SameWorkspacePath(normTarget, normC) {
			return "", false
		}
		return normC, true
	}
	for _, wp := range workspacePaths {
		p := strings.TrimSpace(wp)
		if p == "" {
			continue
		}
		normP, err := store.NormalizeWorkspacePath(p)
		if err == nil && store.SameWorkspacePath(normTarget, normP) {
			return normP, true
		}
	}
	return "", false
}

// openAuthenticatedContext validates DB location/ownership, opens the existing ledger,
// and cryptographically verifies run_token + run_gen + wave + active status + cwd match.
// Distinguishes auth/path/inactive rejections (returns (nil, false, nil) -> safe no-op {})
// from real DB/storage failures (returns (nil, false, err) -> propagated non-zero exit).
func openAuthenticatedContext(auth envAuth, rawCwd string, workspacePaths []string) (*authenticatedHookCtx, bool, error) {
	inCwd := resolvePayloadCwd(rawCwd, workspacePaths)
	if inCwd == "" {
		return nil, false, nil
	}
	normInCwd, err := store.NormalizeWorkspacePath(inCwd)
	if err != nil {
		return nil, false, nil
	}

	validDB, err := store.ValidateDBPath(auth.dbPath, true)
	if err != nil {
		if !errors.Is(err, store.ErrStorageIO) && (errors.Is(err, store.ErrInvalidPath) || errors.Is(err, os.ErrNotExist)) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("validate ledger %s: %w", auth.dbPath, err)
	}
	// Defense in depth: reject any ledger located inside the target workspace checkout.
	if store.PathWithinDir(validDB, normInCwd) {
		return nil, false, nil
	}

	st, err := store.OpenExisting(validDB)
	if err != nil {
		if !errors.Is(err, store.ErrStorageIO) && (errors.Is(err, store.ErrInvalidPath) || errors.Is(err, os.ErrNotExist)) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("open ledger %s: %w", validDB, err)
	}

	goal, err := st.GetGoal(auth.goalID)
	if err != nil {
		_ = st.Close()
		if errors.Is(err, store.ErrNotFound) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("load goal %s: %w", auth.goalID, err)
	}
	if goal.Status != store.StatusActive {
		_ = st.Close()
		return nil, false, nil
	}
	if goal.RunToken == "" || subtle.ConstantTimeCompare([]byte(goal.RunToken), []byte(auth.token)) != 1 {
		_ = st.Close()
		return nil, false, nil
	}
	if goal.RunGen <= 0 || goal.RunGen != auth.runGen {
		_ = st.Close()
		return nil, false, nil
	}
	if goal.CurrentWave != auth.waveNum {
		_ = st.Close()
		return nil, false, nil
	}

	normGoalCwd, err := store.NormalizeWorkspacePath(goal.Cwd)
	if err != nil || !store.SameWorkspacePath(normGoalCwd, normInCwd) {
		_ = st.Close()
		return nil, false, nil
	}

	wave, err := st.GetWave(goal.ID, auth.waveNum)
	if err != nil {
		_ = st.Close()
		if errors.Is(err, store.ErrNotFound) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("load wave %d: %w", auth.waveNum, err)
	}
	if wave == nil || wave.Status != store.WaveActive || wave.RunGen != auth.runGen {
		_ = st.Close()
		return nil, false, nil
	}

	return &authenticatedHookCtx{
		auth:  auth,
		store: st,
		goal:  goal,
		wave:  wave,
		cwd:   normGoalCwd,
	}, true, nil
}

// openArmedContext loads and validates an in-session armed registry record for conversationID
// from <stateDir>/armed/ (strictly outside cwd), verifies DB confinement and cwd binding,
// authenticates (goal_id, run_token, run_gen, wave, conversation_id, status=active), and
// cleans up stale armed files when the referenced goal is no longer active.
func openArmedContext(stateDir, conversationID, rawCwd string, workspacePaths []string) (*authenticatedHookCtx, bool, error) {
	// Require exact byte-for-byte conversationId match (never trim whitespace).
	if conversationID == "" {
		return nil, false, nil
	}
	armed, err := store.LoadArmedSession(stateDir, conversationID)
	if err != nil {
		if errors.Is(err, store.ErrStorageIO) {
			return nil, false, fmt.Errorf("load armed session: %w", err)
		}
		return nil, false, nil
	}
	if armed.Mode != store.ModeInSession || armed.ConversationID != conversationID {
		return nil, false, nil
	}

	normArmedCwd, err := store.NormalizeWorkspacePath(armed.Cwd)
	if err != nil {
		return nil, false, nil
	}

	// Require a present, non-empty workspace (cwd or workspacePaths) matching armed.Cwd.
	normInCwd, wsMatched := matchArmedWorkspace(normArmedCwd, rawCwd, workspacePaths)
	if !wsMatched {
		return nil, false, nil
	}

	validDB, err := store.ValidateDBPath(armed.DBPath, true)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			_, _ = store.RemoveArmedSessionIfMatch(stateDir, conversationID, armed.GoalID, armed.RunGen, armed.RunToken)
			return nil, false, nil
		}
		if !errors.Is(err, store.ErrStorageIO) && errors.Is(err, store.ErrInvalidPath) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("validate armed ledger %s: %w", armed.DBPath, err)
	}
	// Defense in depth: ledger MUST reside outside both armed.Cwd and hook payload cwd.
	if store.PathWithinDir(validDB, normArmedCwd) || store.PathWithinDir(validDB, normInCwd) {
		return nil, false, nil
	}

	st, err := store.OpenExistingForGoalWrite(validDB, armed.GoalID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			_, _ = store.RemoveArmedSessionIfMatch(stateDir, conversationID, armed.GoalID, armed.RunGen, armed.RunToken)
			return nil, false, nil
		}
		if !errors.Is(err, store.ErrStorageIO) && errors.Is(err, store.ErrInvalidPath) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("open armed ledger %s: %w", validDB, err)
	}

	goal, err := st.GetGoal(armed.GoalID)
	if err != nil {
		_ = st.Close()
		if errors.Is(err, store.ErrNotFound) {
			_, _ = store.RemoveArmedSessionIfMatch(stateDir, conversationID, armed.GoalID, armed.RunGen, armed.RunToken)
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("load armed goal %s: %w", armed.GoalID, err)
	}
	if goal.Status != store.StatusActive {
		_ = st.Close()
		_, _ = store.RemoveArmedSessionIfMatch(stateDir, conversationID, armed.GoalID, armed.RunGen, armed.RunToken)
		return nil, false, nil
	}
	if goal.RunToken == "" || subtle.ConstantTimeCompare([]byte(goal.RunToken), []byte(armed.RunToken)) != 1 {
		_ = st.Close()
		return nil, false, nil
	}
	if goal.RunGen <= 0 || goal.RunGen != armed.RunGen || goal.CurrentWave != armed.Wave {
		_ = st.Close()
		_, _ = store.RemoveArmedSessionIfMatch(stateDir, conversationID, armed.GoalID, armed.RunGen, armed.RunToken)
		return nil, false, nil
	}

	normGoalCwd, err := store.NormalizeWorkspacePath(goal.Cwd)
	if err != nil || !store.SameWorkspacePath(normGoalCwd, normArmedCwd) || !store.SameWorkspacePath(normGoalCwd, normInCwd) {
		_ = st.Close()
		return nil, false, nil
	}

	wave, err := st.GetWave(goal.ID, armed.Wave)
	if err != nil {
		_ = st.Close()
		if errors.Is(err, store.ErrNotFound) {
			_, _ = store.RemoveArmedSessionIfMatch(stateDir, conversationID, armed.GoalID, armed.RunGen, armed.RunToken)
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("load armed wave %d: %w", armed.Wave, err)
	}
	if wave == nil || wave.Status != store.WaveActive || wave.RunGen != armed.RunGen {
		_ = st.Close()
		_, _ = store.RemoveArmedSessionIfMatch(stateDir, conversationID, armed.GoalID, armed.RunGen, armed.RunToken)
		return nil, false, nil
	}
	if wave.ConversationID == "" || wave.ConversationID != conversationID {
		_ = st.Close()
		return nil, false, nil
	}

	return &authenticatedHookCtx{
		auth: envAuth{
			goalID:  armed.GoalID,
			token:   armed.RunToken,
			waveNum: armed.Wave,
			runGen:  armed.RunGen,
			dbPath:  validDB,
		},
		store:          st,
		goal:           goal,
		wave:           wave,
		cwd:            normGoalCwd,
		inSession:      true,
		stateDir:       stateDir,
		conversationID: conversationID,
	}, true, nil
}

func readBoundedStdin(r io.Reader) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, maxHookStdinBytes))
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
	// Fast no-op BEFORE reading or decoding stdin.
	auth, stateDir, useEnv, checkArmed := checkHookFastPath()
	if !useEnv && !checkArmed {
		return writeEmpty(w)
	}

	raw, err := readBoundedStdin(r)
	if err != nil {
		return writeEmpty(w)
	}
	var in SessionStartInput
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &in); err != nil {
			return writeEmpty(w)
		}
	}

	var (
		hc      *authenticatedHookCtx
		ok      bool
		authErr error
	)
	if useEnv {
		hc, ok, authErr = openAuthenticatedContext(auth, in.Cwd, in.WorkspacePaths)
	} else {
		hc, ok, authErr = openArmedContext(stateDir, in.ConversationID, in.Cwd, in.WorkspacePaths)
	}
	if authErr != nil {
		return authErr
	}
	if !ok {
		return writeEmpty(w)
	}
	defer hc.close()

	if err := hc.store.RecordSessionStart(hc.goal.ID, hc.wave.WaveNum, hc.auth.runGen, in.ConversationID, in.ModelName); err != nil {
		if errors.Is(err, store.ErrStaleGeneration) {
			return writeEmpty(w)
		}
		return err
	}

	msg := buildSessionStartMessage(hc.goal, hc.wave.WaveNum, hc.inSession)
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

func buildSessionStartMessage(g *store.Goal, waveNum int, inSession bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[agy-persist active goal: %s", g.ID)
	if g.Name != "" {
		fmt.Fprintf(&b, " (%s)", g.Name)
	}
	if inSession {
		b.WriteString(" | in-session mode")
	} else if waveNum > 0 {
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
	// Fast no-op BEFORE reading or decoding stdin (sub-ms even on 1 MiB payloads).
	auth, stateDir, useEnv, checkArmed := checkHookFastPath()
	if !useEnv && !checkArmed {
		return writeEmpty(w)
	}

	raw, err := readBoundedStdin(r)
	if err != nil {
		return writeEmpty(w)
	}
	var in PostToolUseInput
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &in); err != nil {
			return writeEmpty(w)
		}
	}

	resultText := string(in.Result)
	if resultText == "" {
		return writeEmpty(w)
	}

	var (
		hc      *authenticatedHookCtx
		ok      bool
		authErr error
	)
	if useEnv {
		hc, ok, authErr = openAuthenticatedContext(auth, in.Cwd, in.WorkspacePaths)
	} else {
		hc, ok, authErr = openArmedContext(stateDir, in.ConversationID, in.Cwd, in.WorkspacePaths)
	}
	if authErr != nil {
		return authErr
	}
	if !ok {
		return writeEmpty(w)
	}
	defer hc.close()

	if hc.goal.MaskBytes <= 0 || len(resultText) <= hc.goal.MaskBytes {
		return writeEmpty(w)
	}

	logStateDir := hc.store.StateDir()
	if logStateDir == "" {
		return fmt.Errorf("%w: unable to resolve private state directory for tool-logs", store.ErrInvalidPath)
	}
	logDir := filepath.Join(logStateDir, "tool-logs")
	if err := store.CreateMissingDirs0700(logDir); err != nil {
		return fmt.Errorf("create tool-logs dir: %w", err)
	}
	if err := store.ValidatePrivateDir(logDir, true); err != nil {
		return fmt.Errorf("validate tool-logs dir: %w", err)
	}

	toolID := sanitizeFilenameComponent(in.ToolCall.ID)
	if toolID == "" {
		toolID = sanitizeFilenameComponent(in.ToolCall.Name)
	}
	if toolID == "" {
		toolID = "tool"
	}

	logPath, err := writeUniqueMaskedLog(logDir, sanitizeFilenameComponent(hc.goal.ID), in.StepIdx, toolID, resultText)
	if err != nil {
		return fmt.Errorf("write masked tool log: %w", err)
	}

	masked := maskToolOutput(resultText, hc.goal.MaskBytes, logPath)
	bytesSaved := int64(len(resultText) - len(masked))
	if bytesSaved < 0 {
		bytesSaved = 0
	}

	if err := hc.store.RecordToolMask(hc.goal.ID, hc.wave.WaveNum, hc.auth.runGen, bytesSaved, in.ToolCall.Name, logPath); err != nil {
		if errors.Is(err, store.ErrStaleGeneration) {
			return writeEmpty(w)
		}
		return err
	}

	out := PostToolUseOutput{
		OverwriteResult: &masked,
	}
	return writeJSON(w, out)
}

func writeUniqueMaskedLog(logDir, goalPart string, stepIdx int, toolID, content string) (string, error) {
	for attempt := 0; attempt < 5; attempt++ {
		var rnd [8]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", err
		}
		logName := fmt.Sprintf("%s-step-%d-%s-%s.log", goalPart, stepIdx, toolID, hex.EncodeToString(rnd[:]))
		logPath := filepath.Join(logDir, logName)
		f, err := openExclusivePrivateFile(logPath)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			return "", err
		}
		_, writeErr := io.WriteString(f, content)
		chmodErr := chmodPrivateFile(f)
		closeErr := f.Close()
		if writeErr != nil {
			_ = os.Remove(logPath)
			return "", writeErr
		}
		if chmodErr != nil {
			_ = os.Remove(logPath)
			return "", chmodErr
		}
		if closeErr != nil {
			_ = os.Remove(logPath)
			return "", closeErr
		}
		return logPath, nil
	}
	return "", errors.New("failed to allocate unique masked log filename")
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
// mechanical verification gate + workspace fingerprint cache + circuit breaker + atomic wave rotation
// (or atomic in-session completion + auto-disarm when mode == "in_session").
// In multi-wave supervisor mode, Stop NEVER marks a goal complete; passing checks are provisional only.
func HandleStop(ctx context.Context, r io.Reader, w io.Writer) error {
	// Fast no-op BEFORE reading or decoding stdin.
	auth, stateDir, useEnv, checkArmed := checkHookFastPath()
	if !useEnv && !checkArmed {
		return writeEmpty(w)
	}

	raw, err := readBoundedStdin(r)
	if err != nil {
		return writeEmpty(w)
	}
	var in StopInput
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &in); err != nil {
			return writeEmpty(w)
		}
	}

	var (
		hc      *authenticatedHookCtx
		ok      bool
		authErr error
	)
	if useEnv {
		hc, ok, authErr = openAuthenticatedContext(auth, in.Cwd, in.WorkspacePaths)
	} else {
		hc, ok, authErr = openArmedContext(stateDir, in.ConversationID, in.Cwd, in.WorkspacePaths)
	}
	if authErr != nil {
		return authErr
	}
	if !ok {
		return writeEmpty(w)
	}
	defer hc.close()

	// Rule (c) checked BEFORE fullyIdle guard: USER_CANCELED immediately transitions active -> canceled
	// even when fullyIdle=false so cancellation can never be ignored or turned into success.
	if strings.EqualFold(strings.TrimSpace(in.TerminationReason), "USER_CANCELED") {
		var cErr error
		if hc.inSession {
			_, cErr = hc.store.CancelInSessionGoalFromHook(hc.goal.ID, hc.wave.WaveNum, hc.auth.runGen, in.Error, in.ExecutionNum)
		} else {
			_, cErr = hc.store.CancelGoalFromHook(hc.goal.ID, hc.wave.WaveNum, hc.auth.runGen, in.Error, in.ExecutionNum)
		}
		if cErr != nil {
			if errors.Is(cErr, store.ErrStaleGeneration) {
				hc.disarmIfInSession()
				return writeEmpty(w)
			}
			return cErr
		}
		hc.disarmIfInSession()
		return writeEmpty(w)
	}

	// Rule (b): never interrupt while background tasks are still running.
	if !in.FullyIdle {
		return writeEmpty(w)
	}

	// Only gate normal completion (NO_TOOL_CALL); record non-normal terminations fenced by full active tuple and allow stop.
	if in.TerminationReason != "NO_TOOL_CALL" {
		if err := hc.store.RecordStopNonNormalTermination(hc.goal.ID, hc.wave.WaveNum, hc.auth.runGen, in.TerminationReason, in.Error, in.ExecutionNum); err != nil {
			if errors.Is(err, store.ErrStaleGeneration) {
				return writeEmpty(w)
			}
			return err
		}
		return writeEmpty(w)
	}

	verifyTimeout := time.Duration(hc.goal.VerifyTimeoutSec) * time.Second
	if verifyTimeout <= 0 {
		verifyTimeout = 120 * time.Second
	}
	grace := stopOpGrace
	if grace <= 0 {
		grace = 15 * time.Second
	}
	maxReplayWindow := verifyTimeout + grace + 2*time.Second
	selfPID := os.Getpid()
	selfTicks := store.ProcessStartTicks(selfPID)

	// Reserve (goal_id, wave_num, run_gen, execution_num) BEFORE running verify_cmd (including execution_num == 0)
	// so duplicate Stop deliveries NEVER re-execute verify_cmd side effects and consistently replay the stored
	// decision across the FULL bounded verification+commit deadline (with automatic reclamation if the owner dies).
	var opDeadline time.Time
	for {
		opDeadline = time.Now().UTC().Add(verifyTimeout + grace)
		resvCtx, resvCancel := context.WithDeadline(ctx, opDeadline)
		resv, err := hc.store.ReserveStopExecution(resvCtx, hc.goal.ID, hc.wave.WaveNum, hc.auth.runGen, in.ExecutionNum, selfPID, selfTicks, opDeadline)
		resvCancel()
		if err != nil {
			if errors.Is(err, store.ErrStaleGeneration) {
				return writeEmpty(w)
			}
			return err
		}
		if resv.Reserved {
			if resv.DeadlineAt != "" {
				if parsed, pErr := time.Parse(time.RFC3339Nano, resv.DeadlineAt); pErr == nil {
					opDeadline = parsed
				}
			}
			break
		}
		if !resv.Pending {
			return emitStopDecision(w, resv.Decision, resv.Reason)
		}

		// Wait past the reserving owner's recorded deadline_at (+2s margin) so any owner that commits
		// within its hard deadline is always replayed cleanly, NEVER truncating at a hardcoded 15s cap.
		waitDeadline := time.Now().Add(maxReplayWindow)
		if resv.DeadlineAt != "" {
			if parsed, pErr := time.Parse(time.RFC3339Nano, resv.DeadlineAt); pErr == nil {
				candidate := parsed.Add(2 * time.Second)
				if candidate.Before(waitDeadline) {
					waitDeadline = candidate
				}
			}
		}
		if minDL := time.Now().Add(time.Second); waitDeadline.Before(minDL) {
			waitDeadline = minDL
		}

		retryReserve := false
		for time.Now().Before(waitDeadline) {
			if err := ctx.Err(); err != nil {
				return err
			}
			pollCtx, pollCancel := context.WithDeadline(ctx, waitDeadline)
			rec, found, gErr := hc.store.GetStopExecution(pollCtx, hc.goal.ID, hc.wave.WaveNum, hc.auth.runGen, in.ExecutionNum)
			pollCancel()
			if gErr != nil {
				if errors.Is(gErr, context.DeadlineExceeded) && ctx.Err() == nil {
					break
				}
				return gErr
			}
			if !found {
				retryReserve = true
				break
			}
			if rec.Decision != "pending" {
				return emitStopDecision(w, rec.Decision, rec.Reason)
			}
			if store.IsProcessConfirmedDead(rec.OwnerPID, rec.OwnerStartTicks) {
				retryReserve = true
				break
			}
			timer := time.NewTimer(40 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		if retryReserve {
			continue
		}
		// One final check right at the deadline boundary before declaring ErrStopInFlight.
		finalCtx, finalCancel := context.WithTimeout(ctx, 500*time.Millisecond)
		rec, found, gErr := hc.store.GetStopExecution(finalCtx, hc.goal.ID, hc.wave.WaveNum, hc.auth.runGen, in.ExecutionNum)
		finalCancel()
		if gErr == nil && found && rec.Decision != "pending" {
			return emitStopDecision(w, rec.Decision, rec.Reason)
		}
		return fmt.Errorf("%w: goal=%s wave=%d exec=%d", store.ErrStopInFlight, hc.goal.ID, hc.wave.WaveNum, in.ExecutionNum)
	}

	// Enforce ONE single absolute opDeadline covering fingerprinting, verify_cmd, verify cleanup, AND
	// final SQLite decision commit (never restarting the clock after reservation and never stalling
	// behind unbounded background busy retries past opDeadline).
	opCtx, opCancel := context.WithDeadline(ctx, opDeadline)
	defer opCancel()

	releaseOwnedPending := func() {
		relCtx, relCancel := context.WithDeadline(context.Background(), opDeadline)
		_ = hc.store.ReleasePendingStopExecution(relCtx, hc.goal.ID, hc.wave.WaveNum, hc.auth.runGen, in.ExecutionNum, selfPID, selfTicks)
		relCancel()
	}

	// Derive verifyDeadline strictly from the recorded opDeadline minus grace (NEVER restarting the
	// verification clock after reservation!), preserving the full grace window for cleanup & commit.
	workDir := hc.cwd
	verifyDeadline := opDeadline.Add(-grace)
	fpCtx, fpCancel := context.WithDeadline(opCtx, verifyDeadline)
	fp, fpErr := verify.WorkspaceFingerprintWithDeliverablesContext(fpCtx, workDir, hc.goal.Deliverables)
	fpCancel()
	if fpErr != nil {
		// Invalidate/skip cache on any fingerprinting error.
		fp = ""
	}

	var res verify.Result
	useCached := false
	if fp != "" && hc.goal.LastWorkspaceFP != "" && hc.goal.LastWorkspaceFP == fp && hc.goal.LastVerifyStatus == "fail" {
		missing, empty, delivErr := verify.CheckDeliverables(workDir, hc.goal.Deliverables)
		if delivErr == nil {
			normTail := verify.NormalizeErrorTail(hc.goal.LastErrorTail)
			errHash := hc.goal.LastErrorHash
			if errHash == "" {
				errHash = verify.ErrorHash(fp, hc.goal.LastVerifyExitCode, normTail)
			}
			res = verify.Result{
				Passed:              false,
				ExitCode:            hc.goal.LastVerifyExitCode,
				MissingDeliverables: missing,
				EmptyDeliverables:   empty,
				Tail:                hc.goal.LastErrorTail,
				NormalizedTail:      normTail,
				ErrorHash:           errHash,
				WorkspaceFP:         fp,
				Summary:             hc.goal.LastVerifySummary,
				Cached:              true,
			}
			useCached = true
		}
	}

	if !useCached {
		remVerify := time.Until(verifyDeadline)
		if remVerify <= 0 {
			summary := fmt.Sprintf("FAIL: verification timed out after %s during workspace fingerprinting", verifyTimeout)
			normTail := verify.NormalizeErrorTail(summary)
			res = verify.Result{
				Passed:         false,
				ExitCode:       124,
				TimedOut:       true,
				Output:         summary,
				Tail:           summary,
				NormalizedTail: normTail,
				ErrorHash:      verify.ErrorHash(fp, 124, normTail),
				WorkspaceFP:    fp,
				Summary:        summary,
			}
		} else {
			verifyRegistered := false
			var regPID, regPGID int
			var regTicks string
			res = verify.Run(opCtx, verify.Options{
				Cwd:          workDir,
				VerifyCmd:    hc.goal.VerifyCmd,
				Deliverables: hc.goal.Deliverables,
				Timeout:      remVerify,
				WorkspaceFP:  fp,
				OnProcessStart: func(regCtx context.Context, pid, pgid int) error {
					ticks := store.ProcessStartTicks(pid)
					if err := hc.store.SetStopExecutionVerifyProcessContext(regCtx, hc.goal.ID, hc.wave.WaveNum, hc.auth.runGen, in.ExecutionNum, selfPID, selfTicks, pid, pgid, ticks); err != nil {
						return err
					}
					regPID = pid
					regPGID = pgid
					regTicks = ticks
					verifyRegistered = true
					return nil
				},
			})
			if res.CleanupErr != nil {
				// Process group shutdown was not confirmed (ESRCH); keep verify metadata intact for orphan recovery.
				return fmt.Errorf("stop verify process group cleanup unconfirmed: %w", res.CleanupErr)
			}
			if verifyRegistered {
				clearErr := hc.store.ClearStopExecutionVerifyProcessContext(opCtx, hc.goal.ID, hc.wave.WaveNum, hc.auth.runGen, in.ExecutionNum, selfPID, selfTicks, regPID, regPGID, regTicks)
				if clearErr != nil && !errors.Is(clearErr, store.ErrStaleGeneration) {
					return fmt.Errorf("clear stop verify process: %w", clearErr)
				}
			}
			if res.RegisterErr != nil {
				releaseOwnedPending()
				if errors.Is(res.RegisterErr, store.ErrStaleGeneration) {
					return writeEmpty(w)
				}
				return fmt.Errorf("register stop verify process: %w", res.RegisterErr)
			}
		}
	}

	if res.Passed {
		if hc.inSession {
			// In-session mode: atomically commit wave + goal complete in SQLite, disarm conversation, and emit {}.
			if _, err := hc.store.CommitInSessionStopCompleteOwnedContext(opCtx, hc.goal.ID, hc.wave.WaveNum, hc.auth.runGen, in.ExecutionNum, selfPID, selfTicks, res.WorkspaceFP, opDeadline); err != nil {
				if errors.Is(err, store.ErrStaleGeneration) {
					hc.disarmIfInSession()
					return writeEmpty(w)
				}
				return err
			}
			hc.disarmIfInSession()
			return writeEmpty(w)
		}
		// Multi-wave supervisor mode: record provisional pass ONLY; outer supervisor performs fresh fail-closed verification and terminal commit.
		// Strictly bounded by opCtx and opDeadline through BEGIN IMMEDIATE commit!
		if _, err := hc.store.RecordHookVerifyPassOwnedContext(opCtx, hc.goal.ID, hc.wave.WaveNum, hc.auth.runGen, in.ExecutionNum, selfPID, selfTicks, res.WorkspaceFP, opDeadline); err != nil {
			if errors.Is(err, store.ErrStaleGeneration) {
				return writeEmpty(w)
			}
			return err
		}
		return writeEmpty(w)
	}

	outcome, err := hc.store.ProcessStopFailureContext(opCtx, store.StopFailParams{
		GoalID:          hc.goal.ID,
		WaveNum:         hc.wave.WaveNum,
		RunGen:          hc.auth.runGen,
		ExecutionNum:    in.ExecutionNum,
		OwnerPID:        selfPID,
		OwnerStartTicks: selfTicks,
		WorkspaceFP:     res.WorkspaceFP,
		ErrorHash:       res.ErrorHash,
		ErrorTail:       res.Tail,
		Summary:         res.Summary,
		ExitCode:        res.ExitCode,
		Cached:          res.Cached,
		InSession:       hc.inSession,
		BuildReason: func(streak, contNum int) string {
			return buildStopContinueReason(hc.goal, res, streak, contNum)
		},
	}, opDeadline)
	if err != nil {
		if errors.Is(err, store.ErrStaleGeneration) {
			hc.disarmIfInSession()
			return writeEmpty(w)
		}
		return err
	}

	if hc.inSession && (outcome.Decision == "blocked" || outcome.Decision == "paused") {
		hc.disarmIfInSession()
	}

	return emitStopDecision(w, outcome.Decision, outcome.Reason)
}

func emitStopDecision(w io.Writer, decision, reason string) error {
	if decision == "continue" {
		return writeJSON(w, StopOutput{
			Decision: "continue",
			Reason:   reason,
		})
	}
	return writeEmpty(w)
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
// Performs the env fast-path check before reading stdin.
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
