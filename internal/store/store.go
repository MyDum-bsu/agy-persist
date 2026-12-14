package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Goal statuses.
const (
	StatusActive       = "active"
	StatusComplete     = "complete"
	StatusBlocked      = "blocked"
	StatusPaused       = "paused"
	StatusCanceled     = "canceled"
	StatusUsageLimited = "usage_limited"
	StatusFailed       = "failed"
)

// Wave statuses.
const (
	WaveActive       = "active"
	WaveCompleted    = "completed"
	WaveRotated      = "rotated"
	WaveUsageLimited = "usage_limited"
	WaveInterrupted  = "interrupted"
	WaveFailed       = "failed"
)

// ErrNotFound is returned when a requested goal or wave does not exist.
var ErrNotFound = errors.New("not found")

// TokenUsage aggregates model token usage across steps or waves.
type TokenUsage struct {
	InputTokens     int64 `json:"input_tokens"`
	OutputTokens    int64 `json:"output_tokens"`
	ThinkingTokens  int64 `json:"thinking_tokens"`
	CacheReadTokens int64 `json:"cache_read_tokens"`
	TotalTokens     int64 `json:"total_tokens"`
}

// CacheHitPct returns percentage of prompt tokens served from cache.
func CacheHitPct(inputTokens, cacheReadTokens int64) float64 {
	if cacheReadTokens <= 0 {
		return 0
	}
	if inputTokens >= cacheReadTokens && inputTokens > 0 {
		return (float64(cacheReadTokens) / float64(inputTokens)) * 100.0
	}
	denom := inputTokens + cacheReadTokens
	if denom <= 0 {
		return 0
	}
	return (float64(cacheReadTokens) / float64(denom)) * 100.0
}

// Goal represents a persistent execution goal tracked in the SQLite ledger.
type Goal struct {
	ID                      string   `json:"id"`
	Name                    string   `json:"name"`
	Objective               string   `json:"objective"`
	Cwd                     string   `json:"cwd"`
	VerifyCmd               string   `json:"verify_cmd"`
	Deliverables            []string `json:"deliverables"`
	Model                   string   `json:"model"`
	Effort                  string   `json:"effort"`
	UseNativeGoal           bool     `json:"use_native_goal"`
	Yolo                    bool     `json:"yolo"`
	AgyBin                  string   `json:"agy_bin"`
	MaxWaves                int      `json:"max_waves"`
	MaxContinuationsPerWave int      `json:"max_continuations_per_wave"`
	MaxNoProgress           int      `json:"max_no_progress"`
	VerifyTimeoutSec        int      `json:"verify_timeout_sec"`
	WaveTimeoutSec          int      `json:"wave_timeout_sec"`
	WallBudgetSec           int      `json:"wall_budget_sec"`
	TokenBudget             int64    `json:"token_budget"`
	MaskBytes               int      `json:"mask_bytes"`
	QuotaBackoffMS          int64    `json:"quota_backoff_ms"`
	MaxQuotaWaits           int      `json:"max_quota_waits"`
	Status                  string   `json:"status"`
	CurrentWave             int      `json:"current_wave"`
	NoProgressStreak        int      `json:"no_progress_streak"`
	LastErrorHash           string   `json:"last_error_hash"`
	LastErrorTail           string   `json:"last_error_tail"`
	LastWorkspaceFP         string   `json:"last_workspace_fp"`
	LastVerifyStatus        string   `json:"last_verify_status"`
	LastVerifyExitCode      int      `json:"last_verify_exit_code"`
	LastVerifySummary       string   `json:"last_verify_summary"`
	FalseDoneIntercepts     int      `json:"false_done_intercepts"`
	MaskedToolOutputs       int      `json:"masked_tool_outputs"`
	MaskedBytesSaved        int64    `json:"masked_bytes_saved"`
	QuotaWaits              int      `json:"quota_waits"`
	InputTokens             int64    `json:"input_tokens"`
	OutputTokens            int64    `json:"output_tokens"`
	ThinkingTokens          int64    `json:"thinking_tokens"`
	CacheReadTokens         int64    `json:"cache_read_tokens"`
	TotalTokens             int64    `json:"total_tokens"`
	CacheHitPct             float64  `json:"cache_hit_pct"`
	WallSeconds             float64  `json:"wall_seconds"`
	CreatedAt               string   `json:"created_at"`
	UpdatedAt               string   `json:"updated_at"`
	CompletedAt             string   `json:"completed_at,omitempty"`
}

// Wave represents one fresh-context agy execution wave for a goal.
type Wave struct {
	ID                int64   `json:"id"`
	GoalID            string  `json:"goal_id"`
	WaveNum           int     `json:"wave_num"`
	ConversationID    string  `json:"conversation_id"`
	PID               int     `json:"pid"`
	Status            string  `json:"status"`
	HandoffReason     string  `json:"handoff_reason"`
	TerminationReason string  `json:"termination_reason"`
	HookContinuations int     `json:"hook_continuations"`
	NumTurns          int     `json:"num_turns"`
	InputTokens       int64   `json:"input_tokens"`
	OutputTokens      int64   `json:"output_tokens"`
	ThinkingTokens    int64   `json:"thinking_tokens"`
	CacheReadTokens   int64   `json:"cache_read_tokens"`
	TotalTokens       int64   `json:"total_tokens"`
	DurationSeconds   float64 `json:"duration_seconds"`
	VerifyPassed      bool    `json:"verify_passed"`
	Error             string  `json:"error,omitempty"`
	StartedAt         string  `json:"started_at"`
	EndedAt           string  `json:"ended_at,omitempty"`
}

// Event is an audit log entry in the ledger.
type Event struct {
	ID        int64  `json:"id"`
	GoalID    string `json:"goal_id"`
	WaveNum   int    `json:"wave_num"`
	EventType string `json:"event_type"`
	Message   string `json:"message"`
	DataJSON  string `json:"data_json"`
	CreatedAt string `json:"created_at"`
}

// CreateGoalParams configures a new persistent goal.
type CreateGoalParams struct {
	ID                      string
	Name                    string
	Objective               string
	Cwd                     string
	VerifyCmd               string
	Deliverables            []string
	Model                   string
	Effort                  string
	UseNativeGoal           bool
	Yolo                    bool
	AgyBin                  string
	MaxWaves                int
	MaxContinuationsPerWave int
	MaxNoProgress           int
	VerifyTimeoutSec        int
	WaveTimeoutSec          int
	WallBudgetSec           int
	TokenBudget             int64
	MaskBytes               int
	QuotaBackoffMS          int64
	MaxQuotaWaits           int
}

// ResumeOverrides allows optional runtime overrides when resuming a goal.
type ResumeOverrides struct {
	AgyBin           string
	MaxWaves         int
	QuotaBackoffMS   int64
	VerifyTimeoutSec int
	WaveTimeoutSec   int
	WallBudgetSec    int
}

// Store wraps the SQLite WAL ledger.
type Store struct {
	db     *sql.DB
	dbPath string
}

// DefaultStateDir returns the default persistent state directory.
func DefaultStateDir() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		return filepath.Join(xdg, "agy-persist")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".", ".agy-persist-state")
	}
	return filepath.Join(home, ".local", "state", "agy-persist")
}

// DefaultDBPath returns the resolved default SQLite ledger path.
func DefaultDBPath() string {
	if env := strings.TrimSpace(os.Getenv("AGY_PERSIST_DB")); env != "" {
		return env
	}
	return filepath.Join(DefaultStateDir(), "ledger.db")
}

// ResolveDBPath resolves an explicit path or falls back to DefaultDBPath.
func ResolveDBPath(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return explicit
	}
	return DefaultDBPath()
}

// Open opens or initializes the SQLite WAL ledger at dbPath with strict file permissions.
func Open(dbPath string) (*Store, error) {
	path := ResolveDBPath(dbPath)
	isMem := path == ":memory:" || strings.HasPrefix(path, "file::memory:")
	if !isMem {
		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("resolve db path: %w", err)
		}
		path = abs
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create db directory: %w", err)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, fmt.Errorf("chmod db directory: %w", err)
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
		"PRAGMA synchronous=NORMAL;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %q: %w", p, err)
		}
	}

	s := &Store{db: db, dbPath: path}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate ledger: %w", err)
	}

	if !isMem {
		if err := os.Chmod(path, 0o600); err != nil && !os.IsNotExist(err) {
			_ = db.Close()
			return nil, fmt.Errorf("chmod db file: %w", err)
		}
	}

	return s, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DBPath returns the resolved ledger path.
func (s *Store) DBPath() string {
	return s.dbPath
}

// StateDir returns the directory containing the ledger (used for tool-logs).
func (s *Store) StateDir() string {
	if s.dbPath == "" || s.dbPath == ":memory:" || strings.HasPrefix(s.dbPath, "file::memory:") {
		return DefaultStateDir()
	}
	return filepath.Dir(s.dbPath)
}

// DB exposes the underlying *sql.DB for diagnostics/tests.
func (s *Store) DB() *sql.DB {
	return s.db
}

type migration struct {
	version int
	name    string
	sql     string
}

var migrations = []migration{
	{
		version: 1,
		name:    "init_goals_waves_events",
		sql: `
CREATE TABLE IF NOT EXISTS goals (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL DEFAULT '',
	objective TEXT NOT NULL,
	cwd TEXT NOT NULL,
	verify_cmd TEXT NOT NULL DEFAULT '',
	deliverables_json TEXT NOT NULL DEFAULT '[]',
	model TEXT NOT NULL DEFAULT 'gemini-4-neon',
	effort TEXT NOT NULL DEFAULT 'xhigh',
	use_native_goal INTEGER NOT NULL DEFAULT 0,
	yolo INTEGER NOT NULL DEFAULT 1,
	agy_bin TEXT NOT NULL DEFAULT 'agy',
	max_waves INTEGER NOT NULL DEFAULT 10,
	max_continuations_per_wave INTEGER NOT NULL DEFAULT 5,
	max_no_progress INTEGER NOT NULL DEFAULT 3,
	verify_timeout_sec INTEGER NOT NULL DEFAULT 120,
	wave_timeout_sec INTEGER NOT NULL DEFAULT 1200,
	wall_budget_sec INTEGER NOT NULL DEFAULT 14400,
	token_budget INTEGER NOT NULL DEFAULT 0,
	mask_bytes INTEGER NOT NULL DEFAULT 6144,
	quota_backoff_ms INTEGER NOT NULL DEFAULT 300000,
	max_quota_waits INTEGER NOT NULL DEFAULT 6,
	status TEXT NOT NULL DEFAULT 'active',
	current_wave INTEGER NOT NULL DEFAULT 0,
	no_progress_streak INTEGER NOT NULL DEFAULT 0,
	last_error_hash TEXT NOT NULL DEFAULT '',
	last_error_tail TEXT NOT NULL DEFAULT '',
	last_workspace_fp TEXT NOT NULL DEFAULT '',
	last_verify_status TEXT NOT NULL DEFAULT '',
	last_verify_exit_code INTEGER NOT NULL DEFAULT 0,
	last_verify_summary TEXT NOT NULL DEFAULT '',
	false_done_intercepts INTEGER NOT NULL DEFAULT 0,
	masked_tool_outputs INTEGER NOT NULL DEFAULT 0,
	masked_bytes_saved INTEGER NOT NULL DEFAULT 0,
	quota_waits INTEGER NOT NULL DEFAULT 0,
	input_tokens INTEGER NOT NULL DEFAULT 0,
	output_tokens INTEGER NOT NULL DEFAULT 0,
	thinking_tokens INTEGER NOT NULL DEFAULT 0,
	cache_read_tokens INTEGER NOT NULL DEFAULT 0,
	total_tokens INTEGER NOT NULL DEFAULT 0,
	wall_seconds REAL NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	completed_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS waves (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	goal_id TEXT NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
	wave_num INTEGER NOT NULL,
	conversation_id TEXT NOT NULL DEFAULT '',
	pid INTEGER NOT NULL DEFAULT 0,
	status TEXT NOT NULL DEFAULT 'active',
	handoff_reason TEXT NOT NULL DEFAULT '',
	termination_reason TEXT NOT NULL DEFAULT '',
	hook_continuations INTEGER NOT NULL DEFAULT 0,
	num_turns INTEGER NOT NULL DEFAULT 0,
	input_tokens INTEGER NOT NULL DEFAULT 0,
	output_tokens INTEGER NOT NULL DEFAULT 0,
	thinking_tokens INTEGER NOT NULL DEFAULT 0,
	cache_read_tokens INTEGER NOT NULL DEFAULT 0,
	total_tokens INTEGER NOT NULL DEFAULT 0,
	duration_seconds REAL NOT NULL DEFAULT 0,
	verify_passed INTEGER NOT NULL DEFAULT 0,
	error TEXT NOT NULL DEFAULT '',
	started_at TEXT NOT NULL,
	ended_at TEXT NOT NULL DEFAULT '',
	UNIQUE(goal_id, wave_num)
);

CREATE INDEX IF NOT EXISTS idx_waves_goal_status ON waves(goal_id, status);

CREATE TABLE IF NOT EXISTS events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	goal_id TEXT NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
	wave_num INTEGER NOT NULL DEFAULT 0,
	event_type TEXT NOT NULL,
	message TEXT NOT NULL DEFAULT '',
	data_json TEXT NOT NULL DEFAULT '{}',
	created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_goal_id ON events(goal_id, id);
`,
	},
}

func (s *Store) migrate() error {
	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			name TEXT NOT NULL,
			applied_at TEXT NOT NULL
		);
	`); err != nil {
		return err
	}

	for _, m := range migrations {
		var count int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, m.version).Scan(&count); err != nil {
			return err
		}
		if count > 0 {
			continue
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(m.sql); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migration %d (%s): %w", m.version, m.name, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations(version, name, applied_at) VALUES(?, ?, ?)`,
			m.version, m.name, nowUTC()); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

func nowUTC() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

func generateGoalID() string {
	var buf [4]byte
	_, _ = rand.Read(buf[:])
	return fmt.Sprintf("g-%s-%s", time.Now().UTC().Format("20060102-150405"), hex.EncodeToString(buf[:]))
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// CreateGoal inserts a new persistent goal and logs goal_created.
func (s *Store) CreateGoal(p CreateGoalParams) (*Goal, error) {
	if strings.TrimSpace(p.Objective) == "" {
		return nil, errors.New("objective is required")
	}
	if strings.TrimSpace(p.Cwd) == "" {
		return nil, errors.New("cwd is required")
	}
	id := p.ID
	if id == "" {
		id = generateGoalID()
	}
	model := p.Model
	if model == "" {
		model = "gemini-4-neon"
	}
	agyBin := p.AgyBin
	if agyBin == "" {
		agyBin = "agy"
	}
	maxWaves := p.MaxWaves
	if maxWaves <= 0 {
		maxWaves = 10
	}
	maxCont := p.MaxContinuationsPerWave
	if maxCont <= 0 {
		maxCont = 5
	}
	maxNoProg := p.MaxNoProgress
	if maxNoProg <= 0 {
		maxNoProg = 3
	}
	verifyTimeout := p.VerifyTimeoutSec
	if verifyTimeout <= 0 {
		verifyTimeout = 120
	}
	waveTimeout := p.WaveTimeoutSec
	if waveTimeout < 0 {
		waveTimeout = 0
	}
	wallBudget := p.WallBudgetSec
	if wallBudget < 0 {
		wallBudget = 0
	}
	maskBytes := p.MaskBytes
	if maskBytes < 0 {
		maskBytes = 0
	}
	quotaBackoff := p.QuotaBackoffMS
	if quotaBackoff <= 0 {
		quotaBackoff = int64((5 * time.Minute) / time.Millisecond)
	}
	maxQuotaWaits := p.MaxQuotaWaits
	if maxQuotaWaits < 0 {
		maxQuotaWaits = 0
	}

	deliverables := p.Deliverables
	if deliverables == nil {
		deliverables = []string{}
	}
	delivJSON, err := json.Marshal(deliverables)
	if err != nil {
		return nil, fmt.Errorf("marshal deliverables: %w", err)
	}

	now := nowUTC()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec(`
		INSERT INTO goals (
			id, name, objective, cwd, verify_cmd, deliverables_json,
			model, effort, use_native_goal, yolo, agy_bin,
			max_waves, max_continuations_per_wave, max_no_progress,
			verify_timeout_sec, wave_timeout_sec, wall_budget_sec, token_budget,
			mask_bytes, quota_backoff_ms, max_quota_waits,
			status, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		id, p.Name, p.Objective, p.Cwd, p.VerifyCmd, string(delivJSON),
		model, p.Effort, boolToInt(p.UseNativeGoal), boolToInt(p.Yolo), agyBin,
		maxWaves, maxCont, maxNoProg,
		verifyTimeout, waveTimeout, wallBudget, p.TokenBudget,
		maskBytes, quotaBackoff, maxQuotaWaits,
		StatusActive, now, now,
	)
	if err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("insert goal: %w", err)
	}
	if _, err := tx.Exec(`
		INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
		VALUES(?, 0, 'goal_created', ?, '{}', ?)
	`, id, p.Name, now); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetGoal(id)
}

const goalColumns = `
	id, name, objective, cwd, verify_cmd, deliverables_json,
	model, effort, use_native_goal, yolo, agy_bin,
	max_waves, max_continuations_per_wave, max_no_progress,
	verify_timeout_sec, wave_timeout_sec, wall_budget_sec, token_budget,
	mask_bytes, quota_backoff_ms, max_quota_waits,
	status, current_wave, no_progress_streak,
	last_error_hash, last_error_tail, last_workspace_fp,
	last_verify_status, last_verify_exit_code, last_verify_summary,
	false_done_intercepts, masked_tool_outputs, masked_bytes_saved, quota_waits,
	input_tokens, output_tokens, thinking_tokens, cache_read_tokens, total_tokens,
	wall_seconds, created_at, updated_at, completed_at
`

func scanGoal(scanner interface{ Scan(dest ...any) error }) (*Goal, error) {
	var g Goal
	var delivJSON string
	var useNative, yolo int
	err := scanner.Scan(
		&g.ID, &g.Name, &g.Objective, &g.Cwd, &g.VerifyCmd, &delivJSON,
		&g.Model, &g.Effort, &useNative, &yolo, &g.AgyBin,
		&g.MaxWaves, &g.MaxContinuationsPerWave, &g.MaxNoProgress,
		&g.VerifyTimeoutSec, &g.WaveTimeoutSec, &g.WallBudgetSec, &g.TokenBudget,
		&g.MaskBytes, &g.QuotaBackoffMS, &g.MaxQuotaWaits,
		&g.Status, &g.CurrentWave, &g.NoProgressStreak,
		&g.LastErrorHash, &g.LastErrorTail, &g.LastWorkspaceFP,
		&g.LastVerifyStatus, &g.LastVerifyExitCode, &g.LastVerifySummary,
		&g.FalseDoneIntercepts, &g.MaskedToolOutputs, &g.MaskedBytesSaved, &g.QuotaWaits,
		&g.InputTokens, &g.OutputTokens, &g.ThinkingTokens, &g.CacheReadTokens, &g.TotalTokens,
		&g.WallSeconds, &g.CreatedAt, &g.UpdatedAt, &g.CompletedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	g.UseNativeGoal = useNative != 0
	g.Yolo = yolo != 0
	if delivJSON != "" {
		_ = json.Unmarshal([]byte(delivJSON), &g.Deliverables)
	}
	if g.Deliverables == nil {
		g.Deliverables = []string{}
	}
	g.CacheHitPct = CacheHitPct(g.InputTokens, g.CacheReadTokens)
	return &g, nil
}

// GetGoal loads a goal by ID.
func (s *Store) GetGoal(id string) (*Goal, error) {
	row := s.db.QueryRow(`SELECT `+goalColumns+` FROM goals WHERE id = ?`, id)
	return scanGoal(row)
}

// LatestGoal returns the most recently created goal.
func (s *Store) LatestGoal() (*Goal, error) {
	row := s.db.QueryRow(`SELECT ` + goalColumns + ` FROM goals ORDER BY created_at DESC LIMIT 1`)
	return scanGoal(row)
}

// ListGoals returns recent goals ordered newest-first.
func (s *Store) ListGoals(limit int) ([]*Goal, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT `+goalColumns+` FROM goals ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var goals []*Goal
	for rows.Next() {
		g, err := scanGoal(rows)
		if err != nil {
			return nil, err
		}
		goals = append(goals, g)
	}
	return goals, rows.Err()
}

// StartWave increments current_wave and creates a new active wave row.
func (s *Store) StartWave(goalID string) (*Wave, error) {
	now := nowUTC()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	var currentWave int
	if err := tx.QueryRow(`SELECT current_wave FROM goals WHERE id = ?`, goalID).Scan(&currentWave); err != nil {
		_ = tx.Rollback()
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	nextWave := currentWave + 1
	if _, err := tx.Exec(`UPDATE goals SET current_wave = ?, updated_at = ? WHERE id = ?`, nextWave, now, goalID); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	res, err := tx.Exec(`
		INSERT INTO waves (goal_id, wave_num, status, started_at)
		VALUES (?, ?, ?, ?)
	`, goalID, nextWave, WaveActive, now)
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	waveID, _ := res.LastInsertId()
	if _, err := tx.Exec(`
		INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
		VALUES(?, ?, 'wave_started', ?, '{}', ?)
	`, goalID, nextWave, fmt.Sprintf("Wave %d started", nextWave), now); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &Wave{
		ID:        waveID,
		GoalID:    goalID,
		WaveNum:   nextWave,
		Status:    WaveActive,
		StartedAt: now,
	}, nil
}

const waveColumns = `
	id, goal_id, wave_num, conversation_id, pid, status,
	handoff_reason, termination_reason, hook_continuations, num_turns,
	input_tokens, output_tokens, thinking_tokens, cache_read_tokens, total_tokens,
	duration_seconds, verify_passed, error, started_at, ended_at
`

func scanWave(scanner interface{ Scan(dest ...any) error }) (*Wave, error) {
	var w Wave
	var verifyPassed int
	err := scanner.Scan(
		&w.ID, &w.GoalID, &w.WaveNum, &w.ConversationID, &w.PID, &w.Status,
		&w.HandoffReason, &w.TerminationReason, &w.HookContinuations, &w.NumTurns,
		&w.InputTokens, &w.OutputTokens, &w.ThinkingTokens, &w.CacheReadTokens, &w.TotalTokens,
		&w.DurationSeconds, &verifyPassed, &w.Error, &w.StartedAt, &w.EndedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	w.VerifyPassed = verifyPassed != 0
	return &w, nil
}

// GetWave loads a specific wave by goal ID and wave number.
func (s *Store) GetWave(goalID string, waveNum int) (*Wave, error) {
	row := s.db.QueryRow(`SELECT `+waveColumns+` FROM waves WHERE goal_id = ? AND wave_num = ?`, goalID, waveNum)
	return scanWave(row)
}

// GetActiveWave loads the latest active wave for a goal, or (nil, nil) if none is active.
func (s *Store) GetActiveWave(goalID string) (*Wave, error) {
	row := s.db.QueryRow(`SELECT `+waveColumns+` FROM waves WHERE goal_id = ? AND status = ? ORDER BY wave_num DESC LIMIT 1`, goalID, WaveActive)
	w, err := scanWave(row)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return w, err
}

// ListWaves returns all waves for a goal ordered ascending by wave_num.
func (s *Store) ListWaves(goalID string) ([]*Wave, error) {
	rows, err := s.db.Query(`SELECT `+waveColumns+` FROM waves WHERE goal_id = ? ORDER BY wave_num ASC`, goalID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Wave
	for rows.Next() {
		w, err := scanWave(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// CountWorkWaves counts waves that actually executed work (excluding usage_limited backoff attempts).
func (s *Store) CountWorkWaves(goalID string) (int, error) {
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM waves WHERE goal_id = ? AND status != ?`, goalID, WaveUsageLimited).Scan(&count)
	return count, err
}

// SetWavePID records the OS process ID for a wave.
func (s *Store) SetWavePID(goalID string, waveNum, pid int) error {
	_, err := s.db.Exec(`UPDATE waves SET pid = ? WHERE goal_id = ? AND wave_num = ?`, pid, goalID, waveNum)
	return err
}

// SetWaveConversationID records the Antigravity conversation ID for a wave.
func (s *Store) SetWaveConversationID(goalID string, waveNum int, convID string) error {
	if convID == "" {
		return nil
	}
	_, err := s.db.Exec(`UPDATE waves SET conversation_id = ? WHERE goal_id = ? AND wave_num = ?`, convID, goalID, waveNum)
	return err
}

// UpdateWaveUsage updates token counters, turns, and duration on a wave and recomputes goal totals atomically.
func (s *Store) UpdateWaveUsage(goalID string, waveNum int, usage TokenUsage, numTurns int, durationSec float64) error {
	now := nowUTC()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE waves
		SET input_tokens = ?, output_tokens = ?, thinking_tokens = ?, cache_read_tokens = ?, total_tokens = ?,
			num_turns = CASE WHEN ? > num_turns THEN ? ELSE num_turns END,
			duration_seconds = CASE WHEN ? > duration_seconds THEN ? ELSE duration_seconds END
		WHERE goal_id = ? AND wave_num = ?
	`, usage.InputTokens, usage.OutputTokens, usage.ThinkingTokens, usage.CacheReadTokens, usage.TotalTokens,
		numTurns, numTurns, durationSec, durationSec, goalID, waveNum); err != nil {
		_ = tx.Rollback()
		return err
	}
	if _, err := tx.Exec(`
		UPDATE goals
		SET
			input_tokens = COALESCE((SELECT SUM(input_tokens) FROM waves WHERE goal_id = ?), 0),
			output_tokens = COALESCE((SELECT SUM(output_tokens) FROM waves WHERE goal_id = ?), 0),
			thinking_tokens = COALESCE((SELECT SUM(thinking_tokens) FROM waves WHERE goal_id = ?), 0),
			cache_read_tokens = COALESCE((SELECT SUM(cache_read_tokens) FROM waves WHERE goal_id = ?), 0),
			total_tokens = COALESCE((SELECT SUM(total_tokens) FROM waves WHERE goal_id = ?), 0),
			updated_at = ?
		WHERE id = ?
	`, goalID, goalID, goalID, goalID, goalID, now, goalID); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// FinishWave closes a wave with final status and metadata.
func (s *Store) FinishWave(goalID string, waveNum int, status, handoffReason, termReason, errMsg string, verifyPassed bool, durationSec float64) error {
	now := nowUTC()
	_, err := s.db.Exec(`
		UPDATE waves
		SET status = ?,
			handoff_reason = CASE WHEN ? != '' THEN ? ELSE handoff_reason END,
			termination_reason = CASE WHEN ? != '' THEN ? ELSE termination_reason END,
			error = CASE WHEN ? != '' THEN ? ELSE error END,
			verify_passed = CASE WHEN ? != 0 THEN 1 ELSE verify_passed END,
			duration_seconds = CASE WHEN ? > duration_seconds THEN ? ELSE duration_seconds END,
			ended_at = ?
		WHERE goal_id = ? AND wave_num = ?
	`, status, handoffReason, handoffReason, termReason, termReason, errMsg, errMsg, boolToInt(verifyPassed), durationSec, durationSec, now, goalID, waveNum)
	return err
}

// SetWaveHandoffReason sets the handoff_reason field on a wave.
func (s *Store) SetWaveHandoffReason(goalID string, waveNum int, handoffReason string) error {
	_, err := s.db.Exec(`UPDATE waves SET handoff_reason = ? WHERE goal_id = ? AND wave_num = ?`, handoffReason, goalID, waveNum)
	return err
}

// SetWaveTerminationReason records a non-normal Stop termination reason on a wave.
func (s *Store) SetWaveTerminationReason(goalID string, waveNum int, termReason, errMsg string) error {
	_, err := s.db.Exec(`
		UPDATE waves
		SET termination_reason = ?,
			error = CASE WHEN ? != '' THEN ? ELSE error END
		WHERE goal_id = ? AND wave_num = ?
	`, termReason, errMsg, errMsg, goalID, waveNum)
	return err
}

// IncrementWaveContinuations increments hook_continuations on a wave and returns the new count.
func (s *Store) IncrementWaveContinuations(goalID string, waveNum int) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE waves SET hook_continuations = hook_continuations + 1 WHERE goal_id = ? AND wave_num = ?`, goalID, waveNum); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	var count int
	if err := tx.QueryRow(`SELECT hook_continuations FROM waves WHERE goal_id = ? AND wave_num = ?`, goalID, waveNum).Scan(&count); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return count, nil
}

// RecordToolMask increments observation masking telemetry counters and logs an event.
func (s *Store) RecordToolMask(goalID string, waveNum int, bytesSaved int64, toolName, logPath string) error {
	if bytesSaved < 0 {
		bytesSaved = 0
	}
	now := nowUTC()
	dataJSON, _ := json.Marshal(map[string]any{
		"tool_name":   toolName,
		"bytes_saved": bytesSaved,
		"log_path":    logPath,
	})
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE goals
		SET masked_tool_outputs = masked_tool_outputs + 1,
			masked_bytes_saved = masked_bytes_saved + ?,
			updated_at = ?
		WHERE id = ?
	`, bytesSaved, now, goalID); err != nil {
		_ = tx.Rollback()
		return err
	}
	if _, err := tx.Exec(`
		INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
		VALUES(?, ?, 'tool_masked', ?, ?, ?)
	`, goalID, waveNum, fmt.Sprintf("Masked %s output (%d bytes saved)", toolName, bytesSaved), string(dataJSON), now); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// RecordVerifyPass records a passing verification and marks the goal complete.
func (s *Store) RecordVerifyPass(goalID string, waveNum int, workspaceFP, eventType string) error {
	now := nowUTC()
	if eventType == "" {
		eventType = "verify_pass"
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`
		UPDATE goals
		SET status = ?,
			last_workspace_fp = ?,
			last_verify_status = 'pass',
			last_verify_exit_code = 0,
			last_verify_summary = 'PASS',
			no_progress_streak = 0,
			updated_at = ?,
			completed_at = ?
		WHERE id = ?
	`, StatusComplete, workspaceFP, now, now, goalID); err != nil {
		_ = tx.Rollback()
		return err
	}
	if waveNum > 0 {
		if _, err := tx.Exec(`UPDATE waves SET verify_passed = 1 WHERE goal_id = ? AND wave_num = ?`, goalID, waveNum); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	if _, err := tx.Exec(`
		INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
		VALUES(?, ?, ?, 'Verification passed and all deliverables present', '{}', ?)
	`, goalID, waveNum, eventType, now); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// RecordVerifyFail records a failing verification, optionally incrementing false_done_intercepts and updating no_progress_streak.
func (s *Store) RecordVerifyFail(goalID string, waveNum int, workspaceFP, errorHash, errorTail, summary string, exitCode int, incrementFalseDone bool, updateStreak bool) (int, error) {
	now := nowUTC()
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	var lastHash string
	var streak int
	if err := tx.QueryRow(`SELECT last_error_hash, no_progress_streak FROM goals WHERE id = ?`, goalID).Scan(&lastHash, &streak); err != nil {
		_ = tx.Rollback()
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrNotFound
		}
		return 0, err
	}

	newStreak := streak
	if updateStreak {
		if lastHash != "" && lastHash == errorHash {
			newStreak = streak + 1
		} else {
			newStreak = 1
		}
	}

	falseDoneDelta := 0
	if incrementFalseDone {
		falseDoneDelta = 1
	}

	if _, err := tx.Exec(`
		UPDATE goals
		SET last_workspace_fp = ?,
			last_error_hash = ?,
			last_error_tail = ?,
			last_verify_status = 'fail',
			last_verify_exit_code = ?,
			last_verify_summary = ?,
			no_progress_streak = ?,
			false_done_intercepts = false_done_intercepts + ?,
			updated_at = ?
		WHERE id = ?
	`, workspaceFP, errorHash, errorTail, exitCode, summary, newStreak, falseDoneDelta, now, goalID); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return newStreak, nil
}

// UpdateGoalStatus updates the goal status atomically.
func (s *Store) UpdateGoalStatus(goalID, status string) error {
	now := nowUTC()
	res, err := s.db.Exec(`UPDATE goals SET status = ?, updated_at = ? WHERE id = ?`, status, now, goalID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// AddWallSeconds adds elapsed wall time to a goal.
func (s *Store) AddWallSeconds(goalID string, delta float64) error {
	if delta <= 0 {
		return nil
	}
	_, err := s.db.Exec(`UPDATE goals SET wall_seconds = wall_seconds + ?, updated_at = ? WHERE id = ?`, delta, nowUTC(), goalID)
	return err
}

// IncrementQuotaWaits increments quota_waits and returns the new total.
func (s *Store) IncrementQuotaWaits(goalID string) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE goals SET quota_waits = quota_waits + 1, updated_at = ? WHERE id = ?`, nowUTC(), goalID); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	var count int
	if err := tx.QueryRow(`SELECT quota_waits FROM goals WHERE id = ?`, goalID).Scan(&count); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return count, nil
}

// PauseGoal safely transitions a non-terminal goal to paused.
func (s *Store) PauseGoal(goalID string) (*Goal, error) {
	g, err := s.GetGoal(goalID)
	if err != nil {
		return nil, err
	}
	if g.Status == StatusComplete || g.Status == StatusCanceled {
		return nil, fmt.Errorf("cannot pause goal %s in terminal status %q", goalID, g.Status)
	}
	now := nowUTC()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE goals SET status = ?, updated_at = ? WHERE id = ?`, StatusPaused, now, goalID); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	if _, err := tx.Exec(`
		INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
		VALUES(?, ?, 'goal_paused', 'Goal paused', '{}', ?)
	`, goalID, g.CurrentWave, now); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetGoal(goalID)
}

// CancelGoal safely transitions a non-complete goal to canceled and closes any active waves.
func (s *Store) CancelGoal(goalID string) (*Goal, error) {
	g, err := s.GetGoal(goalID)
	if err != nil {
		return nil, err
	}
	if g.Status == StatusComplete {
		return nil, fmt.Errorf("cannot cancel already completed goal %s", goalID)
	}
	now := nowUTC()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE goals SET status = ?, updated_at = ? WHERE id = ?`, StatusCanceled, now, goalID); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	if _, err := tx.Exec(`
		UPDATE waves
		SET status = ?, handoff_reason = 'canceled', ended_at = ?
		WHERE goal_id = ? AND status = ?
	`, WaveInterrupted, now, goalID, WaveActive); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	if _, err := tx.Exec(`
		INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
		VALUES(?, ?, 'goal_canceled', 'Goal canceled', '{}', ?)
	`, goalID, g.CurrentWave, now); err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetGoal(goalID)
}

// RecoverOrphanedWaves closes any active waves left behind after a crash/SIGKILL as interrupted.
func (s *Store) RecoverOrphanedWaves(goalID string) (int, error) {
	now := nowUTC()
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	rows, err := tx.Query(`SELECT wave_num FROM waves WHERE goal_id = ? AND status = ? ORDER BY wave_num ASC`, goalID, WaveActive)
	if err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	var orphaned []int
	for rows.Next() {
		var wn int
		if err := rows.Scan(&wn); err != nil {
			_ = rows.Close()
			_ = tx.Rollback()
			return 0, err
		}
		orphaned = append(orphaned, wn)
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	if len(orphaned) == 0 {
		_ = tx.Rollback()
		return 0, nil
	}
	if _, err := tx.Exec(`
		UPDATE waves
		SET status = ?, handoff_reason = 'interrupted', ended_at = ?
		WHERE goal_id = ? AND status = ?
	`, WaveInterrupted, now, goalID, WaveActive); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	for _, wn := range orphaned {
		if _, err := tx.Exec(`
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'wave_interrupted', 'Recovered orphaned active wave after crash/SIGKILL', '{}', ?)
		`, goalID, wn, now); err != nil {
			_ = tx.Rollback()
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(orphaned), nil
}

// PrepareResume recovers orphaned waves, resets no_progress_streak to 0 on explicit human resume,
// applies optional runtime overrides, and marks the goal active.
func (s *Store) PrepareResume(goalID string, opts ResumeOverrides) (*Goal, int, error) {
	g, err := s.GetGoal(goalID)
	if err != nil {
		return nil, 0, err
	}
	if g.Status == StatusComplete || g.Status == StatusCanceled {
		return nil, 0, fmt.Errorf("cannot resume goal %s in terminal status %q", goalID, g.Status)
	}
	recovered, err := s.RecoverOrphanedWaves(goalID)
	if err != nil {
		return nil, 0, err
	}

	agyBin := g.AgyBin
	if opts.AgyBin != "" {
		agyBin = opts.AgyBin
	}
	maxWaves := g.MaxWaves
	if opts.MaxWaves > 0 {
		maxWaves = opts.MaxWaves
	}
	quotaBackoffMS := g.QuotaBackoffMS
	if opts.QuotaBackoffMS > 0 {
		quotaBackoffMS = opts.QuotaBackoffMS
	}
	verifyTimeout := g.VerifyTimeoutSec
	if opts.VerifyTimeoutSec > 0 {
		verifyTimeout = opts.VerifyTimeoutSec
	}
	waveTimeout := g.WaveTimeoutSec
	if opts.WaveTimeoutSec > 0 {
		waveTimeout = opts.WaveTimeoutSec
	}
	wallBudget := g.WallBudgetSec
	if opts.WallBudgetSec > 0 {
		wallBudget = opts.WallBudgetSec
	}

	now := nowUTC()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, recovered, err
	}
	if _, err := tx.Exec(`
		UPDATE goals
		SET status = ?,
			no_progress_streak = 0,
			last_error_hash = '',
			quota_waits = 0,
			agy_bin = ?,
			max_waves = ?,
			quota_backoff_ms = ?,
			verify_timeout_sec = ?,
			wave_timeout_sec = ?,
			wall_budget_sec = ?,
			updated_at = ?
		WHERE id = ?
	`, StatusActive, agyBin, maxWaves, quotaBackoffMS, verifyTimeout, waveTimeout, wallBudget, now, goalID); err != nil {
		_ = tx.Rollback()
		return nil, recovered, err
	}
	dataJSON, _ := json.Marshal(map[string]any{
		"previous_status":  g.Status,
		"recovered_waves":  recovered,
		"previous_streak":  g.NoProgressStreak,
	})
	if _, err := tx.Exec(`
		INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
		VALUES(?, ?, 'goal_resumed', ?, ?, ?)
	`, goalID, g.CurrentWave, fmt.Sprintf("Resumed from %s (recovered %d orphaned wave(s), streak reset to 0)", g.Status, recovered), string(dataJSON), now); err != nil {
		_ = tx.Rollback()
		return nil, recovered, err
	}
	if err := tx.Commit(); err != nil {
		return nil, recovered, err
	}
	updated, err := s.GetGoal(goalID)
	return updated, recovered, err
}

// LogEvent appends an audit event to the ledger.
func (s *Store) LogEvent(goalID string, waveNum int, eventType, message string, data any) error {
	dataJSON := "{}"
	if data != nil {
		if b, err := json.Marshal(data); err == nil {
			dataJSON = string(b)
		}
	}
	_, err := s.db.Exec(`
		INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
		VALUES(?, ?, ?, ?, ?, ?)
	`, goalID, waveNum, eventType, message, dataJSON, nowUTC())
	return err
}

// ListEvents returns events for a goal ordered chronologically (or latest N if limit > 0).
func (s *Store) ListEvents(goalID string, limit int) ([]*Event, error) {
	var rows *sql.Rows
	var err error
	if limit > 0 {
		rows, err = s.db.Query(`
			SELECT id, goal_id, wave_num, event_type, message, data_json, created_at
			FROM (
				SELECT id, goal_id, wave_num, event_type, message, data_json, created_at
				FROM events
				WHERE goal_id = ?
				ORDER BY id DESC
				LIMIT ?
			) sub
			ORDER BY id ASC
		`, goalID, limit)
	} else {
		rows, err = s.db.Query(`
			SELECT id, goal_id, wave_num, event_type, message, data_json, created_at
			FROM events
			WHERE goal_id = ?
			ORDER BY id ASC
		`, goalID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*Event
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.ID, &e.GoalID, &e.WaveNum, &e.EventType, &e.Message, &e.DataJSON, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}
