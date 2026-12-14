package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"agy-persist/internal/verify"
	sqlite "modernc.org/sqlite"
)

func init() {
	// Use Linux Open File Description (OFD) locks when available so read-only file opens
	// (such as WAL-aware snapshot preflights in the same process) never strip SQLite's
	// transaction locks on database files.
	_, _ = sqlite.OFDLocking(true)
}

// Goal statuses.
const (
	StatusActive        = "active"
	StatusComplete      = "complete"
	StatusBlocked       = "blocked"
	StatusPaused        = "paused"
	StatusCanceled      = "canceled"
	StatusUsageLimited  = "usage_limited"
	StatusBudgetLimited = "budget_limited"
	StatusFailed        = "failed"
)

// Wave statuses.
const (
	WaveActive        = "active"
	WaveCompleted     = "completed"
	WaveRotated       = "rotated"
	WaveUsageLimited  = "usage_limited"
	WaveBudgetLimited = "budget_limited"
	WaveInterrupted   = "interrupted"
	WaveFailed        = "failed"
)

// Sentinel errors returned by Store operations.
var (
	ErrNotFound             = errors.New("not found")
	ErrStaleGeneration      = errors.New("stale run generation or inactive wave")
	ErrGoalNotActive        = errors.New("goal is not active")
	ErrInvalidPath          = errors.New("unsafe or invalid state path")
	ErrStorageIO            = errors.New("ledger storage I/O error")
	ErrStopInFlight         = errors.New("stop execution is already in-flight")
	ErrStopDeadlineExceeded = errors.New("stop execution deadline exceeded")
	ErrVerifySlotOccupied   = errors.New("verify process slot already occupied")
	ErrWallBudgetExceeded   = errors.New("wall budget exceeded")
)

const latestSchemaVersion = 5

// TokenUsage aggregates model token usage across steps or waves.
type TokenUsage struct {
	InputTokens     int64 `json:"input_tokens"`
	OutputTokens    int64 `json:"output_tokens"`
	ThinkingTokens  int64 `json:"thinking_tokens"`
	CacheReadTokens int64 `json:"cache_read_tokens"`
	TotalTokens     int64 `json:"total_tokens"`
}

// EffectiveTokenCount computes effective tokens for budget enforcement as
// max(reported TotalTokens, InputTokens + OutputTokens + ThinkingTokens),
// preserving reported TotalTokens separately in telemetry.
func EffectiveTokenCount(u TokenUsage) int64 {
	sum := u.InputTokens + u.OutputTokens + u.ThinkingTokens
	if u.TotalTokens > sum {
		return u.TotalTokens
	}
	return sum
}

// CacheHitPct returns the consistent percentage of prompt tokens served from cache:
// 100.0 * cache_read / (input + cache_read).
// Live agy 1.5.30 telemetry reports cache_read_tokens separately from uncached input_tokens.
func CacheHitPct(inputTokens, cacheReadTokens int64) float64 {
	if cacheReadTokens <= 0 {
		return 0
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
	YoloExplicit            bool     `json:"yolo_explicit"`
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
	EffectiveTokens         int64    `json:"effective_tokens"`
	CacheHitPct             float64  `json:"cache_hit_pct"`
	WallSeconds             float64  `json:"wall_seconds"`
	RunToken                string   `json:"-"` // Never expose cryptographic run token in JSON CLI outputs.
	RunGen                  int64    `json:"run_gen"`
	SupervisorPID           int      `json:"supervisor_pid,omitempty"`
	SupervisorPGID          int      `json:"supervisor_pgid,omitempty"`
	SupervisorStartTicks    string   `json:"-"`
	CreatedAt               string   `json:"created_at"`
	UpdatedAt               string   `json:"updated_at"`
	CompletedAt             string   `json:"completed_at,omitempty"`
}

// Wave represents one fresh-context agy execution wave for a goal.
type Wave struct {
	ID                int64   `json:"id"`
	GoalID            string  `json:"goal_id"`
	WaveNum           int     `json:"wave_num"`
	RunGen            int64   `json:"run_gen"`
	ConversationID    string  `json:"conversation_id"`
	PID               int     `json:"pid"`
	ChildPID          int     `json:"child_pid"`
	ChildPGID         int     `json:"child_pgid"`
	ChildStartTicks   string  `json:"-"`
	VerifyPID         int     `json:"verify_pid,omitempty"`
	VerifyPGID        int     `json:"verify_pgid,omitempty"`
	VerifyStartTicks  string  `json:"-"`
	Status            string  `json:"status"`
	HandoffReason     string  `json:"handoff_reason"`
	TerminationReason string  `json:"termination_reason"`
	HookContinuations int     `json:"hook_continuations"`
	HookVerifyPassed  bool    `json:"hook_verify_passed"`
	NumTurns          int     `json:"num_turns"`
	InputTokens       int64   `json:"input_tokens"`
	OutputTokens      int64   `json:"output_tokens"`
	ThinkingTokens    int64   `json:"thinking_tokens"`
	CacheReadTokens   int64   `json:"cache_read_tokens"`
	TotalTokens       int64   `json:"total_tokens"`
	EffectiveTokens   int64   `json:"effective_tokens"`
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
	TokenBudget      int64
	Yolo             *bool // Explicit --yolo / --yolo=false consent override (required for ambiguous legacy yolo=1 rows).
}

// StopReservation describes the outcome of reserving a Stop execution slot before side effects.
type StopReservation struct {
	Reserved        bool
	Pending         bool
	Decision        string
	Reason          string
	OwnerPID        int
	OwnerStartTicks string
	DeadlineAt      string
}

// StopExecutionRecord represents a row in stop_executions for replay polling and owner liveness checks.
type StopExecutionRecord struct {
	Decision         string
	Reason           string
	OwnerPID         int
	OwnerStartTicks  string
	DeadlineAt       string
	VerifyPID        int
	VerifyPGID       int
	VerifyStartTicks string
}

// StopFailParams configures an atomic Stop-hook verification failure update and continuation reservation.
type StopFailParams struct {
	GoalID          string
	WaveNum         int
	RunGen          int64
	ExecutionNum    int
	OwnerPID        int
	OwnerStartTicks string
	WorkspaceFP     string
	ErrorHash       string
	ErrorTail       string
	Summary         string
	ExitCode        int
	Cached          bool
	InSession       bool
	BuildReason     func(streak, contNum int) string
}

// StopFailOutcome describes the atomic decision committed for a Stop-hook verification failure.
type StopFailOutcome struct {
	Deduplicated    bool
	Decision        string // "continue", "blocked", "wave_rotation", "paused", "noop"
	Reason          string
	NewStreak       int
	ContinuationNum int
}

// Store wraps the SQLite WAL ledger.
type Store struct {
	db         *sql.DB
	dbPath     string
	readOnly   bool
	empty      bool
	cleanupDir string
}

func hasDotDotSegment(p string) bool {
	for _, part := range strings.FieldsFunc(p, func(r rune) bool {
		return r == '/' || r == '\\'
	}) {
		if part == ".." {
			return true
		}
	}
	return false
}

// DefaultDBPath returns the resolved absolute default SQLite ledger path, failing closed
// on relative or traversal AGY_PERSIST_DB/XDG_STATE_HOME/HOME or when no trusted home/state env is set.
func DefaultDBPath() (string, error) {
	if env := strings.TrimSpace(os.Getenv("AGY_PERSIST_DB")); env != "" {
		if !filepath.IsAbs(env) {
			return "", fmt.Errorf("%w: AGY_PERSIST_DB must be an absolute path (%q)", ErrInvalidPath, env)
		}
		if hasDotDotSegment(env) {
			return "", fmt.Errorf("%w: AGY_PERSIST_DB must not contain '..' segments (%q)", ErrInvalidPath, env)
		}
		return filepath.Clean(env), nil
	}
	dir, err := ResolveStateDir()
	if err != nil {
		return "", err
	}
	if hasDotDotSegment(dir) {
		return "", fmt.Errorf("%w: state directory must not contain '..' segments (%q)", ErrInvalidPath, dir)
	}
	return filepath.Join(dir, "ledger.db"), nil
}

// ResolveDBPath resolves an explicit path or falls back to DefaultDBPath.
// Rejects any relative disk path or '..' segments (never converts relative paths to absolute via filepath.Abs).
func ResolveDBPath(explicit string) (string, error) {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		if trimmed == ":memory:" || strings.HasPrefix(trimmed, "file::memory:") {
			return trimmed, nil
		}
		if !filepath.IsAbs(trimmed) {
			return "", fmt.Errorf("%w: db path must be absolute (%q)", ErrInvalidPath, trimmed)
		}
		if hasDotDotSegment(trimmed) {
			return "", fmt.Errorf("%w: db path must not contain '..' segments (%q)", ErrInvalidPath, trimmed)
		}
		return filepath.Clean(trimmed), nil
	}
	return DefaultDBPath()
}

// CreateMissingDirs0700 creates only missing directory components with mode 0700,
// NEVER chmodding any already-existing parent directory.
func CreateMissingDirs0700(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	// Collect missing components walking upward until an existing path is reached.
	var toCreate []string
	cur := abs
	for {
		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				// Allow existing symlinked system ancestor (like /var -> /private/var) ONLY if not the final dir itself.
				if cur == abs {
					return fmt.Errorf("%w: directory %s is a symlink", ErrInvalidPath, cur)
				}
				resolved, statErr := os.Stat(cur)
				if statErr != nil || !resolved.IsDir() {
					return fmt.Errorf("%w: ancestor %s is not a directory", ErrInvalidPath, cur)
				}
			} else if !info.IsDir() {
				return fmt.Errorf("%w: %s exists and is not a directory", ErrInvalidPath, cur)
			}
			break
		}
		if !os.IsNotExist(err) {
			return err
		}
		toCreate = append(toCreate, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	for i := len(toCreate) - 1; i >= 0; i-- {
		p := toCreate[i]
		if err := mkdirPrivate0700(p); err != nil {
			if !os.IsExist(err) {
				return err
			}
			continue
		}
	}
	return nil
}

// ValidatePrivateDir verifies dir exists, is NOT a symlink, is a directory, and on Unix is owned
// by euid with safe permissions (0700 if strictPrivate, else not group/world-writable).
func ValidatePrivateDir(dir string, strictPrivate bool) error {
	info, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || isNotDirError(err) {
			return fmt.Errorf("%w: stat dir %s: %w", ErrInvalidPath, dir, err)
		}
		return fmt.Errorf("%w: stat dir %s: %w", ErrStorageIO, dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: directory %s must not be a symlink", ErrInvalidPath, dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", ErrInvalidPath, dir)
	}
	if err := checkDirOwnerAndMode(dir, info, strictPrivate); err != nil {
		return err
	}
	return nil
}

// ValidatePrivateFile verifies path exists, is a regular non-symlink file, and passes strict
// owner and private mode/DACL checks (0600 on Unix; current user + trusted-SID allowlist on Windows).
func ValidatePrivateFile(path, label string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || isNotDirError(err) {
			return fmt.Errorf("%w: stat %s %s: %w", ErrInvalidPath, label, path, err)
		}
		return fmt.Errorf("%w: stat %s %s: %w", ErrStorageIO, label, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %s %s must be a regular non-symlink file", ErrInvalidPath, label, path)
	}
	return checkFileOwnerAndMode(path, label, info)
}

func validateDBSidecars(abs string) error {
	for _, sidecar := range []string{abs + "-wal", abs + "-shm", abs + "-journal"} {
		sinfo, serr := os.Lstat(sidecar)
		if serr != nil {
			if errors.Is(serr, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("%w: stat db sidecar %s: %w", ErrStorageIO, sidecar, serr)
		}
		if sinfo.Mode()&os.ModeSymlink != 0 || !sinfo.Mode().IsRegular() {
			return fmt.Errorf("%w: db sidecar %s must be a regular non-symlink file", ErrInvalidPath, sidecar)
		}
		if err := checkFileOwnerAndMode(sidecar, "db sidecar", sinfo); err != nil {
			return err
		}
	}
	return nil
}

// ValidateDBPath verifies an absolute DB path is owner-owned, non-symlink, regular, and
// strictly private (mode & 0o077 == 0, max 0600 — never group/world-readable because the DB
// contains cryptographic run_token). Enforces strict 0700 on the default state directory while
// keeping custom parent directories un-chmodded (requiring owner-owned non-group/world-writable).
func ValidateDBPath(dbPath string, requireExists bool) (string, error) {
	trimmed := strings.TrimSpace(dbPath)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty db path", ErrInvalidPath)
	}
	if trimmed == ":memory:" || strings.HasPrefix(trimmed, "file::memory:") {
		return "", fmt.Errorf("%w: in-memory db not permitted for disk ledger validation", ErrInvalidPath)
	}
	if !filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("%w: db path must be absolute (%q)", ErrInvalidPath, trimmed)
	}
	if hasDotDotSegment(trimmed) {
		return "", fmt.Errorf("%w: db path must not contain '..' segments (%q)", ErrInvalidPath, trimmed)
	}
	abs := filepath.Clean(trimmed)
	dir := filepath.Dir(abs)
	strictDir := false
	if stateDir, sErr := ResolveStateDir(); sErr == nil && SameWorkspacePath(dir, stateDir) {
		strictDir = true
	}
	if err := ValidatePrivateDir(dir, strictDir); err != nil {
		return "", err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if !requireExists {
				if sideErr := validateDBSidecars(abs); sideErr != nil {
					return "", sideErr
				}
				return abs, nil
			}
			return "", fmt.Errorf("%w: stat db %s: %w", ErrInvalidPath, abs, err)
		}
		if isNotDirError(err) {
			return "", fmt.Errorf("%w: stat db %s: %w", ErrInvalidPath, abs, err)
		}
		return "", fmt.Errorf("%w: stat db %s: %w", ErrStorageIO, abs, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: db file %s must not be a symlink", ErrInvalidPath, abs)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: db file %s is not a regular file", ErrInvalidPath, abs)
	}
	if err := checkFileOwnerAndMode(abs, "db file", info); err != nil {
		return "", err
	}
	if sideErr := validateDBSidecars(abs); sideErr != nil {
		return "", sideErr
	}
	return abs, nil
}

// ValidateDBOutsideWorkingDir verifies that absDB does not reside inside the current process working directory.
func ValidateDBOutsideWorkingDir(absDB string) error {
	wd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("%w: resolve current working directory: %v", ErrInvalidPath, err)
	}
	if PathWithinDir(absDB, wd) {
		return fmt.Errorf("%w: ledger path %q must be outside working directory %q", ErrInvalidPath, absDB, wd)
	}
	return nil
}

func sqliteFileURI(path, rawQuery string) string {
	slashed := filepath.ToSlash(path)
	u := &url.URL{
		Scheme:   "file",
		RawQuery: rawQuery,
	}
	if runtime.GOOS == "windows" && strings.HasPrefix(slashed, "//") {
		rest := strings.TrimPrefix(slashed, "//")
		if idx := strings.IndexByte(rest, '/'); idx > 0 {
			u.Host = rest[:idx]
			u.Path = rest[idx:]
			return u.String()
		}
	}
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	u.Path = slashed
	return u.String()
}

func sqliteReadOnlyDSN(path string) string {
	return sqliteFileURI(path, "mode=ro&immutable=1&_pragma=query_only(1)")
}

func sqliteSnapshotInspectDSN(path string) string {
	return sqliteFileURI(path, "_pragma=busy_timeout(5000)")
}

// Package-internal seams (defaulting to real OS behavior in production) for deterministic
// concurrency and I/O fault injection in preflight regression tests.
var (
	preflightLstat             = os.Lstat
	preflightAfterMainCopyHook func(attempt int, absDB string)
)

const preflightSnapshotMaxAttempts = 5

func lstatRegularDB(absDB string) (os.FileInfo, error) {
	info, err := preflightLstat(absDB)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || isNotDirError(err) {
			return nil, fmt.Errorf("%w: stat db %s: %w", ErrInvalidPath, absDB, err)
		}
		return nil, fmt.Errorf("%w: stat db %s: %w", ErrStorageIO, absDB, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: db file %s must be a regular non-symlink file", ErrInvalidPath, absDB)
	}
	return info, nil
}

func lstatOptionalSidecar(path string) (os.FileInfo, error) {
	info, err := preflightLstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: stat db sidecar %s: %w", ErrStorageIO, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: db sidecar %s must be a regular non-symlink file", ErrInvalidPath, path)
	}
	return info, nil
}

func readDBHeaderNoFollow(srcPath string) ([]byte, error) {
	src, err := openNoFollow(srcPath, os.O_RDONLY, 0)
	if err != nil {
		if isSymlinkError(err) {
			return nil, fmt.Errorf("%w: %s must not be a symlink", ErrInvalidPath, srcPath)
		}
		if errors.Is(err, os.ErrNotExist) || isNotDirError(err) {
			return nil, fmt.Errorf("%w: open db %s: %w", ErrInvalidPath, srcPath, err)
		}
		return nil, fmt.Errorf("%w: open db %s: %w", ErrStorageIO, srcPath, err)
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: stat db %s: %w", ErrStorageIO, srcPath, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrInvalidPath, srcPath)
	}
	hdr, err := io.ReadAll(io.LimitReader(src, 100))
	if err != nil {
		return nil, fmt.Errorf("%w: read db header %s: %w", ErrStorageIO, srcPath, err)
	}
	return hdr, nil
}

func copyRegularNoFollowWithHash(srcPath, dstPath string) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	src, err := openNoFollow(srcPath, os.O_RDONLY, 0)
	if err != nil {
		if isSymlinkError(err) {
			return zero, fmt.Errorf("%w: %s must not be a symlink", ErrInvalidPath, srcPath)
		}
		return zero, err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return zero, err
	}
	if !info.Mode().IsRegular() {
		return zero, fmt.Errorf("%w: %s is not a regular file", ErrInvalidPath, srcPath)
	}
	// Remove any prior disposable snapshot file so OpenPrivateFile creates a fresh private file
	// with creation-time protected DACL (Windows) / 0600 mode (Unix) before copying any bytes.
	_ = os.Remove(dstPath)
	dst, err := OpenPrivateFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
	if err != nil {
		return zero, err
	}
	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(dst, h), src)
	closeErr := dst.Close()
	if copyErr != nil {
		_ = os.Remove(dstPath)
		return zero, copyErr
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return zero, closeErr
	}
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func copyRegularNoFollow(srcPath, dstPath string) error {
	_, err := copyRegularNoFollowWithHash(srcPath, dstPath)
	return err
}

func hashRegularNoFollow(srcPath string) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	src, err := openNoFollow(srcPath, os.O_RDONLY, 0)
	if err != nil {
		if isSymlinkError(err) {
			return zero, fmt.Errorf("%w: %s must not be a symlink", ErrInvalidPath, srcPath)
		}
		return zero, err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return zero, err
	}
	if !info.Mode().IsRegular() {
		return zero, fmt.Errorf("%w: %s is not a regular file", ErrInvalidPath, srcPath)
	}
	h := sha256.New()
	if _, err := io.Copy(h, src); err != nil {
		return zero, err
	}
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func statChanged(a, b os.FileInfo) bool {
	if (a == nil) != (b == nil) {
		return true
	}
	if a == nil {
		return false
	}
	if a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) || a.Mode() != b.Mode() {
		return true
	}
	return statChangedPlatform(a, b)
}

func inspectSQLiteWorkspacesAndMeta(db *sql.DB, absDB, goalID string) (hasGoalsTable bool, schemaVer int, err error) {
	var tbl string
	if err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='goals'`).Scan(&tbl); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			if strings.TrimSpace(goalID) != "" {
				return false, 0, ErrNotFound
			}
			return false, 0, nil
		}
		return false, 0, err
	}
	if strings.TrimSpace(goalID) != "" {
		var cwd string
		err := db.QueryRow(`SELECT cwd FROM goals WHERE id = ?`, goalID).Scan(&cwd)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return true, 0, ErrNotFound
			}
			return true, 0, err
		}
		if strings.TrimSpace(cwd) != "" && PathWithinDir(absDB, cwd) {
			return true, 0, fmt.Errorf("%w: ledger path %q must be outside recorded goal workspace %q", ErrInvalidPath, absDB, cwd)
		}
	} else {
		rows, err := db.Query(`SELECT DISTINCT cwd FROM goals WHERE cwd != ''`)
		if err != nil {
			return true, 0, err
		}
		defer rows.Close()
		for rows.Next() {
			var cwd string
			if err := rows.Scan(&cwd); err != nil {
				return true, 0, err
			}
			if PathWithinDir(absDB, cwd) {
				return true, 0, fmt.Errorf("%w: ledger path %q must be outside recorded goal workspace %q", ErrInvalidPath, absDB, cwd)
			}
		}
		if err := rows.Err(); err != nil {
			return true, 0, err
		}
	}
	var maxVer int
	if err := db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&maxVer); err == nil {
		schemaVer = maxVer
	}
	return true, schemaVer, nil
}

func inspectSQLiteWorkspacesDSN(dsn, absDB, goalID string, setQueryOnly bool) error {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open sqlite read-only: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	if setQueryOnly {
		if _, err := db.Exec("PRAGMA query_only=ON;"); err != nil {
			return fmt.Errorf("set query_only: %w", err)
		}
	}
	_, _, err = inspectSQLiteWorkspacesAndMeta(db, absDB, goalID)
	return err
}

func inspectExistingDBViaTempSnapshot(absDB, goalID string) error {
	tmpDir, err := mkdirTempPrivate("agy-persist-preflight-")
	if err != nil {
		return fmt.Errorf("%w: create preflight temp dir: %w", ErrStorageIO, err)
	}
	defer os.RemoveAll(tmpDir)

	tmpDB := filepath.Join(tmpDir, "ledger.db")
	walSrc := absDB + "-wal"
	journalSrc := absDB + "-journal"
	tmpWAL := tmpDB + "-wal"
	tmpSHM := tmpDB + "-shm"
	tmpJournal := tmpDB + "-journal"

	var lastErr error
	for attempt := 0; attempt < preflightSnapshotMaxAttempts; attempt++ {
		dbBefore, err := lstatRegularDB(absDB)
		if err != nil {
			return err
		}
		walBefore, err := lstatOptionalSidecar(walSrc)
		if err != nil {
			return err
		}
		jBefore, err := lstatOptionalSidecar(journalSrc)
		if err != nil {
			return err
		}

		_ = os.Remove(tmpSHM)
		_ = os.Remove(tmpWAL)
		_ = os.Remove(tmpJournal)

		dbHash, err := copyRegularNoFollowWithHash(absDB, tmpDB)
		if err != nil {
			if errors.Is(err, ErrInvalidPath) {
				return err
			}
			if errors.Is(err, os.ErrNotExist) || isNotDirError(err) {
				return fmt.Errorf("%w: copy db %s: %w", ErrInvalidPath, absDB, err)
			}
			return fmt.Errorf("%w: copy db for preflight: %w", ErrStorageIO, err)
		}

		if preflightAfterMainCopyHook != nil {
			preflightAfterMainCopyHook(attempt, absDB)
		}

		copiedWAL := false
		var walHash [sha256.Size]byte
		if walBefore != nil && walBefore.Size() > 0 {
			walHash, err = copyRegularNoFollowWithHash(walSrc, tmpWAL)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					if attempt+1 < preflightSnapshotMaxAttempts {
						time.Sleep(15 * time.Millisecond)
						continue
					}
					return fmt.Errorf("%w: preflight snapshot unstable (wal %s vanished during copy after %d attempts): %v", ErrStorageIO, walSrc, preflightSnapshotMaxAttempts, err)
				}
				if errors.Is(err, ErrInvalidPath) {
					return err
				}
				return fmt.Errorf("%w: copy wal for preflight: %w", ErrStorageIO, err)
			}
			copiedWAL = true
		}

		copiedJournal := false
		var jHash [sha256.Size]byte
		if jBefore != nil && jBefore.Size() > 0 {
			jHash, err = copyRegularNoFollowWithHash(journalSrc, tmpJournal)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					if attempt+1 < preflightSnapshotMaxAttempts {
						time.Sleep(15 * time.Millisecond)
						continue
					}
					return fmt.Errorf("%w: preflight snapshot unstable (journal %s vanished during copy after %d attempts): %v", ErrStorageIO, journalSrc, preflightSnapshotMaxAttempts, err)
				}
				if errors.Is(err, ErrInvalidPath) {
					return err
				}
				return fmt.Errorf("%w: copy journal for preflight: %w", ErrStorageIO, err)
			}
			copiedJournal = true
		}

		// Verify the source DB and sidecars did NOT change during the copy (both metadata and content).
		// CRITICAL: NEVER inspect a snapshot whose source mutated during copy — even on the final attempt!
		// Failing closed with ErrStorageIO on retry exhaustion prevents a torn pre-checkpoint main DB +
		// post-checkpoint truncated/restarted WAL from omitting an already-committed workspace-resident row.
		dbAfter, err := lstatRegularDB(absDB)
		if err != nil {
			return err
		}
		walAfter, err := lstatOptionalSidecar(walSrc)
		if err != nil {
			return err
		}
		jAfter, err := lstatOptionalSidecar(journalSrc)
		if err != nil {
			return err
		}

		snapshotChanged := statChanged(dbBefore, dbAfter) || statChanged(walBefore, walAfter) || statChanged(jBefore, jAfter)
		if !snapshotChanged {
			// Also verify content digests so same-size in-place updates (e.g., wal_checkpoint(RESTART)
			// within a single coarse filesystem mtime tick) cannot slip past statChanged.
			dbHashAfter, hErr := hashRegularNoFollow(absDB)
			if hErr != nil {
				if errors.Is(hErr, ErrInvalidPath) {
					return hErr
				}
				if errors.Is(hErr, os.ErrNotExist) || isNotDirError(hErr) {
					return fmt.Errorf("%w: verify db digest %s: %w", ErrInvalidPath, absDB, hErr)
				}
				return fmt.Errorf("%w: verify db digest for preflight: %w", ErrStorageIO, hErr)
			}
			if dbHashAfter != dbHash {
				snapshotChanged = true
			}
		}
		if !snapshotChanged && copiedWAL {
			walHashAfter, hErr := hashRegularNoFollow(walSrc)
			if hErr != nil {
				if errors.Is(hErr, os.ErrNotExist) {
					snapshotChanged = true
				} else if errors.Is(hErr, ErrInvalidPath) {
					return hErr
				} else {
					return fmt.Errorf("%w: verify wal digest for preflight: %w", ErrStorageIO, hErr)
				}
			} else if walHashAfter != walHash {
				snapshotChanged = true
			}
		}
		if !snapshotChanged && copiedJournal {
			jHashAfter, hErr := hashRegularNoFollow(journalSrc)
			if hErr != nil {
				if errors.Is(hErr, os.ErrNotExist) {
					snapshotChanged = true
				} else if errors.Is(hErr, ErrInvalidPath) {
					return hErr
				} else {
					return fmt.Errorf("%w: verify journal digest for preflight: %w", ErrStorageIO, hErr)
				}
			} else if jHashAfter != jHash {
				snapshotChanged = true
			}
		}

		if snapshotChanged {
			if attempt+1 < preflightSnapshotMaxAttempts {
				time.Sleep(15 * time.Millisecond)
				continue
			}
			return fmt.Errorf("%w: preflight snapshot unstable (db or sidecar changed concurrently on all %d attempts)", ErrStorageIO, preflightSnapshotMaxAttempts)
		}

		// Inspect the verified-consistent private disposable copy (allowing SQLite to replay copied
		// -wal/-journal inside tmpDir without ever touching the source directory!).
		inspectErr := inspectSQLiteWorkspacesDSN(sqliteSnapshotInspectDSN(tmpDB), absDB, goalID, false)
		if inspectErr == nil || errors.Is(inspectErr, ErrInvalidPath) || errors.Is(inspectErr, ErrNotFound) {
			return inspectErr
		}
		lastErr = inspectErr
		if attempt+1 < preflightSnapshotMaxAttempts {
			// Re-check whether the source changed concurrently (propagating any non-ENOENT stat errors).
			dbNow, e1 := lstatRegularDB(absDB)
			if e1 != nil {
				return e1
			}
			walNow, e2 := lstatOptionalSidecar(walSrc)
			if e2 != nil {
				return e2
			}
			jNow, e3 := lstatOptionalSidecar(journalSrc)
			if e3 != nil {
				return e3
			}
			if statChanged(dbAfter, dbNow) || statChanged(walAfter, walNow) || statChanged(jAfter, jNow) {
				time.Sleep(15 * time.Millisecond)
				continue
			}
		}
		return lastErr
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("%w: preflight snapshot exhausted %d attempts", ErrStorageIO, preflightSnapshotMaxAttempts)
}

// InspectExistingDBWorkspacesReadOnly inspects an already-validated disk ledger with ZERO
// filesystem side effects in the target directory (never creating or mutating -wal, -shm, or
// -journal files and never migrating schema), while remaining fully WAL-aware when uncheckpointed
// WAL frames exist. Rejects the ledger if it resides inside the recorded workspace cwd of goalID
// (or any recorded goal when goalID == "").
func InspectExistingDBWorkspacesReadOnly(absDB, goalID string) error {
	walSrc := absDB + "-wal"
	journalSrc := absDB + "-journal"

	dbBefore, err := lstatRegularDB(absDB)
	if err != nil {
		return err
	}
	walInfo, err := lstatOptionalSidecar(walSrc)
	if err != nil {
		return err
	}
	jInfo, err := lstatOptionalSidecar(journalSrc)
	if err != nil {
		return err
	}

	hasWAL := walInfo != nil && walInfo.Size() > 0
	hasJournal := jInfo != nil && jInfo.Size() > 0
	if !hasWAL && !hasJournal {
		hdrBefore, err := readDBHeaderNoFollow(absDB)
		if err != nil {
			return err
		}
		// No uncheckpointed WAL or hot journal exists: immutable=1 reads the main DB file directly
		// with zero locks and zero -wal/-shm creation in the target directory.
		readErr := inspectSQLiteWorkspacesDSN(sqliteReadOnlyDSN(absDB), absDB, goalID, true)

		// Re-check DB and sidecars AFTER the unlocked immutable read. Every non-ENOENT stat error
		// (including EIO/EACCES) MUST propagate as ErrStorageIO instead of returning success.
		dbAfter, err := lstatRegularDB(absDB)
		if err != nil {
			return err
		}
		postWAL, err := lstatOptionalSidecar(walSrc)
		if err != nil {
			return err
		}
		postJ, err := lstatOptionalSidecar(journalSrc)
		if err != nil {
			return err
		}
		hdrAfter, err := readDBHeaderNoFollow(absDB)
		if err != nil {
			return err
		}

		changed := statChanged(dbBefore, dbAfter) ||
			statChanged(walInfo, postWAL) ||
			statChanged(jInfo, postJ) ||
			!bytes.Equal(hdrBefore, hdrAfter) ||
			(postWAL != nil && postWAL.Size() > 0) ||
			(postJ != nil && postJ.Size() > 0)
		if changed {
			return inspectExistingDBViaTempSnapshot(absDB, goalID)
		}
		return readErr
	}

	// Non-empty -wal or -journal exists: inspect via a private 0700 temp snapshot copy so SQLite
	// replays WAL frames accurately without creating or writing -shm/-wal in the source directory.
	return inspectExistingDBViaTempSnapshot(absDB, goalID)
}

func sqliteDSN(path string, isMem bool) string {
	if isMem {
		return path
	}
	return sqliteFileURI(path, "_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
}

// Open opens or initializes the SQLite WAL ledger at dbPath with strict file permissions.
// Rejects relative disk paths, separates new-file creation (O_CREATE|O_EXCL|O_RDWR|O_NOFOLLOW, 0600)
// from existing-file validation (ValidateDBPath BEFORE sql.Open), and NEVER chmods an existing
// unsafe DB or sidecar into 0600.
func Open(dbPath string) (*Store, error) {
	path, err := ResolveDBPath(dbPath)
	if err != nil {
		return nil, err
	}
	isMem := path == ":memory:" || strings.HasPrefix(path, "file::memory:")
	walPreExisted := true
	shmPreExisted := true
	if !isMem {
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("%w: db path must be absolute (%q)", ErrInvalidPath, path)
		}
		path = filepath.Clean(path)
		dir := filepath.Dir(path)
		strictDir := false
		if stateDir, sErr := ResolveStateDir(); sErr == nil && SameWorkspacePath(dir, stateDir) {
			strictDir = true
		}
		if err := CreateMissingDirs0700(dir); err != nil {
			return nil, fmt.Errorf("create db directory: %w", err)
		}
		if err := ValidatePrivateDir(dir, strictDir); err != nil {
			return nil, fmt.Errorf("validate db directory: %w", err)
		}

		// Separate atomic new-file creation from existing-file validation so we NEVER chmod an existing unsafe DB.
		// OpenPrivateFile applies creation-time protected DACL (Windows) / 0600 (Unix) atomically.
		f, openErr := OpenPrivateFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR)
		if openErr == nil {
			if closeErr := f.Close(); closeErr != nil {
				_ = os.Remove(path)
				return nil, fmt.Errorf("close new db file: %w", closeErr)
			}
			if _, vErr := ValidateDBPath(path, true); vErr != nil {
				_ = os.Remove(path)
				return nil, vErr
			}
		} else if errors.Is(openErr, os.ErrExist) {
			if _, vErr := ValidateDBPath(path, true); vErr != nil {
				return nil, vErr
			}
		} else if isSymlinkError(openErr) {
			return nil, fmt.Errorf("%w: db file %s must not be a symlink", ErrInvalidPath, path)
		} else {
			return nil, fmt.Errorf("create db file: %w", openErr)
		}

		if _, walStatErr := os.Lstat(path + "-wal"); walStatErr == nil {
			walPreExisted = true
		} else if errors.Is(walStatErr, os.ErrNotExist) {
			walPreExisted = false
		} else {
			return nil, fmt.Errorf("%w: stat db sidecar %s: %w", ErrStorageIO, path+"-wal", walStatErr)
		}
		if _, shmStatErr := os.Lstat(path + "-shm"); shmStatErr == nil {
			shmPreExisted = true
		} else if errors.Is(shmStatErr, os.ErrNotExist) {
			shmPreExisted = false
		} else {
			return nil, fmt.Errorf("%w: stat db sidecar %s: %w", ErrStorageIO, path+"-shm", shmStatErr)
		}
	}

	return openSQLite(path, isMem, true, walPreExisted, shmPreExisted)
}

// openReadOnlyViaTempSnapshot copies absDB and any non-empty -wal/-journal sidecars into a
// private 0700 disposable temp directory with full metadata + SHA-256 consistency verification,
// replays WAL frames inside tmpDir without touching absDB's directory, checks workspace confinement,
// migrates only the disposable copy if schema < latestSchemaVersion, and returns a query_only Store
// that removes tmpDir on Close().
func openReadOnlyViaTempSnapshot(absDB, goalID string) (*Store, error) {
	tmpDir, err := mkdirTempPrivate("agy-persist-ro-")
	if err != nil {
		return nil, fmt.Errorf("%w: create read-only snapshot dir: %w", ErrStorageIO, err)
	}
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	tmpDB := filepath.Join(tmpDir, "ledger.db")
	walSrc := absDB + "-wal"
	journalSrc := absDB + "-journal"
	tmpWAL := tmpDB + "-wal"
	tmpSHM := tmpDB + "-shm"
	tmpJournal := tmpDB + "-journal"

	var lastErr error
	for attempt := 0; attempt < preflightSnapshotMaxAttempts; attempt++ {
		dbBefore, err := lstatRegularDB(absDB)
		if err != nil {
			return nil, err
		}
		walBefore, err := lstatOptionalSidecar(walSrc)
		if err != nil {
			return nil, err
		}
		jBefore, err := lstatOptionalSidecar(journalSrc)
		if err != nil {
			return nil, err
		}

		_ = os.Remove(tmpSHM)
		_ = os.Remove(tmpWAL)
		_ = os.Remove(tmpJournal)

		dbHash, err := copyRegularNoFollowWithHash(absDB, tmpDB)
		if err != nil {
			if errors.Is(err, ErrInvalidPath) {
				return nil, err
			}
			if errors.Is(err, os.ErrNotExist) || isNotDirError(err) {
				return nil, fmt.Errorf("%w: copy db %s: %w", ErrInvalidPath, absDB, err)
			}
			return nil, fmt.Errorf("%w: copy db for read-only snapshot: %w", ErrStorageIO, err)
		}

		if preflightAfterMainCopyHook != nil {
			preflightAfterMainCopyHook(attempt, absDB)
		}

		copiedWAL := false
		var walHash [sha256.Size]byte
		if walBefore != nil && walBefore.Size() > 0 {
			walHash, err = copyRegularNoFollowWithHash(walSrc, tmpWAL)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					if attempt+1 < preflightSnapshotMaxAttempts {
						time.Sleep(15 * time.Millisecond)
						continue
					}
					return nil, fmt.Errorf("%w: read-only snapshot unstable (wal %s vanished during copy after %d attempts): %v", ErrStorageIO, walSrc, preflightSnapshotMaxAttempts, err)
				}
				if errors.Is(err, ErrInvalidPath) {
					return nil, err
				}
				return nil, fmt.Errorf("%w: copy wal for read-only snapshot: %w", ErrStorageIO, err)
			}
			copiedWAL = true
		}

		copiedJournal := false
		var jHash [sha256.Size]byte
		if jBefore != nil && jBefore.Size() > 0 {
			jHash, err = copyRegularNoFollowWithHash(journalSrc, tmpJournal)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					if attempt+1 < preflightSnapshotMaxAttempts {
						time.Sleep(15 * time.Millisecond)
						continue
					}
					return nil, fmt.Errorf("%w: read-only snapshot unstable (journal %s vanished during copy after %d attempts): %v", ErrStorageIO, journalSrc, preflightSnapshotMaxAttempts, err)
				}
				if errors.Is(err, ErrInvalidPath) {
					return nil, err
				}
				return nil, fmt.Errorf("%w: copy journal for read-only snapshot: %w", ErrStorageIO, err)
			}
			copiedJournal = true
		}

		dbAfter, err := lstatRegularDB(absDB)
		if err != nil {
			return nil, err
		}
		walAfter, err := lstatOptionalSidecar(walSrc)
		if err != nil {
			return nil, err
		}
		jAfter, err := lstatOptionalSidecar(journalSrc)
		if err != nil {
			return nil, err
		}

		snapshotChanged := statChanged(dbBefore, dbAfter) || statChanged(walBefore, walAfter) || statChanged(jBefore, jAfter)
		if !snapshotChanged {
			dbHashAfter, hErr := hashRegularNoFollow(absDB)
			if hErr != nil {
				if errors.Is(hErr, ErrInvalidPath) {
					return nil, hErr
				}
				if errors.Is(hErr, os.ErrNotExist) || isNotDirError(hErr) {
					return nil, fmt.Errorf("%w: verify db digest %s: %w", ErrInvalidPath, absDB, hErr)
				}
				return nil, fmt.Errorf("%w: verify db digest for read-only snapshot: %w", ErrStorageIO, hErr)
			}
			if dbHashAfter != dbHash {
				snapshotChanged = true
			}
		}
		if !snapshotChanged && copiedWAL {
			walHashAfter, hErr := hashRegularNoFollow(walSrc)
			if hErr != nil {
				if errors.Is(hErr, os.ErrNotExist) {
					snapshotChanged = true
				} else if errors.Is(hErr, ErrInvalidPath) {
					return nil, hErr
				} else {
					return nil, fmt.Errorf("%w: verify wal digest for read-only snapshot: %w", ErrStorageIO, hErr)
				}
			} else if walHashAfter != walHash {
				snapshotChanged = true
			}
		}
		if !snapshotChanged && copiedJournal {
			jHashAfter, hErr := hashRegularNoFollow(journalSrc)
			if hErr != nil {
				if errors.Is(hErr, os.ErrNotExist) {
					snapshotChanged = true
				} else if errors.Is(hErr, ErrInvalidPath) {
					return nil, hErr
				} else {
					return nil, fmt.Errorf("%w: verify journal digest for read-only snapshot: %w", ErrStorageIO, hErr)
				}
			} else if jHashAfter != jHash {
				snapshotChanged = true
			}
		}

		if snapshotChanged {
			if attempt+1 < preflightSnapshotMaxAttempts {
				time.Sleep(15 * time.Millisecond)
				continue
			}
			return nil, fmt.Errorf("%w: read-only snapshot unstable (db or sidecar changed concurrently on all %d attempts)", ErrStorageIO, preflightSnapshotMaxAttempts)
		}

		db, openErr := sql.Open("sqlite", sqliteSnapshotInspectDSN(tmpDB))
		if openErr != nil {
			return nil, fmt.Errorf("open read-only snapshot sqlite: %w", openErr)
		}
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)

		hasGoals, schemaVer, inspectErr := inspectSQLiteWorkspacesAndMeta(db, absDB, goalID)
		if inspectErr != nil {
			_ = db.Close()
			if errors.Is(inspectErr, ErrInvalidPath) || errors.Is(inspectErr, ErrNotFound) {
				return nil, inspectErr
			}
			lastErr = inspectErr
			if attempt+1 < preflightSnapshotMaxAttempts {
				dbNow, e1 := lstatRegularDB(absDB)
				if e1 != nil {
					return nil, e1
				}
				walNow, e2 := lstatOptionalSidecar(walSrc)
				if e2 != nil {
					return nil, e2
				}
				jNow, e3 := lstatOptionalSidecar(journalSrc)
				if e3 != nil {
					return nil, e3
				}
				if statChanged(dbAfter, dbNow) || statChanged(walAfter, walNow) || statChanged(jAfter, jNow) {
					time.Sleep(15 * time.Millisecond)
					continue
				}
			}
			return nil, lastErr
		}
		if !hasGoals {
			_ = db.Close()
			return &Store{dbPath: absDB, readOnly: true, empty: true}, nil
		}
		if schemaVer < latestSchemaVersion {
			tmpStore := &Store{db: db, dbPath: tmpDB}
			if migErr := tmpStore.migrate(); migErr != nil {
				_ = db.Close()
				return nil, fmt.Errorf("migrate disposable read-only snapshot: %w", migErr)
			}
		}
		if _, qErr := db.Exec("PRAGMA query_only=ON;"); qErr != nil {
			_ = db.Close()
			return nil, fmt.Errorf("set query_only on snapshot: %w", qErr)
		}
		keepTmp = true
		return &Store{
			db:         db,
			dbPath:     absDB,
			readOnly:   true,
			cleanupDir: tmpDir,
		}, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("%w: read-only snapshot exhausted %d attempts", ErrStorageIO, preflightSnapshotMaxAttempts)
}

// openExistingReadOnlyValidated opens an already-validated disk ledger strictly read-only with
// ZERO filesystem writes, ZERO schema migrations on disk, and ZERO -wal/-shm creation in absDB's
// directory, while remaining WAL-aware and compatible with 0-byte or legacy-schema ledgers.
func openExistingReadOnlyValidated(absDB, goalID string) (*Store, error) {
	walSrc := absDB + "-wal"
	shmSrc := absDB + "-shm"
	journalSrc := absDB + "-journal"

	dbBefore, err := lstatRegularDB(absDB)
	if err != nil {
		return nil, err
	}
	walInfo, err := lstatOptionalSidecar(walSrc)
	if err != nil {
		return nil, err
	}
	jInfo, err := lstatOptionalSidecar(journalSrc)
	if err != nil {
		return nil, err
	}
	shmInfo, err := lstatOptionalSidecar(shmSrc)
	if err != nil {
		return nil, err
	}

	hasWAL := walInfo != nil && walInfo.Size() > 0
	hasJournal := jInfo != nil && jInfo.Size() > 0
	hasSHM := shmInfo != nil

	// Fast path 1: 0-byte uninitialized ledger file with no active WAL/journal.
	// Never open SQLite read-write or migrate; keep file strictly 0 bytes with zero sidecars!
	if dbBefore.Size() == 0 && !hasWAL && !hasJournal {
		dbAfter, err := lstatRegularDB(absDB)
		if err != nil {
			return nil, err
		}
		postWAL, err := lstatOptionalSidecar(walSrc)
		if err != nil {
			return nil, err
		}
		postJ, err := lstatOptionalSidecar(journalSrc)
		if err != nil {
			return nil, err
		}
		if !statChanged(dbBefore, dbAfter) && !statChanged(walInfo, postWAL) && !statChanged(jInfo, postJ) &&
			(postWAL == nil || postWAL.Size() == 0) && (postJ == nil || postJ.Size() == 0) {
			if strings.TrimSpace(goalID) != "" {
				return nil, ErrNotFound
			}
			return &Store{dbPath: absDB, readOnly: true, empty: true}, nil
		}
		return openReadOnlyViaTempSnapshot(absDB, goalID)
	}

	// Fast path 2: quiescent initialized DB with no uncheckpointed WAL/journal and no active -shm.
	if !hasWAL && !hasJournal && !hasSHM {
		hdrBefore, err := readDBHeaderNoFollow(absDB)
		if err != nil {
			return nil, err
		}
		db, err := sql.Open("sqlite", sqliteReadOnlyDSN(absDB))
		if err != nil {
			return nil, fmt.Errorf("open sqlite read-only: %w", err)
		}
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		if _, err := db.Exec("PRAGMA query_only=ON;"); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("set query_only: %w", err)
		}

		hasGoals, schemaVer, readErr := inspectSQLiteWorkspacesAndMeta(db, absDB, goalID)

		dbAfter, err := lstatRegularDB(absDB)
		if err != nil {
			_ = db.Close()
			return nil, err
		}
		postWAL, err := lstatOptionalSidecar(walSrc)
		if err != nil {
			_ = db.Close()
			return nil, err
		}
		postJ, err := lstatOptionalSidecar(journalSrc)
		if err != nil {
			_ = db.Close()
			return nil, err
		}
		postSHM, err := lstatOptionalSidecar(shmSrc)
		if err != nil {
			_ = db.Close()
			return nil, err
		}
		hdrAfter, err := readDBHeaderNoFollow(absDB)
		if err != nil {
			_ = db.Close()
			return nil, err
		}

		changed := statChanged(dbBefore, dbAfter) ||
			statChanged(walInfo, postWAL) ||
			statChanged(jInfo, postJ) ||
			statChanged(shmInfo, postSHM) ||
			!bytes.Equal(hdrBefore, hdrAfter) ||
			(postWAL != nil && postWAL.Size() > 0) ||
			(postJ != nil && postJ.Size() > 0) ||
			postSHM != nil
		if changed {
			_ = db.Close()
			return openReadOnlyViaTempSnapshot(absDB, goalID)
		}
		if readErr != nil {
			_ = db.Close()
			return nil, readErr
		}
		if !hasGoals {
			_ = db.Close()
			return &Store{dbPath: absDB, readOnly: true, empty: true}, nil
		}
		if schemaVer >= latestSchemaVersion {
			return &Store{db: db, dbPath: absDB, readOnly: true}, nil
		}
		// Legacy schema (< latestSchemaVersion): read via disposable temp snapshot so we NEVER
		// mutate or migrate the source DB on disk during inspection!
		_ = db.Close()
		return openReadOnlyViaTempSnapshot(absDB, goalID)
	}

	return openReadOnlyViaTempSnapshot(absDB, goalID)
}

// OpenExisting opens an already-created SQLite ledger after validating path ownership/permissions,
// verifying it resides outside both the invocation cwd and any recorded goal workspace (strictly
// read-only BEFORE any SQLite write or migration). Never creates directories/files or chmods them.
func OpenExisting(dbPath string) (*Store, error) {
	abs, err := ValidateDBPath(dbPath, true)
	if err != nil {
		return nil, err
	}
	if err := ValidateDBOutsideWorkingDir(abs); err != nil {
		return nil, err
	}
	if err := InspectExistingDBWorkspacesReadOnly(abs, ""); err != nil {
		return nil, err
	}
	return openSQLite(abs, false, false, true, true)
}

// OpenExistingReadOnly opens an already-created SQLite ledger strictly read-only (zero disk writes,
// zero schema migrations, zero -wal/-shm creation) after validating path safety, caller working-dir
// confinement, and recorded goal workspace confinement.
func OpenExistingReadOnly(dbPath, goalID string) (*Store, error) {
	abs, err := ValidateDBPath(dbPath, true)
	if err != nil {
		return nil, err
	}
	if err := ValidateDBOutsideWorkingDir(abs); err != nil {
		return nil, err
	}
	return openExistingReadOnlyValidated(abs, goalID)
}

// OpenExistingForGoal opens an already-created SQLite ledger strictly read-only (zero disk writes,
// zero schema migrations, zero -wal/-shm creation, WAL-aware) after validating strict path safety
// and recorded goal workspace confinement. Unlike OpenExistingReadOnly, it does not reject the
// caller's shell working directory (e.g., running `list`, `status`, `report` from $HOME) while still
// rejecting any ledger inside a recorded goal.Cwd.
func OpenExistingForGoal(dbPath, goalID string) (*Store, error) {
	abs, err := ValidateDBPath(dbPath, true)
	if err != nil {
		return nil, err
	}
	return openExistingReadOnlyValidated(abs, goalID)
}

// OpenExistingForGoalWrite opens an already-created SQLite ledger for writes after validating
// strict path safety and running the WAL-aware read-only workspace preflight against goalID
// (failing with ErrNotFound before any SQLite write/migration on 0-byte or missing-goal DBs).
// Used by in-session hooks that must mutate an authenticated active goal even when invoked from $HOME.
func OpenExistingForGoalWrite(dbPath, goalID string) (*Store, error) {
	abs, err := ValidateDBPath(dbPath, true)
	if err != nil {
		return nil, err
	}
	if err := InspectExistingDBWorkspacesReadOnly(abs, goalID); err != nil {
		return nil, err
	}
	return openSQLite(abs, false, false, true, true)
}

func openSQLite(path string, isMem bool, setWAL bool, walPreExisted, shmPreExisted bool) (*Store, error) {
	db, err := sql.Open("sqlite", sqliteDSN(path, isMem))
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	// CRITICAL ORDER: set busy_timeout BEFORE journal_mode=WAL so concurrent opens never fail fast.
	pragmas := []string{
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
	}
	if setWAL {
		pragmas = append(pragmas, "PRAGMA journal_mode=WAL;")
	}
	pragmas = append(pragmas, "PRAGMA synchronous=NORMAL;")

	for _, p := range pragmas {
		if err := execWithBusyRetry(db, p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %q: %w", p, err)
		}
	}

	s := &Store{db: db, dbPath: path}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate ledger: %w", err)
	}

	if !isMem && setWAL {
		// Only tighten sidecars newly created by SQLite during this open; pre-existing sidecars were
		// already validated (or rejected) by ValidateDBPath before sql.Open.
		if !walPreExisted {
			tightenSidecarMode0600(path + "-wal")
		}
		if !shmPreExisted {
			tightenSidecarMode0600(path + "-shm")
		}
	}

	return s, nil
}

// Close closes the underlying SQLite connection and removes any disposable read-only snapshot dir.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	var err error
	if s.db != nil {
		err = s.db.Close()
		s.db = nil
	}
	if s.cleanupDir != "" {
		_ = os.RemoveAll(s.cleanupDir)
		s.cleanupDir = ""
	}
	return err
}

// DBPath returns the resolved ledger path.
func (s *Store) DBPath() string {
	return s.dbPath
}

// StateDir returns the directory containing the ledger (used for tool-logs).
func (s *Store) StateDir() string {
	if s.dbPath == "" || s.dbPath == ":memory:" || strings.HasPrefix(s.dbPath, "file::memory:") {
		dir, err := ResolveStateDir()
		if err != nil {
			return ""
		}
		return dir
	}
	return filepath.Dir(s.dbPath)
}

// DB exposes the underlying *sql.DB for diagnostics/tests.
func (s *Store) DB() *sql.DB {
	return s.db
}

func isSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "sqlite_busy") ||
		strings.Contains(msg, "sqlite_locked") ||
		strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database table is locked") ||
		strings.Contains(msg, "busy")
}

func sleepRetryBackoffCtx(ctx context.Context, attempt int) error {
	base := time.Duration(25<<attempt) * time.Millisecond
	if base > 400*time.Millisecond {
		base = 400 * time.Millisecond
	}
	var b [1]byte
	_, _ = rand.Read(b[:])
	jitter := time.Duration(b[0]%30) * time.Millisecond
	timer := time.NewTimer(base + jitter)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func execWithBusyRetry(db *sql.DB, query string, args ...any) error {
	const maxAttempts = 6
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		_, err := db.Exec(query, args...)
		if err == nil {
			return nil
		}
		if isSQLiteBusy(err) && attempt+1 < maxAttempts {
			lastErr = err
			_ = sleepRetryBackoffCtx(context.Background(), attempt)
			continue
		}
		return err
	}
	return lastErr
}

// withWriteTx executes fn inside an explicit `BEGIN IMMEDIATE` transaction on a pinned connection
// with bounded whole-transaction retries on SQLITE_BUSY/SQLITE_LOCKED.
func (s *Store) withWriteTx(fn func(ctx context.Context, conn *sql.Conn) error) error {
	return s.withWriteTxCtx(context.Background(), fn)
}

// withWriteTxCtx executes fn inside an explicit `BEGIN IMMEDIATE` transaction honoring ctx
// cancellation and deadlines. When ctx is cancellable or deadline-bounded, SQLite's per-connection
// busy_timeout is dynamically capped to short slices (<=150ms or remaining deadline) so live
// cancellation and pipe shutdown never stall behind 6x5s busy windows.
func (s *Store) withWriteTxCtx(ctx context.Context, fn func(ctx context.Context, conn *sql.Conn) error) error {
	if s.readOnly {
		return errors.New("cannot execute write transaction on read-only store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	bounded := ctx.Done() != nil
	_, hasDeadline := ctx.Deadline()
	maxAttempts := 6
	if bounded {
		maxAttempts = 30
	}
	canRetry := func(attempt int) bool {
		if hasDeadline {
			return ctx.Err() == nil
		}
		return attempt+1 < maxAttempts
	}

	var lastErr error
	for attempt := 0; hasDeadline || attempt < maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		conn, err := s.db.Conn(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if isSQLiteBusy(err) && canRetry(attempt) {
				lastErr = err
				if serr := sleepRetryBackoffCtx(ctx, attempt); serr != nil {
					return serr
				}
				continue
			}
			return err
		}

		busyModified := false
		if bounded {
			sliceMS := 150
			if dl, ok := ctx.Deadline(); ok {
				remMS := int(time.Until(dl).Milliseconds())
				if remMS <= 0 {
					_ = conn.Close()
					return context.DeadlineExceeded
				}
				if remMS < sliceMS {
					sliceMS = remMS
				}
			}
			if sliceMS < 1 {
				sliceMS = 1
			}
			if _, pErr := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA busy_timeout=%d;", sliceMS)); pErr == nil {
				busyModified = true
			}
		}

		cleanupConn := func(rollback bool) {
			if rollback {
				rbCtx, rbCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
				_, _ = conn.ExecContext(rbCtx, "ROLLBACK")
				rbCancel()
			}
			if busyModified {
				rsCtx, rsCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
				_, _ = conn.ExecContext(rsCtx, "PRAGMA busy_timeout=5000;")
				rsCancel()
			}
			_ = conn.Close()
		}

		if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			cleanupConn(false)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if isSQLiteBusy(err) && canRetry(attempt) {
				lastErr = err
				if serr := sleepRetryBackoffCtx(ctx, attempt); serr != nil {
					return serr
				}
				continue
			}
			return err
		}

		txErr := fn(ctx, conn)
		if txErr != nil {
			cleanupConn(true)
			if ctx.Err() != nil && !errors.Is(txErr, ErrStaleGeneration) && !errors.Is(txErr, ErrGoalNotActive) && !errors.Is(txErr, ErrNotFound) && !errors.Is(txErr, ErrWallBudgetExceeded) && !errors.Is(txErr, ErrStopDeadlineExceeded) && !errors.Is(txErr, ErrVerifySlotOccupied) {
				return ctx.Err()
			}
			if isSQLiteBusy(txErr) && canRetry(attempt) {
				lastErr = txErr
				if serr := sleepRetryBackoffCtx(ctx, attempt); serr != nil {
					return serr
				}
				continue
			}
			return txErr
		}

		if _, commitErr := conn.ExecContext(ctx, "COMMIT"); commitErr != nil {
			cleanupConn(true)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if isSQLiteBusy(commitErr) && canRetry(attempt) {
				lastErr = commitErr
				if serr := sleepRetryBackoffCtx(ctx, attempt); serr != nil {
					return serr
				}
				continue
			}
			return commitErr
		}

		cleanupConn(false)
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return lastErr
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
	yolo INTEGER NOT NULL DEFAULT 0,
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
	{
		version: 2,
		name:    "run_auth_fencing_and_stop_dedup",
		sql: `
ALTER TABLE goals ADD COLUMN run_token TEXT NOT NULL DEFAULT '';
ALTER TABLE goals ADD COLUMN run_gen INTEGER NOT NULL DEFAULT 0;
ALTER TABLE goals ADD COLUMN supervisor_pid INTEGER NOT NULL DEFAULT 0;
ALTER TABLE goals ADD COLUMN supervisor_pgid INTEGER NOT NULL DEFAULT 0;
ALTER TABLE goals ADD COLUMN supervisor_start_ticks TEXT NOT NULL DEFAULT '';

ALTER TABLE waves ADD COLUMN run_gen INTEGER NOT NULL DEFAULT 0;
ALTER TABLE waves ADD COLUMN child_pid INTEGER NOT NULL DEFAULT 0;
ALTER TABLE waves ADD COLUMN child_pgid INTEGER NOT NULL DEFAULT 0;
ALTER TABLE waves ADD COLUMN child_start_ticks TEXT NOT NULL DEFAULT '';
ALTER TABLE waves ADD COLUMN hook_verify_passed INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS stop_executions (
	goal_id TEXT NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
	wave_num INTEGER NOT NULL,
	run_gen INTEGER NOT NULL,
	execution_num INTEGER NOT NULL,
	decision TEXT NOT NULL DEFAULT '',
	reason TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	PRIMARY KEY(goal_id, wave_num, run_gen, execution_num)
);
`,
	},
	{
		version: 3,
		name:    "yolo_explicit_verify_pgid_and_effective_tokens",
		sql: `
ALTER TABLE goals ADD COLUMN yolo_explicit INTEGER NOT NULL DEFAULT 0;
ALTER TABLE goals ADD COLUMN effective_tokens INTEGER NOT NULL DEFAULT 0;

ALTER TABLE waves ADD COLUMN verify_pid INTEGER NOT NULL DEFAULT 0;
ALTER TABLE waves ADD COLUMN verify_pgid INTEGER NOT NULL DEFAULT 0;
ALTER TABLE waves ADD COLUMN verify_start_ticks TEXT NOT NULL DEFAULT '';
ALTER TABLE waves ADD COLUMN effective_tokens INTEGER NOT NULL DEFAULT 0;

UPDATE waves SET effective_tokens = CASE
	WHEN total_tokens >= (input_tokens + output_tokens + thinking_tokens) THEN total_tokens
	ELSE (input_tokens + output_tokens + thinking_tokens)
END WHERE effective_tokens = 0;

UPDATE goals SET effective_tokens = COALESCE(
	(SELECT SUM(effective_tokens) FROM waves WHERE waves.goal_id = goals.id),
	CASE
		WHEN total_tokens >= (input_tokens + output_tokens + thinking_tokens) THEN total_tokens
		ELSE (input_tokens + output_tokens + thinking_tokens)
	END
) WHERE effective_tokens = 0;
`,
	},
	{
		version: 4,
		name:    "stop_execution_owner_and_deadline",
		sql: `
ALTER TABLE stop_executions ADD COLUMN owner_pid INTEGER NOT NULL DEFAULT 0;
ALTER TABLE stop_executions ADD COLUMN owner_start_ticks TEXT NOT NULL DEFAULT '';
ALTER TABLE stop_executions ADD COLUMN deadline_at TEXT NOT NULL DEFAULT '';
`,
	},
	{
		version: 5,
		name:    "stop_execution_verify_identity",
		sql: `
ALTER TABLE stop_executions ADD COLUMN verify_pid INTEGER NOT NULL DEFAULT 0;
ALTER TABLE stop_executions ADD COLUMN verify_pgid INTEGER NOT NULL DEFAULT 0;
ALTER TABLE stop_executions ADD COLUMN verify_start_ticks TEXT NOT NULL DEFAULT '';
`,
	},
}

func (s *Store) migrate() error {
	// Fast read-only check: avoid acquiring any write lock when schema is already current.
	var maxVer int
	if err := s.db.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&maxVer); err == nil && maxVer >= latestSchemaVersion {
		return nil
	}

	return s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, `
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
			if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, m.version).Scan(&count); err != nil {
				return err
			}
			if count > 0 {
				continue
			}
			if _, err := conn.ExecContext(ctx, m.sql); err != nil {
				return fmt.Errorf("migration %d (%s): %w", m.version, m.name, err)
			}
			if _, err := conn.ExecContext(ctx, `INSERT INTO schema_migrations(version, name, applied_at) VALUES(?, ?, ?)`,
				m.version, m.name, nowUTC()); err != nil {
				return err
			}
		}
		return nil
	})
}

func nowUTC() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

// GenerateGoalID generates a unique timestamped goal identifier (e.g. g-20261214-100155-5a37216a).
func GenerateGoalID() (string, error) {
	return generateGoalID()
}

func generateGoalID() (string, error) {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate goal id: %w", err)
	}
	return fmt.Sprintf("g-%s-%s", time.Now().UTC().Format("20060102-150405"), hex.EncodeToString(buf[:])), nil
}

func generateRunToken() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate run token: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// CreateGoal inserts a new persistent goal and logs goal_created.
// Rejects goals with neither a verification command nor deliverables, or invalid deliverable paths.
func (s *Store) CreateGoal(p CreateGoalParams) (*Goal, error) {
	if strings.TrimSpace(p.Objective) == "" {
		return nil, errors.New("objective is required")
	}
	if strings.TrimSpace(p.Cwd) == "" {
		return nil, errors.New("cwd is required")
	}
	if err := verify.ValidateDeliverables(p.Deliverables); err != nil {
		return nil, fmt.Errorf("invalid deliverables: %w", err)
	}
	if strings.TrimSpace(p.VerifyCmd) == "" && len(p.Deliverables) == 0 {
		return nil, errors.New("at least one verification gate is required (--verify or --deliverable)")
	}

	normCwd, err := NormalizeWorkspacePath(p.Cwd)
	if err != nil {
		return nil, err
	}

	id := p.ID
	if id == "" {
		var genErr error
		id, genErr = generateGoalID()
		if genErr != nil {
			return nil, genErr
		}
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
	err = s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, `
			INSERT INTO goals (
				id, name, objective, cwd, verify_cmd, deliverables_json,
				model, effort, use_native_goal, yolo, yolo_explicit, agy_bin,
				max_waves, max_continuations_per_wave, max_no_progress,
				verify_timeout_sec, wave_timeout_sec, wall_budget_sec, token_budget,
				mask_bytes, quota_backoff_ms, max_quota_waits,
				status, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`,
			id, p.Name, p.Objective, normCwd, p.VerifyCmd, string(delivJSON),
			model, p.Effort, boolToInt(p.UseNativeGoal), boolToInt(p.Yolo), boolToInt(p.Yolo), agyBin,
			maxWaves, maxCont, maxNoProg,
			verifyTimeout, waveTimeout, wallBudget, p.TokenBudget,
			maskBytes, quotaBackoff, maxQuotaWaits,
			StatusActive, now, now,
		); err != nil {
			return fmt.Errorf("insert goal: %w", err)
		}
		if _, err := conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, 0, 'goal_created', ?, '{}', ?)
		`, id, p.Name, now); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return s.GetGoal(id)
}

// CreateArmedInSessionGoal atomically inserts an active in-session goal and its wave 1 bound to
// conversationID with a fresh cryptographic run_token and run_gen=1.
func (s *Store) CreateArmedInSessionGoal(p CreateGoalParams, conversationID string) (*Goal, *Wave, string, error) {
	if err := ValidateConversationID(conversationID); err != nil {
		return nil, nil, "", err
	}
	if strings.TrimSpace(p.Objective) == "" {
		return nil, nil, "", errors.New("objective is required")
	}
	if strings.TrimSpace(p.Cwd) == "" {
		return nil, nil, "", errors.New("cwd is required")
	}
	if err := verify.ValidateDeliverables(p.Deliverables); err != nil {
		return nil, nil, "", fmt.Errorf("invalid deliverables: %w", err)
	}
	if strings.TrimSpace(p.VerifyCmd) == "" && len(p.Deliverables) == 0 {
		return nil, nil, "", errors.New("at least one verification gate is required (verify or deliverables)")
	}

	normCwd, err := NormalizeWorkspacePath(p.Cwd)
	if err != nil {
		return nil, nil, "", err
	}
	if s.dbPath != "" && s.dbPath != ":memory:" && !strings.HasPrefix(s.dbPath, "file::memory:") {
		if PathWithinDir(s.dbPath, normCwd) {
			return nil, nil, "", fmt.Errorf("%w: ledger path %q must be outside workspace %q", ErrInvalidPath, s.dbPath, normCwd)
		}
	}

	id := p.ID
	if id == "" {
		var genErr error
		id, genErr = generateGoalID()
		if genErr != nil {
			return nil, nil, "", genErr
		}
	}
	token, err := generateRunToken()
	if err != nil {
		return nil, nil, "", err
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
		maxWaves = 1
	}
	maxCont := p.MaxContinuationsPerWave
	if maxCont <= 0 {
		maxCont = 15
	}
	maxNoProg := p.MaxNoProgress
	if maxNoProg <= 0 {
		maxNoProg = 3
	}
	verifyTimeout := p.VerifyTimeoutSec
	if verifyTimeout <= 0 {
		verifyTimeout = 120
	}
	maskBytes := p.MaskBytes
	if maskBytes < 0 {
		maskBytes = 0
	}

	deliverables := p.Deliverables
	if deliverables == nil {
		deliverables = []string{}
	}
	delivJSON, err := json.Marshal(deliverables)
	if err != nil {
		return nil, nil, "", fmt.Errorf("marshal deliverables: %w", err)
	}

	now := nowUTC()
	var waveID int64
	eventData, _ := json.Marshal(map[string]any{
		"mode":            ModeInSession,
		"conversation_id": conversationID,
		"run_gen":         1,
	})
	err = s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, `
			INSERT INTO goals (
				id, name, objective, cwd, verify_cmd, deliverables_json,
				model, effort, use_native_goal, yolo, yolo_explicit, agy_bin,
				max_waves, max_continuations_per_wave, max_no_progress,
				verify_timeout_sec, wave_timeout_sec, wall_budget_sec, token_budget,
				mask_bytes, quota_backoff_ms, max_quota_waits,
				status, current_wave, run_token, run_gen, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, ?, 300000, 0, ?, 1, ?, 1, ?, ?)
		`,
			id, p.Name, p.Objective, normCwd, p.VerifyCmd, string(delivJSON),
			model, p.Effort, 0, 0, 0, agyBin,
			maxWaves, maxCont, maxNoProg,
			verifyTimeout, maskBytes,
			StatusActive, token, now, now,
		); err != nil {
			return fmt.Errorf("insert armed goal: %w", err)
		}
		wRes, err := conn.ExecContext(ctx, `
			INSERT INTO waves (goal_id, wave_num, run_gen, conversation_id, status, started_at)
			VALUES (?, 1, 1, ?, ?, ?)
		`, id, conversationID, WaveActive, now)
		if err != nil {
			return fmt.Errorf("insert armed wave: %w", err)
		}
		waveID, _ = wRes.LastInsertId()
		if _, err := conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, 1, 'goal_armed', ?, ?, ?)
		`, id, fmt.Sprintf("Armed in-session persistent goal for conversation %s", conversationID), string(eventData), now); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return nil, nil, "", err
	}
	g, err := s.GetGoal(id)
	if err != nil {
		return nil, nil, "", err
	}
	w := &Wave{
		ID:             waveID,
		GoalID:         id,
		WaveNum:        1,
		RunGen:         1,
		ConversationID: conversationID,
		Status:         WaveActive,
		StartedAt:      now,
	}
	return g, w, token, nil
}

const goalColumns = `
	id, name, objective, cwd, verify_cmd, deliverables_json,
	model, effort, use_native_goal, yolo, yolo_explicit, agy_bin,
	max_waves, max_continuations_per_wave, max_no_progress,
	verify_timeout_sec, wave_timeout_sec, wall_budget_sec, token_budget,
	mask_bytes, quota_backoff_ms, max_quota_waits,
	status, current_wave, no_progress_streak,
	last_error_hash, last_error_tail, last_workspace_fp,
	last_verify_status, last_verify_exit_code, last_verify_summary,
	false_done_intercepts, masked_tool_outputs, masked_bytes_saved, quota_waits,
	input_tokens, output_tokens, thinking_tokens, cache_read_tokens, total_tokens, effective_tokens,
	wall_seconds, run_token, run_gen, supervisor_pid, supervisor_pgid, supervisor_start_ticks,
	created_at, updated_at, completed_at
`

func scanGoal(scanner interface{ Scan(dest ...any) error }) (*Goal, error) {
	var g Goal
	var delivJSON string
	var useNative, yolo, yoloExplicit int
	err := scanner.Scan(
		&g.ID, &g.Name, &g.Objective, &g.Cwd, &g.VerifyCmd, &delivJSON,
		&g.Model, &g.Effort, &useNative, &yolo, &yoloExplicit, &g.AgyBin,
		&g.MaxWaves, &g.MaxContinuationsPerWave, &g.MaxNoProgress,
		&g.VerifyTimeoutSec, &g.WaveTimeoutSec, &g.WallBudgetSec, &g.TokenBudget,
		&g.MaskBytes, &g.QuotaBackoffMS, &g.MaxQuotaWaits,
		&g.Status, &g.CurrentWave, &g.NoProgressStreak,
		&g.LastErrorHash, &g.LastErrorTail, &g.LastWorkspaceFP,
		&g.LastVerifyStatus, &g.LastVerifyExitCode, &g.LastVerifySummary,
		&g.FalseDoneIntercepts, &g.MaskedToolOutputs, &g.MaskedBytesSaved, &g.QuotaWaits,
		&g.InputTokens, &g.OutputTokens, &g.ThinkingTokens, &g.CacheReadTokens, &g.TotalTokens, &g.EffectiveTokens,
		&g.WallSeconds, &g.RunToken, &g.RunGen, &g.SupervisorPID, &g.SupervisorPGID, &g.SupervisorStartTicks,
		&g.CreatedAt, &g.UpdatedAt, &g.CompletedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	g.UseNativeGoal = useNative != 0
	g.Yolo = yolo != 0
	g.YoloExplicit = yoloExplicit != 0
	if calc := EffectiveTokenCount(TokenUsage{
		InputTokens:    g.InputTokens,
		OutputTokens:   g.OutputTokens,
		ThinkingTokens: g.ThinkingTokens,
		TotalTokens:    g.TotalTokens,
	}); calc > g.EffectiveTokens {
		g.EffectiveTokens = calc
	}
	if strings.TrimSpace(delivJSON) == "" {
		return nil, fmt.Errorf("corrupt deliverables_json for goal %s: empty", g.ID)
	}
	if err := json.Unmarshal([]byte(delivJSON), &g.Deliverables); err != nil {
		return nil, fmt.Errorf("corrupt deliverables_json for goal %s: %w", g.ID, err)
	}
	if g.Deliverables == nil {
		return nil, fmt.Errorf("corrupt deliverables_json for goal %s: null array", g.ID)
	}
	if err := verify.ValidateDeliverables(g.Deliverables); err != nil {
		return nil, fmt.Errorf("invalid deliverables in ledger for goal %s: %w", g.ID, err)
	}
	g.CacheHitPct = CacheHitPct(g.InputTokens, g.CacheReadTokens)
	return &g, nil
}

// GetGoal loads a goal by ID.
func (s *Store) GetGoal(id string) (*Goal, error) {
	if s.empty {
		return nil, ErrNotFound
	}
	row := s.db.QueryRow(`SELECT `+goalColumns+` FROM goals WHERE id = ?`, id)
	return scanGoal(row)
}

// LatestGoal returns the most recently created goal.
func (s *Store) LatestGoal() (*Goal, error) {
	if s.empty {
		return nil, ErrNotFound
	}
	row := s.db.QueryRow(`SELECT ` + goalColumns + ` FROM goals ORDER BY created_at DESC LIMIT 1`)
	return scanGoal(row)
}

// LatestGoalForCwd returns the most recently created goal whose normalized cwd matches cwd.
func (s *Store) LatestGoalForCwd(cwd string) (*Goal, error) {
	if s.empty {
		return nil, ErrNotFound
	}
	normCwd, err := NormalizeWorkspacePath(cwd)
	if err != nil {
		return nil, err
	}
	row := s.db.QueryRow(`SELECT `+goalColumns+` FROM goals WHERE cwd = ? ORDER BY created_at DESC LIMIT 1`, normCwd)
	return scanGoal(row)
}

// ListGoals returns recent goals ordered newest-first.
func (s *Store) ListGoals(limit int) ([]*Goal, error) {
	if s.empty {
		return nil, nil
	}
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

// StartSupervisorRun atomically increments run_gen, generates a fresh 32-byte hex run_token,
// and records supervisor PID/PGID/start_ticks on an active goal.
func (s *Store) StartSupervisorRun(goalID string, pid, pgid int, startTicks string) (int64, string, error) {
	token, err := generateRunToken()
	if err != nil {
		return 0, "", err
	}
	if startTicks == "" && pid > 0 {
		startTicks = ProcessStartTicks(pid)
	}
	var newGen int64
	now := nowUTC()
	err = s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		var status string
		var curGen int64
		var curWave int
		if err := conn.QueryRowContext(ctx, `SELECT status, run_gen, current_wave FROM goals WHERE id = ?`, goalID).Scan(&status, &curGen, &curWave); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if status != StatusActive {
			return fmt.Errorf("%w: goal %s has status %q", ErrGoalNotActive, goalID, status)
		}
		newGen = curGen + 1
		res, err := conn.ExecContext(ctx, `
			UPDATE goals
			SET run_gen = ?,
				run_token = ?,
				supervisor_pid = ?,
				supervisor_pgid = ?,
				supervisor_start_ticks = ?,
				updated_at = ?
			WHERE id = ? AND status = ? AND run_gen = ?
		`, newGen, token, pid, pgid, startTicks, now, goalID, StatusActive, curGen)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return ErrStaleGeneration
		}
		_, err = conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'supervisor_started', ?, ?, ?)
		`, goalID, curWave, fmt.Sprintf("Supervisor run generation %d started (pid=%d pgid=%d)", newGen, pid, pgid),
			fmt.Sprintf(`{"run_gen":%d,"pid":%d,"pgid":%d}`, newGen, pid, pgid), now)
		return err
	})
	if err != nil {
		return 0, "", err
	}
	return newGen, token, nil
}

// ClearSupervisorProcessContext clears recorded supervisor PID/PGID metadata when a run generation
// exits, honoring ctx deadlines and verifying RowsAffected > 0.
func (s *Store) ClearSupervisorProcessContext(ctx context.Context, goalID string, runGen int64) error {
	now := nowUTC()
	return s.withWriteTxCtx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		res, err := conn.ExecContext(txCtx, `
			UPDATE goals
			SET supervisor_pid = 0,
				supervisor_pgid = 0,
				supervisor_start_ticks = '',
				updated_at = ?
			WHERE id = ? AND run_gen = ?
		`, now, goalID, runGen)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}
		return nil
	})
}

// ClearSupervisorProcess clears recorded supervisor PID/PGID metadata when a run generation exits.
func (s *Store) ClearSupervisorProcess(goalID string, runGen int64) error {
	return s.ClearSupervisorProcessContext(context.Background(), goalID, runGen)
}

// StartWave atomically increments current_wave and inserts a new active wave fenced by runGen.
func (s *Store) StartWave(goalID string, runGen int64) (*Wave, error) {
	if runGen <= 0 {
		return nil, fmt.Errorf("%w: run_gen must be positive", ErrStaleGeneration)
	}
	now := nowUTC()
	var waveID int64
	var nextWave int
	err := s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		var status string
		var currentWave int
		var goalGen int64
		if err := conn.QueryRowContext(ctx, `SELECT status, current_wave, run_gen FROM goals WHERE id = ?`, goalID).Scan(&status, &currentWave, &goalGen); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if status != StatusActive {
			return fmt.Errorf("%w: goal %s is %q", ErrGoalNotActive, goalID, status)
		}
		if goalGen != runGen {
			return fmt.Errorf("%w: expected run_gen %d, db has %d", ErrStaleGeneration, runGen, goalGen)
		}
		nextWave = currentWave + 1
		res, err := conn.ExecContext(ctx, `UPDATE goals SET current_wave = ?, updated_at = ? WHERE id = ? AND status = ? AND run_gen = ?`,
			nextWave, now, goalID, StatusActive, runGen)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}
		wRes, err := conn.ExecContext(ctx, `
			INSERT INTO waves (goal_id, wave_num, run_gen, status, started_at)
			VALUES (?, ?, ?, ?, ?)
		`, goalID, nextWave, runGen, WaveActive, now)
		if err != nil {
			return err
		}
		waveID, _ = wRes.LastInsertId()
		_, err = conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'wave_started', ?, ?, ?)
		`, goalID, nextWave, fmt.Sprintf("Wave %d started (gen=%d)", nextWave, runGen), fmt.Sprintf(`{"run_gen":%d}`, runGen), now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &Wave{
		ID:        waveID,
		GoalID:    goalID,
		WaveNum:   nextWave,
		RunGen:    runGen,
		Status:    WaveActive,
		StartedAt: now,
	}, nil
}

const waveColumns = `
	id, goal_id, wave_num, run_gen, conversation_id, pid, child_pid, child_pgid, child_start_ticks,
	verify_pid, verify_pgid, verify_start_ticks,
	status, handoff_reason, termination_reason, hook_continuations, hook_verify_passed, num_turns,
	input_tokens, output_tokens, thinking_tokens, cache_read_tokens, total_tokens, effective_tokens,
	duration_seconds, verify_passed, error, started_at, ended_at
`

func scanWave(scanner interface{ Scan(dest ...any) error }) (*Wave, error) {
	var w Wave
	var verifyPassed, hookVerifyPassed int
	err := scanner.Scan(
		&w.ID, &w.GoalID, &w.WaveNum, &w.RunGen, &w.ConversationID, &w.PID, &w.ChildPID, &w.ChildPGID, &w.ChildStartTicks,
		&w.VerifyPID, &w.VerifyPGID, &w.VerifyStartTicks,
		&w.Status, &w.HandoffReason, &w.TerminationReason, &w.HookContinuations, &hookVerifyPassed, &w.NumTurns,
		&w.InputTokens, &w.OutputTokens, &w.ThinkingTokens, &w.CacheReadTokens, &w.TotalTokens, &w.EffectiveTokens,
		&w.DurationSeconds, &verifyPassed, &w.Error, &w.StartedAt, &w.EndedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	w.VerifyPassed = verifyPassed != 0
	w.HookVerifyPassed = hookVerifyPassed != 0
	if calc := EffectiveTokenCount(TokenUsage{
		InputTokens:    w.InputTokens,
		OutputTokens:   w.OutputTokens,
		ThinkingTokens: w.ThinkingTokens,
		TotalTokens:    w.TotalTokens,
	}); calc > w.EffectiveTokens {
		w.EffectiveTokens = calc
	}
	return &w, nil
}

// GetWave loads a specific wave by goal ID and wave number.
func (s *Store) GetWave(goalID string, waveNum int) (*Wave, error) {
	if s.empty {
		return nil, ErrNotFound
	}
	row := s.db.QueryRow(`SELECT `+waveColumns+` FROM waves WHERE goal_id = ? AND wave_num = ?`, goalID, waveNum)
	return scanWave(row)
}

// GetActiveWave loads the latest active wave for a goal, or (nil, nil) if none is active.
func (s *Store) GetActiveWave(goalID string) (*Wave, error) {
	if s.empty {
		return nil, nil
	}
	row := s.db.QueryRow(`SELECT `+waveColumns+` FROM waves WHERE goal_id = ? AND status = ? ORDER BY wave_num DESC LIMIT 1`, goalID, WaveActive)
	w, err := scanWave(row)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return w, err
}

// ListWaves returns all waves for a goal ordered ascending by wave_num.
func (s *Store) ListWaves(goalID string) ([]*Wave, error) {
	if s.empty {
		return nil, nil
	}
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
	if s.empty {
		return 0, nil
	}
	var count int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM waves WHERE goal_id = ? AND status != ?`, goalID, WaveUsageLimited).Scan(&count)
	return count, err
}

// SetWaveProcessContext records child PID, PGID, and Linux start ticks on an active wave fenced
// by runGen, honoring ctx cancellation and deadlines.
func (s *Store) SetWaveProcessContext(ctx context.Context, goalID string, waveNum int, runGen int64, pid, pgid int, startTicks string) error {
	if startTicks == "" && pid > 0 {
		startTicks = ProcessStartTicks(pid)
	}
	return s.withWriteTxCtx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		res, err := conn.ExecContext(txCtx, `
			UPDATE waves
			SET pid = ?, child_pid = ?, child_pgid = ?, child_start_ticks = ?
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND status = ?
		`, pid, pid, pgid, startTicks, goalID, waveNum, runGen, WaveActive)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}
		return nil
	})
}

// SetWaveProcess records child PID, PGID, and Linux start ticks on an active wave fenced by runGen.
func (s *Store) SetWaveProcess(goalID string, waveNum int, runGen int64, pid, pgid int, startTicks string) error {
	return s.SetWaveProcessContext(context.Background(), goalID, waveNum, runGen, pid, pgid, startTicks)
}

// SetWaveVerifyProcessContext records outer supervisor verify_cmd PID, PGID, and Linux start ticks
// on an active wave so SIGKILL during outer verification is recoverable on resume, honoring ctx
// deadlines. Refuses to overwrite a slot occupied by a different verifier identity.
func (s *Store) SetWaveVerifyProcessContext(ctx context.Context, goalID string, waveNum int, runGen int64, pid, pgid int, startTicks string) error {
	if startTicks == "" && pid > 0 {
		startTicks = ProcessStartTicks(pid)
	}
	return s.withWriteTxCtx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		var curStatus string
		var curGen int64
		var curVPID, curVPGID int
		var curVTicks string
		if err := conn.QueryRowContext(txCtx, `
			SELECT status, run_gen, verify_pid, verify_pgid, verify_start_ticks
			FROM waves WHERE goal_id = ? AND wave_num = ?
		`, goalID, waveNum).Scan(&curStatus, &curGen, &curVPID, &curVPGID, &curVTicks); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrStaleGeneration
			}
			return err
		}
		if curStatus != WaveActive || curGen != runGen {
			return ErrStaleGeneration
		}
		if curVPGID > 0 && (curVPID != pid || curVPGID != pgid || curVTicks != startTicks) {
			return fmt.Errorf("%w: wave %d already tracks verify pid=%d pgid=%d", ErrVerifySlotOccupied, waveNum, curVPID, curVPGID)
		}
		res, err := conn.ExecContext(txCtx, `
			UPDATE waves
			SET verify_pid = ?, verify_pgid = ?, verify_start_ticks = ?
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND status = ?
			  AND (verify_pgid = 0 OR (verify_pid = ? AND verify_pgid = ? AND verify_start_ticks = ?))
		`, pid, pgid, startTicks, goalID, waveNum, runGen, WaveActive, pid, pgid, startTicks)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}
		return nil
	})
}

// SetWaveVerifyProcess records outer verify_cmd PID, PGID, and Linux start ticks on an active wave
// so SIGKILL during outer verification is also cleaned up on resume.
func (s *Store) SetWaveVerifyProcess(goalID string, waveNum int, runGen int64, pid, pgid int, startTicks string) error {
	return s.SetWaveVerifyProcessContext(context.Background(), goalID, waveNum, runGen, pid, pgid, startTicks)
}

// ClearWaveVerifyProcessContext clears outer verify_cmd process metadata ONLY when the exact
// recorded (pid, pgid, startTicks) identity matches, so one verifier can never clear another's slot.
func (s *Store) ClearWaveVerifyProcessContext(ctx context.Context, goalID string, waveNum int, runGen int64, pid, pgid int, startTicks string) error {
	return s.withWriteTxCtx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		res, err := conn.ExecContext(txCtx, `
			UPDATE waves
			SET verify_pid = 0, verify_pgid = 0, verify_start_ticks = ''
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ?
			  AND verify_pid = ? AND verify_pgid = ? AND verify_start_ticks = ?
		`, goalID, waveNum, runGen, pid, pgid, startTicks)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}
		return nil
	})
}

// ClearWaveVerifyProcess clears outer verify_cmd process metadata bound to its exact registered identity.
func (s *Store) ClearWaveVerifyProcess(goalID string, waveNum int, runGen int64, pid, pgid int, startTicks string) error {
	return s.ClearWaveVerifyProcessContext(context.Background(), goalID, waveNum, runGen, pid, pgid, startTicks)
}

// SetStopExecutionVerifyProcessContext binds a Stop-hook verifier process identity strictly to its
// owning (goal_id, wave_num, run_gen, execution_num, owner_pid, owner_start_ticks) row in
// stop_executions so concurrent or sequential executions can never overwrite, clear, or kill one
// another's verifiers or outer supervisor verifiers.
func (s *Store) SetStopExecutionVerifyProcessContext(ctx context.Context, goalID string, waveNum int, runGen int64, executionNum int, ownerPID int, ownerStartTicks string, pid, pgid int, startTicks string) error {
	if waveNum <= 0 || runGen <= 0 || ownerPID <= 0 || pid <= 0 || pgid <= 0 {
		return ErrStaleGeneration
	}
	if startTicks == "" {
		startTicks = ProcessStartTicks(pid)
	}
	return s.withWriteTxCtx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		var goalStatus string
		var goalGen int64
		var curWave int
		if err := conn.QueryRowContext(txCtx, `SELECT status, run_gen, current_wave FROM goals WHERE id = ?`, goalID).Scan(&goalStatus, &goalGen, &curWave); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if goalStatus != StatusActive || goalGen != runGen || curWave != waveNum {
			return ErrStaleGeneration
		}

		var waveStatus string
		var waveGen int64
		if err := conn.QueryRowContext(txCtx, `SELECT status, run_gen FROM waves WHERE goal_id = ? AND wave_num = ?`, goalID, waveNum).Scan(&waveStatus, &waveGen); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrStaleGeneration
			}
			return err
		}
		if waveStatus != WaveActive || waveGen != runGen {
			return ErrStaleGeneration
		}

		var decision, curOwnerTicks, curVTicks string
		var curOwnerPID, curVPID, curVPGID int
		if err := conn.QueryRowContext(txCtx, `
			SELECT decision, owner_pid, owner_start_ticks, verify_pid, verify_pgid, verify_start_ticks
			FROM stop_executions
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
		`, goalID, waveNum, runGen, executionNum).Scan(&decision, &curOwnerPID, &curOwnerTicks, &curVPID, &curVPGID, &curVTicks); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrStaleGeneration
			}
			return err
		}
		if decision != "pending" || curOwnerPID != ownerPID || curOwnerTicks != ownerStartTicks {
			return ErrStaleGeneration
		}
		if curVPGID > 0 && (curVPID != pid || curVPGID != pgid || curVTicks != startTicks) {
			return fmt.Errorf("%w: stop execution %d already tracks verify pid=%d pgid=%d", ErrVerifySlotOccupied, executionNum, curVPID, curVPGID)
		}

		res, err := conn.ExecContext(txCtx, `
			UPDATE stop_executions
			SET verify_pid = ?, verify_pgid = ?, verify_start_ticks = ?
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
			  AND decision = 'pending' AND owner_pid = ? AND owner_start_ticks = ?
			  AND (verify_pgid = 0 OR (verify_pid = ? AND verify_pgid = ? AND verify_start_ticks = ?))
		`, pid, pgid, startTicks, goalID, waveNum, runGen, executionNum, ownerPID, ownerStartTicks, pid, pgid, startTicks)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}
		return nil
	})
}

// ClearStopExecutionVerifyProcessContext clears a Stop-hook verifier process identity ONLY when
// the exact (execution_num, owner_pid, owner_start_ticks, verify_pid, verify_pgid, verify_start_ticks)
// tuple matches, after process group exit (ESRCH) is confirmed.
func (s *Store) ClearStopExecutionVerifyProcessContext(ctx context.Context, goalID string, waveNum int, runGen int64, executionNum int, ownerPID int, ownerStartTicks string, pid, pgid int, startTicks string) error {
	return s.withWriteTxCtx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		res, err := conn.ExecContext(txCtx, `
			UPDATE stop_executions
			SET verify_pid = 0, verify_pgid = 0, verify_start_ticks = ''
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
			  AND owner_pid = ? AND owner_start_ticks = ?
			  AND verify_pid = ? AND verify_pgid = ? AND verify_start_ticks = ?
		`, goalID, waveNum, runGen, executionNum, ownerPID, ownerStartTicks, pid, pgid, startTicks)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}
		return nil
	})
}

// RecordSessionStart atomically records conversation_id (if empty) and appends the session_start
// event inside ONE BEGIN IMMEDIATE transaction fenced by the full active tuple
// (goal_id, current_wave = waveNum, run_gen = runGen, status = 'active') AND an active wave row
// with RowsAffected > 0 on both mutations.
func (s *Store) RecordSessionStart(goalID string, waveNum int, runGen int64, convID, modelName string) error {
	if waveNum <= 0 || runGen <= 0 {
		return ErrStaleGeneration
	}
	now := nowUTC()
	dataJSON, _ := json.Marshal(map[string]any{
		"conversation_id": convID,
		"model_name":      modelName,
		"run_gen":         runGen,
	})
	return s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		gRes, err := conn.ExecContext(ctx, `
			UPDATE goals
			SET updated_at = ?
			WHERE id = ? AND status = ? AND run_gen = ? AND current_wave = ?
		`, now, goalID, StatusActive, runGen, waveNum)
		if err != nil {
			return err
		}
		if n, _ := gRes.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}

		wRes, err := conn.ExecContext(ctx, `
			UPDATE waves
			SET conversation_id = CASE WHEN ? != '' AND conversation_id = '' THEN ? ELSE conversation_id END
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND status = ?
		`, convID, convID, goalID, waveNum, runGen, WaveActive)
		if err != nil {
			return err
		}
		if n, _ := wRes.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}

		_, err = conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'session_start', 'SessionStart hook injected persistent goal context', ?, ?)
		`, goalID, waveNum, string(dataJSON), now)
		return err
	})
}

// SetWaveConversationIDContext records the Antigravity conversation ID for a wave fenced by runGen,
// respecting ctx cancellation and deadlines.
func (s *Store) SetWaveConversationIDContext(ctx context.Context, goalID string, waveNum int, runGen int64, convID string) error {
	if convID == "" {
		return nil
	}
	return s.withWriteTxCtx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		res, err := conn.ExecContext(txCtx, `
			UPDATE waves
			SET conversation_id = CASE WHEN conversation_id = '' THEN ? ELSE conversation_id END
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ?
		`, convID, goalID, waveNum, runGen)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}
		return nil
	})
}

// SetWaveConversationID records the Antigravity conversation ID for a wave fenced by runGen.
func (s *Store) SetWaveConversationID(goalID string, waveNum int, runGen int64, convID string) error {
	return s.SetWaveConversationIDContext(context.Background(), goalID, waveNum, runGen, convID)
}

// UpdateWaveUsageContext updates token counters monotonically (preserving reported total_tokens
// separately from effective_tokens), turns, and duration on a wave and recomputes goal totals
// atomically while honoring ctx cancellation and deadlines.
func (s *Store) UpdateWaveUsageContext(ctx context.Context, goalID string, waveNum int, runGen int64, usage TokenUsage, effectiveTokens int64, numTurns int, durationSec float64) error {
	if calc := EffectiveTokenCount(usage); calc > effectiveTokens {
		effectiveTokens = calc
	}
	now := nowUTC()
	return s.withWriteTxCtx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		res, err := conn.ExecContext(txCtx, `
			UPDATE waves
			SET input_tokens = MAX(input_tokens, ?),
				output_tokens = MAX(output_tokens, ?),
				thinking_tokens = MAX(thinking_tokens, ?),
				cache_read_tokens = MAX(cache_read_tokens, ?),
				total_tokens = MAX(total_tokens, ?),
				effective_tokens = MAX(
					effective_tokens,
					?,
					MAX(total_tokens, ?),
					MAX(input_tokens, ?) + MAX(output_tokens, ?) + MAX(thinking_tokens, ?)
				),
				num_turns = MAX(num_turns, ?),
				duration_seconds = MAX(duration_seconds, ?)
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ?
		`,
			usage.InputTokens,
			usage.OutputTokens,
			usage.ThinkingTokens,
			usage.CacheReadTokens,
			usage.TotalTokens,
			effectiveTokens,
			usage.TotalTokens,
			usage.InputTokens, usage.OutputTokens, usage.ThinkingTokens,
			numTurns,
			durationSec,
			goalID, waveNum, runGen,
		)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}
		_, err = conn.ExecContext(txCtx, `
			UPDATE goals
			SET
				input_tokens = COALESCE((SELECT SUM(input_tokens) FROM waves WHERE goal_id = ?), 0),
				output_tokens = COALESCE((SELECT SUM(output_tokens) FROM waves WHERE goal_id = ?), 0),
				thinking_tokens = COALESCE((SELECT SUM(thinking_tokens) FROM waves WHERE goal_id = ?), 0),
				cache_read_tokens = COALESCE((SELECT SUM(cache_read_tokens) FROM waves WHERE goal_id = ?), 0),
				total_tokens = COALESCE((SELECT SUM(total_tokens) FROM waves WHERE goal_id = ?), 0),
				effective_tokens = COALESCE((SELECT SUM(effective_tokens) FROM waves WHERE goal_id = ?), 0),
				updated_at = ?
			WHERE id = ?
		`, goalID, goalID, goalID, goalID, goalID, goalID, now, goalID)
		return err
	})
}

// UpdateWaveUsage updates token counters (monotonically, never erasing known totals with partial zeros),
// turns, and duration on a wave and recomputes goal totals atomically.
func (s *Store) UpdateWaveUsage(goalID string, waveNum int, runGen int64, usage TokenUsage, numTurns int, durationSec float64) error {
	return s.UpdateWaveUsageContext(context.Background(), goalID, waveNum, runGen, usage, EffectiveTokenCount(usage), numTurns, durationSec)
}

// FinishWave closes a wave with final status and metadata fenced by runGen.
func (s *Store) FinishWave(goalID string, waveNum int, runGen int64, status, handoffReason, termReason, errMsg string, verifyPassed bool, durationSec float64) error {
	now := nowUTC()
	return s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			UPDATE waves
			SET status = ?,
				handoff_reason = CASE WHEN ? != '' THEN ? ELSE handoff_reason END,
				termination_reason = CASE WHEN ? != '' THEN ? ELSE termination_reason END,
				error = CASE WHEN ? != '' THEN ? ELSE error END,
				verify_passed = CASE WHEN ? != 0 THEN 1 ELSE 0 END,
				verify_pid = 0,
				verify_pgid = 0,
				verify_start_ticks = '',
				duration_seconds = CASE WHEN ? > duration_seconds THEN ? ELSE duration_seconds END,
				ended_at = ?
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ?
		`, status, handoffReason, handoffReason, termReason, termReason, errMsg, errMsg, boolToInt(verifyPassed), durationSec, durationSec, now, goalID, waveNum, runGen)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}
		return nil
	})
}

// CommitWaveAndGoalCompleteContext atomically commits wave completed + verify_passed=1 + goal complete
// + completed_at in a single BEGIN IMMEDIATE transaction honoring ctx deadlines. When wallDeadline is
// non-zero, it verifies !now.Before(wallDeadline) IMMEDIATELY AFTER acquiring the SQLite write lock
// (and again before commit), returning ErrWallBudgetExceeded so writer contention can never move a
// success commit past the goal's hard wall-clock budget.
func (s *Store) CommitWaveAndGoalCompleteContext(ctx context.Context, goalID string, waveNum int, runGen int64, workspaceFP, termReason string, durationSec float64, wallDeadline time.Time) error {
	if !wallDeadline.IsZero() && !time.Now().Before(wallDeadline) {
		return ErrWallBudgetExceeded
	}
	return s.withWriteTxCtx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		// Re-check wallDeadline INSIDE BEGIN IMMEDIATE right after acquiring the SQLite writer lock!
		if !wallDeadline.IsZero() && !time.Now().Before(wallDeadline) {
			return ErrWallBudgetExceeded
		}
		now := nowUTC()
		var status string
		var curGen int64
		if err := conn.QueryRowContext(txCtx, `SELECT status, run_gen FROM goals WHERE id = ?`, goalID).Scan(&status, &curGen); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if curGen != runGen {
			return ErrStaleGeneration
		}
		if status != StatusActive {
			return fmt.Errorf("%w: goal %s is %q", ErrGoalNotActive, goalID, status)
		}

		wRes, err := conn.ExecContext(txCtx, `
			UPDATE waves
			SET status = ?,
				handoff_reason = 'verified',
				termination_reason = CASE WHEN ? != '' THEN ? ELSE termination_reason END,
				verify_passed = 1,
				verify_pid = 0,
				verify_pgid = 0,
				verify_start_ticks = '',
				duration_seconds = CASE WHEN ? > duration_seconds THEN ? ELSE duration_seconds END,
				ended_at = ?
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ?
		`, WaveCompleted, termReason, termReason, durationSec, durationSec, now, goalID, waveNum, runGen)
		if err != nil {
			return err
		}
		if n, _ := wRes.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}

		gRes, err := conn.ExecContext(txCtx, `
			UPDATE goals
			SET status = ?,
				last_workspace_fp = ?,
				last_verify_status = 'pass',
				last_verify_exit_code = 0,
				last_verify_summary = 'PASS',
				no_progress_streak = 0,
				updated_at = ?,
				completed_at = ?
			WHERE id = ? AND status = ? AND run_gen = ?
		`, StatusComplete, workspaceFP, now, now, goalID, StatusActive, runGen)
		if err != nil {
			return err
		}
		if n, _ := gRes.RowsAffected(); n == 0 {
			return ErrGoalNotActive
		}

		if _, err := conn.ExecContext(txCtx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'outer_verify_pass', 'Verification passed and all deliverables present', '{}', ?)
		`, goalID, waveNum, now); err != nil {
			return err
		}
		if _, err := conn.ExecContext(txCtx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'goal_complete', ?, '{}', ?)
		`, goalID, waveNum, fmt.Sprintf("Goal verified complete after wave %d", waveNum), now); err != nil {
			return err
		}
		if !wallDeadline.IsZero() && !time.Now().Before(wallDeadline) {
			return ErrWallBudgetExceeded
		}
		return nil
	})
}

// CommitWaveAndGoalComplete atomically commits wave completed + verify_passed=1 + goal complete + completed_at
// in a single BEGIN IMMEDIATE transaction ONLY after fresh outer verification passes and if the goal
// is still active with matching runGen.
func (s *Store) CommitWaveAndGoalComplete(goalID string, waveNum int, runGen int64, workspaceFP, termReason string, durationSec float64) error {
	return s.CommitWaveAndGoalCompleteContext(context.Background(), goalID, waveNum, runGen, workspaceFP, termReason, durationSec, time.Time{})
}

// ReserveStopExecution atomically deduplicates and reserves (goal_id, wave_num, run_gen, execution_num)
// in stop_executions (including execution_num == 0) BEFORE running verify_cmd so duplicate Stop hooks
// never re-execute side effects. Stores owner_pid, owner_start_ticks, and deadline_at so waiting
// duplicates track the full bounded operation and can safely reclaim abandoned pending rows whose
// reserving owner process is confirmed dead (cleaning up ONLY that exact execution's orphaned
// verify PGID bound to its dead owner identity, never touching another execution or waves.verify_*).
func (s *Store) ReserveStopExecution(ctx context.Context, goalID string, waveNum int, runGen int64, executionNum int, ownerPID int, ownerStartTicks string, deadline time.Time) (StopReservation, error) {
	if waveNum <= 0 || runGen <= 0 {
		return StopReservation{}, ErrStaleGeneration
	}
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return StopReservation{}, ErrStopDeadlineExceeded
	}
	if ownerStartTicks == "" && ownerPID > 0 {
		ownerStartTicks = ProcessStartTicks(ownerPID)
	}
	deadlineStr := ""
	if !deadline.IsZero() {
		deadlineStr = deadline.UTC().Format(time.RFC3339Nano)
	}

	var (
		cleanedDeadOwnerPID   int
		cleanedDeadOwnerTicks string
		cleanedVerifyPID      int
		cleanedVerifyPGID     int
		cleanedVerifyTicks    string
		hasCleanedVerify      bool
	)

	for attempt := 0; attempt < 4; attempt++ {
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return StopReservation{}, ErrStopDeadlineExceeded
		}
		now := nowUTC()
		var (
			resv              StopReservation
			needVerifyCleanup bool
			deadOwnerPID      int
			deadOwnerTicks    string
			orphanVerifyPID   int
			orphanVerifyPGID  int
			orphanVerifyTicks string
			reclaimLostRace   bool
		)
		err := s.withWriteTxCtx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
			if !deadline.IsZero() && !time.Now().Before(deadline) {
				return ErrStopDeadlineExceeded
			}
			var goalStatus string
			var goalGen int64
			var curWave int
			if err := conn.QueryRowContext(txCtx, `SELECT status, run_gen, current_wave FROM goals WHERE id = ?`, goalID).Scan(&goalStatus, &goalGen, &curWave); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return ErrNotFound
				}
				return err
			}
			if goalStatus != StatusActive || goalGen != runGen || curWave != waveNum {
				return ErrStaleGeneration
			}

			var waveStatus string
			var waveGen int64
			if err := conn.QueryRowContext(txCtx, `
				SELECT status, run_gen FROM waves WHERE goal_id = ? AND wave_num = ?
			`, goalID, waveNum).Scan(&waveStatus, &waveGen); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return ErrStaleGeneration
				}
				return err
			}
			if waveStatus != WaveActive || waveGen != runGen {
				return ErrStaleGeneration
			}

			var existingDecision, existingReason, existingOwnerTicks, existingDeadline, existingVerifyTicks string
			var existingOwnerPID, existingVerifyPID, existingVerifyPGID int
			err := conn.QueryRowContext(txCtx, `
				SELECT decision, reason, owner_pid, owner_start_ticks, deadline_at, verify_pid, verify_pgid, verify_start_ticks
				FROM stop_executions
				WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
			`, goalID, waveNum, runGen, executionNum).Scan(
				&existingDecision, &existingReason, &existingOwnerPID, &existingOwnerTicks, &existingDeadline,
				&existingVerifyPID, &existingVerifyPGID, &existingVerifyTicks,
			)
			if err == nil {
				if existingDecision != "pending" {
					resv = StopReservation{
						Reserved:        false,
						Decision:        existingDecision,
						Reason:          existingReason,
						OwnerPID:        existingOwnerPID,
						OwnerStartTicks: existingOwnerTicks,
						DeadlineAt:      existingDeadline,
					}
					return nil
				}
				// Existing pending row: reclaim ONLY if the reserving owner process is confirmed dead!
				if !IsProcessConfirmedDead(existingOwnerPID, existingOwnerTicks) {
					resv = StopReservation{
						Pending:         true,
						OwnerPID:        existingOwnerPID,
						OwnerStartTicks: existingOwnerTicks,
						DeadlineAt:      existingDeadline,
					}
					return nil
				}
				// Owner is confirmed dead (abandoned pending row). If THIS exact row still records an
				// uncleaned Stop verify PGID that we haven't already confirmed ESRCH on, terminate & confirm
				// ESRCH outside the write lock FIRST without touching any other execution or waves.verify_*.
				alreadyCleanedSame := hasCleanedVerify &&
					existingOwnerPID == cleanedDeadOwnerPID &&
					existingOwnerTicks == cleanedDeadOwnerTicks &&
					existingVerifyPID == cleanedVerifyPID &&
					existingVerifyPGID == cleanedVerifyPGID &&
					existingVerifyTicks == cleanedVerifyTicks
				if existingVerifyPGID > 1 && !alreadyCleanedSame {
					needVerifyCleanup = true
					deadOwnerPID = existingOwnerPID
					deadOwnerTicks = existingOwnerTicks
					orphanVerifyPID = existingVerifyPID
					orphanVerifyPGID = existingVerifyPGID
					orphanVerifyTicks = existingVerifyTicks
					return nil
				}
				reclaimRes, err := conn.ExecContext(txCtx, `
					UPDATE stop_executions
					SET owner_pid = ?, owner_start_ticks = ?, deadline_at = ?,
					    verify_pid = 0, verify_pgid = 0, verify_start_ticks = '',
					    created_at = ?
					WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
					  AND decision = 'pending'
					  AND owner_pid = ? AND owner_start_ticks = ?
					  AND verify_pid = ? AND verify_pgid = ? AND verify_start_ticks = ?
				`, ownerPID, ownerStartTicks, deadlineStr, now,
					goalID, waveNum, runGen, executionNum,
					existingOwnerPID, existingOwnerTicks,
					existingVerifyPID, existingVerifyPGID, existingVerifyTicks)
				if err != nil {
					return err
				}
				if n, _ := reclaimRes.RowsAffected(); n == 0 {
					reclaimLostRace = true
					return nil
				}
				resv = StopReservation{
					Reserved:        true,
					OwnerPID:        ownerPID,
					OwnerStartTicks: ownerStartTicks,
					DeadlineAt:      deadlineStr,
				}
				return nil
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}

			insRes, err := conn.ExecContext(txCtx, `
				INSERT INTO stop_executions(goal_id, wave_num, run_gen, execution_num, decision, reason, owner_pid, owner_start_ticks, deadline_at, verify_pid, verify_pgid, verify_start_ticks, created_at)
				VALUES(?, ?, ?, ?, 'pending', '', ?, ?, ?, 0, 0, '', ?)
			`, goalID, waveNum, runGen, executionNum, ownerPID, ownerStartTicks, deadlineStr, now)
			if err != nil {
				return err
			}
			if n, _ := insRes.RowsAffected(); n == 0 {
				return ErrStaleGeneration
			}
			resv = StopReservation{
				Reserved:        true,
				OwnerPID:        ownerPID,
				OwnerStartTicks: ownerStartTicks,
				DeadlineAt:      deadlineStr,
			}
			return nil
		})
		if err != nil {
			return StopReservation{}, err
		}
		if reclaimLostRace {
			continue
		}
		if !needVerifyCleanup {
			return resv, nil
		}

		// Clean up ONLY the dead owner's orphaned Stop-hook verify process group for THIS execution before reclaiming.
		if _, termErr := TerminateProcessGroup(orphanVerifyPID, orphanVerifyPGID, orphanVerifyTicks, 800*time.Millisecond); termErr != nil {
			return StopReservation{}, fmt.Errorf("cannot reclaim abandoned stop execution %d while verify group %d is unresolved: %w", executionNum, orphanVerifyPGID, termErr)
		}
		cleanedDeadOwnerPID = deadOwnerPID
		cleanedDeadOwnerTicks = deadOwnerTicks
		cleanedVerifyPID = orphanVerifyPID
		cleanedVerifyPGID = orphanVerifyPGID
		cleanedVerifyTicks = orphanVerifyTicks
		hasCleanedVerify = true
	}
	return StopReservation{}, ErrStopInFlight
}

// ReleasePendingStopExecution removes an uncommitted 'pending' reservation owned by (ownerPID, ownerStartTicks)
// when the reserving hook aborts cleanly before verification or commit without leaving live verifiers behind.
func (s *Store) ReleasePendingStopExecution(ctx context.Context, goalID string, waveNum int, runGen int64, executionNum int, ownerPID int, ownerStartTicks string) error {
	return s.withWriteTxCtx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		_, err := conn.ExecContext(txCtx, `
			DELETE FROM stop_executions
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
			  AND decision = 'pending' AND owner_pid = ? AND owner_start_ticks = ?
			  AND verify_pgid = 0
		`, goalID, waveNum, runGen, executionNum, ownerPID, ownerStartTicks)
		return err
	})
}

// GetStopExecution fetches a stop_executions record (decision, reason, owner identity, deadline, verify identity)
// for replay polling, abandoned-owner detection, and verification tracking.
func (s *Store) GetStopExecution(ctx context.Context, goalID string, waveNum int, runGen int64, executionNum int) (StopExecutionRecord, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var rec StopExecutionRecord
	err := s.db.QueryRowContext(ctx, `
		SELECT decision, reason, owner_pid, owner_start_ticks, deadline_at, verify_pid, verify_pgid, verify_start_ticks
		FROM stop_executions
		WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
	`, goalID, waveNum, runGen, executionNum).Scan(
		&rec.Decision, &rec.Reason, &rec.OwnerPID, &rec.OwnerStartTicks, &rec.DeadlineAt,
		&rec.VerifyPID, &rec.VerifyPGID, &rec.VerifyStartTicks,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return StopExecutionRecord{}, false, nil
	}
	if err != nil {
		return StopExecutionRecord{}, false, err
	}
	return rec, true, nil
}

// RecordHookVerifyPass records a provisional Stop-hook verification pass on the active wave.
// It NEVER marks the goal complete, NEVER sets completed_at, and NEVER sets waves.verify_passed=1.
func (s *Store) RecordHookVerifyPass(goalID string, waveNum int, runGen int64, executionNum int, workspaceFP string) (bool, error) {
	return s.RecordHookVerifyPassOwnedContext(context.Background(), goalID, waveNum, runGen, executionNum, 0, "", workspaceFP, time.Time{})
}

// RecordHookVerifyPassOwned commits a provisional Stop-hook verification pass while verifying
// pending reservation ownership when ownerPID > 0.
func (s *Store) RecordHookVerifyPassOwned(goalID string, waveNum int, runGen int64, executionNum int, ownerPID int, ownerStartTicks string, workspaceFP string) (bool, error) {
	return s.RecordHookVerifyPassOwnedContext(context.Background(), goalID, waveNum, runGen, executionNum, ownerPID, ownerStartTicks, workspaceFP, time.Time{})
}

// RecordHookVerifyPassOwnedContext commits a provisional Stop-hook verification pass honoring ctx
// cancellation/deadlines and enforcing opDeadline BEFORE and INSIDE BEGIN IMMEDIATE so an owner
// can NEVER stall behind background busy retries or commit past its recorded Stop deadline.
func (s *Store) RecordHookVerifyPassOwnedContext(ctx context.Context, goalID string, waveNum int, runGen int64, executionNum int, ownerPID int, ownerStartTicks string, workspaceFP string, opDeadline time.Time) (bool, error) {
	if !opDeadline.IsZero() && !time.Now().Before(opDeadline) {
		return false, ErrStopDeadlineExceeded
	}
	var deduped bool
	err := s.withWriteTxCtx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		if !opDeadline.IsZero() && !time.Now().Before(opDeadline) {
			return ErrStopDeadlineExceeded
		}
		now := nowUTC()
		var goalStatus string
		var goalGen int64
		var curWave int
		if err := conn.QueryRowContext(txCtx, `SELECT status, run_gen, current_wave FROM goals WHERE id = ?`, goalID).Scan(&goalStatus, &goalGen, &curWave); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if goalGen != runGen || goalStatus != StatusActive || curWave != waveNum {
			return ErrStaleGeneration
		}

		var waveStatus string
		var waveGen int64
		if err := conn.QueryRowContext(txCtx, `SELECT status, run_gen FROM waves WHERE goal_id = ? AND wave_num = ?`, goalID, waveNum).Scan(&waveStatus, &waveGen); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrStaleGeneration
			}
			return err
		}
		if waveGen != runGen || waveStatus != WaveActive {
			return ErrStaleGeneration
		}

		var existingDecision string
		qErr := conn.QueryRowContext(txCtx, `
			SELECT decision FROM stop_executions
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
		`, goalID, waveNum, runGen, executionNum).Scan(&existingDecision)
		if qErr == nil {
			if existingDecision != "pending" {
				deduped = true
				return nil
			}
			var sRes sql.Result
			var err error
			if ownerPID > 0 {
				sRes, err = conn.ExecContext(txCtx, `
					UPDATE stop_executions
					SET decision = 'provisional_pass', reason = ''
					WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
					  AND decision = 'pending' AND verify_pgid = 0
					  AND (owner_pid = 0 OR (owner_pid = ? AND owner_start_ticks = ?))
				`, goalID, waveNum, runGen, executionNum, ownerPID, ownerStartTicks)
			} else {
				sRes, err = conn.ExecContext(txCtx, `
					UPDATE stop_executions
					SET decision = 'provisional_pass', reason = ''
					WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
					  AND decision = 'pending' AND verify_pgid = 0
				`, goalID, waveNum, runGen, executionNum)
			}
			if err != nil {
				return err
			}
			if n, _ := sRes.RowsAffected(); n == 0 {
				return ErrStaleGeneration
			}
		} else if errors.Is(qErr, sql.ErrNoRows) {
			sRes, err := conn.ExecContext(txCtx, `
				INSERT INTO stop_executions(goal_id, wave_num, run_gen, execution_num, decision, reason, owner_pid, owner_start_ticks, created_at)
				VALUES(?, ?, ?, ?, 'provisional_pass', '', ?, ?, ?)
			`, goalID, waveNum, runGen, executionNum, ownerPID, ownerStartTicks, now)
			if err != nil {
				return err
			}
			if n, _ := sRes.RowsAffected(); n == 0 {
				return ErrStaleGeneration
			}
		} else {
			return qErr
		}

		wRes, err := conn.ExecContext(txCtx, `
			UPDATE waves
			SET hook_verify_passed = 1,
				termination_reason = 'NO_TOOL_CALL'
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND status = ?
		`, goalID, waveNum, runGen, WaveActive)
		if err != nil {
			return err
		}
		if n, _ := wRes.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}

		gRes, err := conn.ExecContext(txCtx, `
			UPDATE goals
			SET last_workspace_fp = ?,
				last_verify_status = 'provisional_pass',
				last_verify_exit_code = 0,
				last_verify_summary = 'PROVISIONAL_PASS (awaiting outer verify)',
				no_progress_streak = 0,
				updated_at = ?
			WHERE id = ? AND status = ? AND run_gen = ? AND current_wave = ?
		`, workspaceFP, now, goalID, StatusActive, runGen, waveNum)
		if err != nil {
			return err
		}
		if n, _ := gRes.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}

		if _, err := conn.ExecContext(txCtx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'stop_verify_pass', 'Stop hook verification passed (provisional; awaiting outer supervisor verification)', '{}', ?)
		`, goalID, waveNum, now); err != nil {
			return err
		}
		if !opDeadline.IsZero() && !time.Now().Before(opDeadline) {
			return ErrStopDeadlineExceeded
		}
		return nil
	})
	return deduped, err
}

// CommitInSessionStopCompleteOwnedContext atomically commits wave completed + verify_passed=1 +
// goal complete + completed_at inside ONE BEGIN IMMEDIATE transaction for an armed in-session
// persistent goal (mode == "in_session"), enforcing opDeadline and stop_executions ownership.
func (s *Store) CommitInSessionStopCompleteOwnedContext(ctx context.Context, goalID string, waveNum int, runGen int64, executionNum int, ownerPID int, ownerStartTicks string, workspaceFP string, opDeadline time.Time) (bool, error) {
	if !opDeadline.IsZero() && !time.Now().Before(opDeadline) {
		return false, ErrStopDeadlineExceeded
	}
	var deduped bool
	err := s.withWriteTxCtx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		if !opDeadline.IsZero() && !time.Now().Before(opDeadline) {
			return ErrStopDeadlineExceeded
		}
		now := nowUTC()
		var goalStatus string
		var goalGen int64
		var curWave int
		if err := conn.QueryRowContext(txCtx, `SELECT status, run_gen, current_wave FROM goals WHERE id = ?`, goalID).Scan(&goalStatus, &goalGen, &curWave); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if goalGen != runGen || goalStatus != StatusActive || curWave != waveNum {
			return ErrStaleGeneration
		}

		var waveStatus string
		var waveGen int64
		if err := conn.QueryRowContext(txCtx, `SELECT status, run_gen FROM waves WHERE goal_id = ? AND wave_num = ?`, goalID, waveNum).Scan(&waveStatus, &waveGen); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrStaleGeneration
			}
			return err
		}
		if waveGen != runGen || waveStatus != WaveActive {
			return ErrStaleGeneration
		}

		var existingDecision string
		qErr := conn.QueryRowContext(txCtx, `
			SELECT decision FROM stop_executions
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
		`, goalID, waveNum, runGen, executionNum).Scan(&existingDecision)
		if qErr == nil {
			if existingDecision != "pending" {
				deduped = true
				return nil
			}
			var sRes sql.Result
			var err error
			if ownerPID > 0 {
				sRes, err = conn.ExecContext(txCtx, `
					UPDATE stop_executions
					SET decision = 'complete', reason = ''
					WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
					  AND decision = 'pending' AND verify_pgid = 0
					  AND (owner_pid = 0 OR (owner_pid = ? AND owner_start_ticks = ?))
				`, goalID, waveNum, runGen, executionNum, ownerPID, ownerStartTicks)
			} else {
				sRes, err = conn.ExecContext(txCtx, `
					UPDATE stop_executions
					SET decision = 'complete', reason = ''
					WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
					  AND decision = 'pending' AND verify_pgid = 0
				`, goalID, waveNum, runGen, executionNum)
			}
			if err != nil {
				return err
			}
			if n, _ := sRes.RowsAffected(); n == 0 {
				return ErrStaleGeneration
			}
		} else if errors.Is(qErr, sql.ErrNoRows) {
			sRes, err := conn.ExecContext(txCtx, `
				INSERT INTO stop_executions(goal_id, wave_num, run_gen, execution_num, decision, reason, owner_pid, owner_start_ticks, created_at)
				VALUES(?, ?, ?, ?, 'complete', '', ?, ?, ?)
			`, goalID, waveNum, runGen, executionNum, ownerPID, ownerStartTicks, now)
			if err != nil {
				return err
			}
			if n, _ := sRes.RowsAffected(); n == 0 {
				return ErrStaleGeneration
			}
		} else {
			return qErr
		}

		wRes, err := conn.ExecContext(txCtx, `
			UPDATE waves
			SET status = ?,
				handoff_reason = 'verified',
				termination_reason = 'NO_TOOL_CALL',
				hook_verify_passed = 1,
				verify_passed = 1,
				verify_pid = 0,
				verify_pgid = 0,
				verify_start_ticks = '',
				ended_at = ?
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND status = ?
		`, WaveCompleted, now, goalID, waveNum, runGen, WaveActive)
		if err != nil {
			return err
		}
		if n, _ := wRes.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}

		gRes, err := conn.ExecContext(txCtx, `
			UPDATE goals
			SET status = ?,
				last_workspace_fp = ?,
				last_verify_status = 'pass',
				last_verify_exit_code = 0,
				last_verify_summary = 'PASS',
				no_progress_streak = 0,
				updated_at = ?,
				completed_at = ?
			WHERE id = ? AND status = ? AND run_gen = ? AND current_wave = ?
		`, StatusComplete, workspaceFP, now, now, goalID, StatusActive, runGen, waveNum)
		if err != nil {
			return err
		}
		if n, _ := gRes.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}

		if _, err := conn.ExecContext(txCtx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'stop_verify_pass', 'In-session Stop hook verification passed and all deliverables present', '{}', ?)
		`, goalID, waveNum, now); err != nil {
			return err
		}
		if _, err := conn.ExecContext(txCtx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'goal_complete', 'In-session goal verified complete', '{}', ?)
		`, goalID, waveNum, now); err != nil {
			return err
		}
		if !opDeadline.IsZero() && !time.Now().Before(opDeadline) {
			return ErrStopDeadlineExceeded
		}
		return nil
	})
	return deduped, err
}

// ProcessStopFailure atomically deduplicates Stop executionNum (including 0), updates failure state &
// no-progress streak, checks circuit breaker / wave rotation, and reserves a continuation slot in ONE BEGIN IMMEDIATE tx.
func (s *Store) ProcessStopFailure(p StopFailParams) (*StopFailOutcome, error) {
	return s.ProcessStopFailureContext(context.Background(), p, time.Time{})
}

// ProcessStopFailureContext atomically commits a Stop-hook failure decision honoring ctx cancellation/deadlines
// and enforcing opDeadline BEFORE and INSIDE BEGIN IMMEDIATE so an owner can NEVER stall behind background
// busy retries or commit past its recorded Stop deadline.
func (s *Store) ProcessStopFailureContext(ctx context.Context, p StopFailParams, opDeadline time.Time) (*StopFailOutcome, error) {
	if !opDeadline.IsZero() && !time.Now().Before(opDeadline) {
		return nil, ErrStopDeadlineExceeded
	}
	var out StopFailOutcome
	err := s.withWriteTxCtx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		if !opDeadline.IsZero() && !time.Now().Before(opDeadline) {
			return ErrStopDeadlineExceeded
		}
		now := nowUTC()
		var (
			status         string
			goalGen        int64
			curWave        int
			lastHash       string
			streak         int
			maxNoProgress  int
			maxContPerWave int
		)
		if err := conn.QueryRowContext(txCtx, `
			SELECT status, run_gen, current_wave, last_error_hash, no_progress_streak, max_no_progress, max_continuations_per_wave
			FROM goals WHERE id = ?
		`, p.GoalID).Scan(&status, &goalGen, &curWave, &lastHash, &streak, &maxNoProgress, &maxContPerWave); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if goalGen != p.RunGen || status != StatusActive || curWave != p.WaveNum {
			out = StopFailOutcome{Decision: "noop"}
			return ErrStaleGeneration
		}

		var waveStatus string
		var waveGen int64
		var curConts int
		if err := conn.QueryRowContext(txCtx, `
			SELECT status, run_gen, hook_continuations
			FROM waves WHERE goal_id = ? AND wave_num = ?
		`, p.GoalID, p.WaveNum).Scan(&waveStatus, &waveGen, &curConts); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrStaleGeneration
			}
			return err
		}
		if waveGen != p.RunGen || waveStatus != WaveActive {
			out = StopFailOutcome{Decision: "noop"}
			return ErrStaleGeneration
		}

		// Deduplicate repeated Stop hook invocations for the exact same (goal_id, wave_num, run_gen, execution_num),
		// including execution_num == 0.
		hadPending := false
		var prevDecision, prevReason string
		qErr := conn.QueryRowContext(txCtx, `
			SELECT decision, reason FROM stop_executions
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
		`, p.GoalID, p.WaveNum, p.RunGen, p.ExecutionNum).Scan(&prevDecision, &prevReason)
		if qErr == nil {
			if prevDecision != "pending" {
				out = StopFailOutcome{
					Deduplicated:    true,
					Decision:        prevDecision,
					Reason:          prevReason,
					NewStreak:       streak,
					ContinuationNum: curConts,
				}
				return nil
			}
			hadPending = true
		} else if !errors.Is(qErr, sql.ErrNoRows) {
			return qErr
		}

		newStreak := 1
		if lastHash != "" && lastHash == p.ErrorHash {
			newStreak = streak + 1
		}

		gRes, err := conn.ExecContext(txCtx, `
			UPDATE goals
			SET last_workspace_fp = ?,
				last_error_hash = ?,
				last_error_tail = ?,
				last_verify_status = 'fail',
				last_verify_exit_code = ?,
				last_verify_summary = ?,
				no_progress_streak = ?,
				false_done_intercepts = false_done_intercepts + 1,
				updated_at = ?
			WHERE id = ? AND status = ? AND run_gen = ? AND current_wave = ?
		`, p.WorkspaceFP, p.ErrorHash, p.ErrorTail, p.ExitCode, p.Summary, newStreak, now, p.GoalID, StatusActive, p.RunGen, p.WaveNum)
		if err != nil {
			return err
		}
		if n, _ := gRes.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}

		// Decision 1: Circuit breaker trips -> blocked.
		if newStreak >= maxNoProgress {
			bgRes, err := conn.ExecContext(txCtx, `
				UPDATE goals SET status = ?, updated_at = ? WHERE id = ? AND status = ? AND run_gen = ? AND current_wave = ?
			`, StatusBlocked, now, p.GoalID, StatusActive, p.RunGen, p.WaveNum)
			if err != nil {
				return err
			}
			if n, _ := bgRes.RowsAffected(); n == 0 {
				return ErrStaleGeneration
			}
			var bwRes sql.Result
			if p.InSession {
				bwRes, err = conn.ExecContext(txCtx, `
					UPDATE waves SET status = ?, handoff_reason = 'blocked', ended_at = ? WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND status = ?
				`, WaveCompleted, now, p.GoalID, p.WaveNum, p.RunGen, WaveActive)
			} else {
				bwRes, err = conn.ExecContext(txCtx, `
					UPDATE waves SET handoff_reason = 'blocked' WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND status = ?
				`, p.GoalID, p.WaveNum, p.RunGen, WaveActive)
			}
			if err != nil {
				return err
			}
			if n, _ := bwRes.RowsAffected(); n == 0 {
				return ErrStaleGeneration
			}
			dataJSON, _ := json.Marshal(map[string]any{
				"error_hash": p.ErrorHash,
				"streak":     newStreak,
				"cached":     p.Cached,
			})
			if _, err := conn.ExecContext(txCtx, `
				INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
				VALUES(?, ?, 'stop_blocked', ?, ?, ?)
			`, p.GoalID, p.WaveNum, fmt.Sprintf("Circuit breaker tripped: identical failure %d/%d", newStreak, maxNoProgress), string(dataJSON), now); err != nil {
				return err
			}
			out = StopFailOutcome{
				Decision:        "blocked",
				NewStreak:       newStreak,
				ContinuationNum: curConts,
			}
		} else if curConts >= maxContPerWave {
			// Decision 2: Continuation cap reached -> pause in-session goal or hand off for outer wave rotation.
			if p.InSession {
				pgRes, err := conn.ExecContext(txCtx, `
					UPDATE goals SET status = ?, updated_at = ? WHERE id = ? AND status = ? AND run_gen = ? AND current_wave = ?
				`, StatusPaused, now, p.GoalID, StatusActive, p.RunGen, p.WaveNum)
				if err != nil {
					return err
				}
				if n, _ := pgRes.RowsAffected(); n == 0 {
					return ErrStaleGeneration
				}
				pwRes, err := conn.ExecContext(txCtx, `
					UPDATE waves SET status = ?, handoff_reason = 'max_continuations_reached', ended_at = ? WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND status = ?
				`, WaveInterrupted, now, p.GoalID, p.WaveNum, p.RunGen, WaveActive)
				if err != nil {
					return err
				}
				if n, _ := pwRes.RowsAffected(); n == 0 {
					return ErrStaleGeneration
				}
				dataJSON, _ := json.Marshal(map[string]any{
					"continuations": curConts,
					"streak":        newStreak,
					"mode":          ModeInSession,
				})
				if _, err := conn.ExecContext(txCtx, `
					INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
					VALUES(?, ?, 'stop_paused_max_continuations', ?, ?, ?)
				`, p.GoalID, p.WaveNum, fmt.Sprintf("In-session goal paused after reaching %d/%d Stop continuations; disarm and review progress before re-arming", curConts, maxContPerWave), string(dataJSON), now); err != nil {
					return err
				}
				out = StopFailOutcome{
					Decision:        "paused",
					NewStreak:       newStreak,
					ContinuationNum: curConts,
				}
			} else {
				rwRes, err := conn.ExecContext(txCtx, `
					UPDATE waves SET handoff_reason = 'wave_rotation' WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND status = ?
				`, p.GoalID, p.WaveNum, p.RunGen, WaveActive)
				if err != nil {
					return err
				}
				if n, _ := rwRes.RowsAffected(); n == 0 {
					return ErrStaleGeneration
				}
				dataJSON, _ := json.Marshal(map[string]any{
					"continuations": curConts,
					"streak":        newStreak,
				})
				if _, err := conn.ExecContext(txCtx, `
					INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
					VALUES(?, ?, 'stop_wave_rotation', ?, ?, ?)
				`, p.GoalID, p.WaveNum, fmt.Sprintf("Wave %d reached %d/%d hook continuations; requesting outer wave rotation", p.WaveNum, curConts, maxContPerWave), string(dataJSON), now); err != nil {
					return err
				}
				out = StopFailOutcome{
					Decision:        "wave_rotation",
					NewStreak:       newStreak,
					ContinuationNum: curConts,
				}
			}
		} else {
			// Decision 3: Atomically reserve continuation slot inside the same BEGIN IMMEDIATE tx.
			res, err := conn.ExecContext(txCtx, `
				UPDATE waves
				SET hook_continuations = hook_continuations + 1
				WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND status = ? AND hook_continuations < ?
			`, p.GoalID, p.WaveNum, p.RunGen, WaveActive, maxContPerWave)
			if err != nil {
				return err
			}
			n, _ := res.RowsAffected()
			if n == 0 {
				if p.InSession {
					pgRes, err := conn.ExecContext(txCtx, `
						UPDATE goals SET status = ?, updated_at = ? WHERE id = ? AND status = ? AND run_gen = ? AND current_wave = ?
					`, StatusPaused, now, p.GoalID, StatusActive, p.RunGen, p.WaveNum)
					if err != nil {
						return err
					}
					if gn, _ := pgRes.RowsAffected(); gn == 0 {
						return ErrStaleGeneration
					}
					fwRes, err := conn.ExecContext(txCtx, `
						UPDATE waves SET status = ?, handoff_reason = 'max_continuations_reached', ended_at = ? WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND status = ?
					`, WaveInterrupted, now, p.GoalID, p.WaveNum, p.RunGen, WaveActive)
					if err != nil {
						return err
					}
					if fn, _ := fwRes.RowsAffected(); fn == 0 {
						return ErrStaleGeneration
					}
					out = StopFailOutcome{
						Decision:        "paused",
						NewStreak:       newStreak,
						ContinuationNum: curConts,
					}
				} else {
					fwRes, err := conn.ExecContext(txCtx, `
						UPDATE waves SET handoff_reason = 'wave_rotation' WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND status = ?
					`, p.GoalID, p.WaveNum, p.RunGen, WaveActive)
					if err != nil {
						return err
					}
					if fn, _ := fwRes.RowsAffected(); fn == 0 {
						return ErrStaleGeneration
					}
					out = StopFailOutcome{
						Decision:        "wave_rotation",
						NewStreak:       newStreak,
						ContinuationNum: curConts,
					}
				}
			} else {
				nextCont := curConts + 1
				reason := ""
				if p.BuildReason != nil {
					reason = p.BuildReason(newStreak, nextCont)
				}
				dataJSON, _ := json.Marshal(map[string]any{
					"error_hash":    p.ErrorHash,
					"streak":        newStreak,
					"continuations": nextCont,
					"cached":        p.Cached,
				})
				if _, err := conn.ExecContext(txCtx, `
					INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
					VALUES(?, ?, 'stop_continue', ?, ?, ?)
				`, p.GoalID, p.WaveNum, fmt.Sprintf("Intercepted premature stop (continuation %d/%d, streak %d/%d)", nextCont, maxContPerWave, newStreak, maxNoProgress), string(dataJSON), now); err != nil {
					return err
				}
				out = StopFailOutcome{
					Decision:        "continue",
					Reason:          reason,
					NewStreak:       newStreak,
					ContinuationNum: nextCont,
				}
			}
		}

		if hadPending {
			var sRes sql.Result
			var err error
			if p.OwnerPID > 0 {
				sRes, err = conn.ExecContext(txCtx, `
					UPDATE stop_executions
					SET decision = ?, reason = ?
					WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
					  AND decision = 'pending' AND verify_pgid = 0
					  AND (owner_pid = 0 OR (owner_pid = ? AND owner_start_ticks = ?))
				`, out.Decision, out.Reason, p.GoalID, p.WaveNum, p.RunGen, p.ExecutionNum, p.OwnerPID, p.OwnerStartTicks)
			} else {
				sRes, err = conn.ExecContext(txCtx, `
					UPDATE stop_executions
					SET decision = ?, reason = ?
					WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
					  AND decision = 'pending' AND verify_pgid = 0
				`, out.Decision, out.Reason, p.GoalID, p.WaveNum, p.RunGen, p.ExecutionNum)
			}
			if err != nil {
				return err
			}
			if n, _ := sRes.RowsAffected(); n == 0 {
				return ErrStaleGeneration
			}
		} else {
			sRes, err := conn.ExecContext(txCtx, `
				INSERT INTO stop_executions(goal_id, wave_num, run_gen, execution_num, decision, reason, owner_pid, owner_start_ticks, created_at)
				VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, p.GoalID, p.WaveNum, p.RunGen, p.ExecutionNum, out.Decision, out.Reason, p.OwnerPID, p.OwnerStartTicks, now)
			if err != nil {
				return err
			}
			if n, _ := sRes.RowsAffected(); n == 0 {
				return ErrStaleGeneration
			}
		}
		if !opDeadline.IsZero() && !time.Now().Before(opDeadline) {
			return ErrStopDeadlineExceeded
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// CancelGoalFromHook atomically transitions an active goal to canceled when Stop receives USER_CANCELED,
// fenced by the full active tuple (goal_id, current_wave = waveNum, run_gen = runGen, status = 'active')
// AND active wave row.
func (s *Store) CancelGoalFromHook(goalID string, waveNum int, runGen int64, errMsg string, execNum int) (bool, error) {
	if waveNum <= 0 || runGen <= 0 {
		return false, ErrStaleGeneration
	}
	now := nowUTC()
	var transitioned bool
	err := s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		var waveStatus string
		var waveGen int64
		if err := conn.QueryRowContext(ctx, `SELECT status, run_gen FROM waves WHERE goal_id = ? AND wave_num = ?`, goalID, waveNum).Scan(&waveStatus, &waveGen); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrStaleGeneration
			}
			return err
		}
		if waveStatus != WaveActive || waveGen != runGen {
			return ErrStaleGeneration
		}

		res, err := conn.ExecContext(ctx, `
			UPDATE goals
			SET status = ?, updated_at = ?
			WHERE id = ? AND status = ? AND run_gen = ? AND current_wave = ?
		`, StatusCanceled, now, goalID, StatusActive, runGen, waveNum)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}

		wRes, err := conn.ExecContext(ctx, `
			UPDATE waves
			SET termination_reason = 'USER_CANCELED',
				handoff_reason = 'user_canceled',
				error = CASE WHEN ? != '' THEN ? ELSE error END
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND status = ?
		`, errMsg, errMsg, goalID, waveNum, runGen, WaveActive)
		if err != nil {
			return err
		}
		if n, _ := wRes.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}

		transitioned = true
		dataJSON, _ := json.Marshal(map[string]any{
			"termination_reason": "USER_CANCELED",
			"error":              errMsg,
			"execution_num":      execNum,
		})
		_, err = conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'goal_canceled', 'Stop hook received USER_CANCELED; transitioned goal to canceled', ?, ?)
		`, goalID, waveNum, string(dataJSON), now)
		return err
	})
	return transitioned, err
}

// CancelInSessionGoalFromHook atomically transitions an active in-session goal to canceled and
// marks its active wave interrupted when Stop receives USER_CANCELED.
func (s *Store) CancelInSessionGoalFromHook(goalID string, waveNum int, runGen int64, errMsg string, execNum int) (bool, error) {
	if waveNum <= 0 || runGen <= 0 {
		return false, ErrStaleGeneration
	}
	now := nowUTC()
	var transitioned bool
	err := s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		var waveStatus string
		var waveGen int64
		if err := conn.QueryRowContext(ctx, `SELECT status, run_gen FROM waves WHERE goal_id = ? AND wave_num = ?`, goalID, waveNum).Scan(&waveStatus, &waveGen); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrStaleGeneration
			}
			return err
		}
		if waveStatus != WaveActive || waveGen != runGen {
			return ErrStaleGeneration
		}

		res, err := conn.ExecContext(ctx, `
			UPDATE goals
			SET status = ?, updated_at = ?
			WHERE id = ? AND status = ? AND run_gen = ? AND current_wave = ?
		`, StatusCanceled, now, goalID, StatusActive, runGen, waveNum)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}

		wRes, err := conn.ExecContext(ctx, `
			UPDATE waves
			SET status = ?,
				termination_reason = 'USER_CANCELED',
				handoff_reason = 'user_canceled',
				error = CASE WHEN ? != '' THEN ? ELSE error END,
				ended_at = ?
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND status = ?
		`, WaveInterrupted, errMsg, errMsg, now, goalID, waveNum, runGen, WaveActive)
		if err != nil {
			return err
		}
		if n, _ := wRes.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}

		transitioned = true
		dataJSON, _ := json.Marshal(map[string]any{
			"termination_reason": "USER_CANCELED",
			"error":              errMsg,
			"execution_num":      execNum,
			"mode":               ModeInSession,
		})
		_, err = conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'goal_canceled', 'In-session Stop hook received USER_CANCELED; transitioned goal to canceled', ?, ?)
		`, goalID, waveNum, string(dataJSON), now)
		return err
	})
	return transitioned, err
}

// CancelGoalFromSupervisor atomically transitions a goal to canceled when the child stream reports
// finished_reason=USER_CANCELED, closing the active wave without running outer verification.
func (s *Store) CancelGoalFromSupervisor(goalID string, waveNum int, runGen int64, errMsg string, durationSec float64) (bool, error) {
	now := nowUTC()
	var transitioned bool
	err := s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		if waveNum > 0 {
			if _, err := conn.ExecContext(ctx, `
				UPDATE waves
				SET status = ?,
					handoff_reason = 'user_canceled',
					termination_reason = 'USER_CANCELED',
					error = CASE WHEN ? != '' THEN ? ELSE error END,
					verify_passed = 0,
					verify_pid = 0,
					verify_pgid = 0,
					verify_start_ticks = '',
					duration_seconds = CASE WHEN ? > duration_seconds THEN ? ELSE duration_seconds END,
					ended_at = ?
				WHERE goal_id = ? AND wave_num = ? AND run_gen = ?
			`, WaveInterrupted, errMsg, errMsg, durationSec, durationSec, now, goalID, waveNum, runGen); err != nil {
				return err
			}
		}
		res, err := conn.ExecContext(ctx, `
			UPDATE goals
			SET status = ?, updated_at = ?
			WHERE id = ? AND run_gen = ? AND status NOT IN (?, ?)
		`, StatusCanceled, now, goalID, runGen, StatusComplete, StatusCanceled)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		transitioned = true
		dataJSON, _ := json.Marshal(map[string]any{
			"finished_reason": "USER_CANCELED",
			"error":           errMsg,
		})
		_, err = conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'goal_canceled', 'Child stream reported USER_CANCELED; transitioned goal to canceled', ?, ?)
		`, goalID, waveNum, string(dataJSON), now)
		return err
	})
	return transitioned, err
}

// RecordStopNonNormalTermination records a non-NO_TOOL_CALL Stop termination fenced by the full
// active goal + active wave tuple.
func (s *Store) RecordStopNonNormalTermination(goalID string, waveNum int, runGen int64, termReason, errMsg string, execNum int) error {
	if waveNum <= 0 || runGen <= 0 {
		return ErrStaleGeneration
	}
	now := nowUTC()
	return s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		var goalStatus string
		var goalGen int64
		var curWave int
		if err := conn.QueryRowContext(ctx, `SELECT status, run_gen, current_wave FROM goals WHERE id = ?`, goalID).Scan(&goalStatus, &goalGen, &curWave); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if goalStatus != StatusActive || goalGen != runGen || curWave != waveNum {
			return ErrStaleGeneration
		}

		res, err := conn.ExecContext(ctx, `
			UPDATE waves
			SET termination_reason = ?,
				error = CASE WHEN ? != '' THEN ? ELSE error END
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND status = ?
		`, termReason, errMsg, errMsg, goalID, waveNum, runGen, WaveActive)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}
		dataJSON, _ := json.Marshal(map[string]any{
			"termination_reason": termReason,
			"error":              errMsg,
			"execution_num":      execNum,
		})
		_, err = conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'stop_termination', ?, ?, ?)
		`, goalID, waveNum, fmt.Sprintf("Allowing stop on terminationReason=%s", termReason), string(dataJSON), now)
		return err
	})
}

// RecordToolMask increments observation masking telemetry counters fenced by the full active tuple
// (goal_id, current_wave = waveNum, run_gen = runGen, status = 'active') AND active wave row.
func (s *Store) RecordToolMask(goalID string, waveNum int, runGen int64, bytesSaved int64, toolName, logPath string) error {
	if waveNum <= 0 || runGen <= 0 {
		return ErrStaleGeneration
	}
	if bytesSaved < 0 {
		bytesSaved = 0
	}
	now := nowUTC()
	dataJSON, _ := json.Marshal(map[string]any{
		"tool_name":   toolName,
		"bytes_saved": bytesSaved,
		"log_path":    logPath,
	})
	return s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		var waveStatus string
		var waveGen int64
		if err := conn.QueryRowContext(ctx, `SELECT status, run_gen FROM waves WHERE goal_id = ? AND wave_num = ?`, goalID, waveNum).Scan(&waveStatus, &waveGen); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrStaleGeneration
			}
			return err
		}
		if waveStatus != WaveActive || waveGen != runGen {
			return ErrStaleGeneration
		}

		res, err := conn.ExecContext(ctx, `
			UPDATE goals
			SET masked_tool_outputs = masked_tool_outputs + 1,
				masked_bytes_saved = masked_bytes_saved + ?,
				updated_at = ?
			WHERE id = ? AND status = ? AND run_gen = ? AND current_wave = ?
		`, bytesSaved, now, goalID, StatusActive, runGen, waveNum)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStaleGeneration
		}
		_, err = conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'tool_masked', ?, ?, ?)
		`, goalID, waveNum, fmt.Sprintf("Masked %s output (%d bytes saved)", toolName, bytesSaved), string(dataJSON), now)
		return err
	})
}

// RecordOuterVerifyFail records a failing outer verification on an active goal fenced by runGen,
// ensuring completed_at remains cleared and wave verify_passed remains 0.
func (s *Store) RecordOuterVerifyFail(goalID string, waveNum int, runGen int64, workspaceFP, errorHash, errorTail, summary string, exitCode int, updateStreak bool) (int, error) {
	now := nowUTC()
	var newStreak int
	err := s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		var status string
		var curGen int64
		var lastHash string
		var streak int
		if err := conn.QueryRowContext(ctx, `SELECT status, run_gen, last_error_hash, no_progress_streak FROM goals WHERE id = ?`, goalID).Scan(&status, &curGen, &lastHash, &streak); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if curGen != runGen {
			return ErrStaleGeneration
		}
		if status != StatusActive {
			return fmt.Errorf("%w: goal %s is %q", ErrGoalNotActive, goalID, status)
		}

		newStreak = streak
		if updateStreak {
			if lastHash != "" && lastHash == errorHash {
				newStreak = streak + 1
			} else {
				newStreak = 1
			}
		}

		res, err := conn.ExecContext(ctx, `
			UPDATE goals
			SET last_workspace_fp = ?,
				last_error_hash = ?,
				last_error_tail = ?,
				last_verify_status = 'fail',
				last_verify_exit_code = ?,
				last_verify_summary = ?,
				no_progress_streak = ?,
				completed_at = '',
				updated_at = ?
			WHERE id = ? AND status = ? AND run_gen = ?
		`, workspaceFP, errorHash, errorTail, exitCode, summary, newStreak, now, goalID, StatusActive, runGen)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrGoalNotActive
		}
		return nil
	})
	return newStreak, err
}

// TransitionGoalStatusIf conditionally transitions a goal's status when matching runGen and allowedFrom.
func (s *Store) TransitionGoalStatusIf(goalID string, runGen int64, allowedFrom []string, toStatus string) (bool, error) {
	if len(allowedFrom) == 0 {
		return false, nil
	}
	now := nowUTC()
	var transitioned bool
	placeholders := make([]string, len(allowedFrom))
	args := make([]any, 0, len(allowedFrom)+4)
	args = append(args, toStatus, now, goalID, runGen)
	for i, st := range allowedFrom {
		placeholders[i] = "?"
		args = append(args, st)
	}
	query := fmt.Sprintf(`UPDATE goals SET status = ?, updated_at = ? WHERE id = ? AND run_gen = ? AND status IN (%s)`, strings.Join(placeholders, ","))
	err := s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		transitioned = n > 0
		return nil
	})
	return transitioned, err
}

// TransitionToUsageLimited atomically closes the wave as usage_limited, increments quota_waits,
// and sets goal status to usage_limited ONLY if still active with matching runGen.
func (s *Store) TransitionToUsageLimited(goalID string, waveNum int, runGen int64, termReason, errMsg string, durationSec float64, maxQuotaWaits int) (int, bool, error) {
	now := nowUTC()
	var waits int
	var transitioned bool
	err := s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		var status string
		var curGen int64
		var curWaits int
		if err := conn.QueryRowContext(ctx, `SELECT status, run_gen, quota_waits FROM goals WHERE id = ?`, goalID).Scan(&status, &curGen, &curWaits); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if curGen != runGen || status != StatusActive {
			return nil
		}
		waits = curWaits + 1
		if _, err := conn.ExecContext(ctx, `
			UPDATE waves
			SET status = ?,
				handoff_reason = 'usage_limited',
				termination_reason = CASE WHEN ? != '' THEN ? ELSE termination_reason END,
				error = CASE WHEN ? != '' THEN ? ELSE error END,
				verify_passed = 0,
				duration_seconds = CASE WHEN ? > duration_seconds THEN ? ELSE duration_seconds END,
				ended_at = ?
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ?
		`, WaveUsageLimited, termReason, termReason, errMsg, errMsg, durationSec, durationSec, now, goalID, waveNum, runGen); err != nil {
			return err
		}
		res, err := conn.ExecContext(ctx, `
			UPDATE goals
			SET status = ?, quota_waits = ?, updated_at = ?
			WHERE id = ? AND status = ? AND run_gen = ?
		`, StatusUsageLimited, waits, now, goalID, StatusActive, runGen)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		transitioned = true
		dataJSON, _ := json.Marshal(map[string]any{
			"quota_waits":     waits,
			"max_quota_waits": maxQuotaWaits,
		})
		_, err = conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'usage_limited', ?, ?, ?)
		`, goalID, waveNum, fmt.Sprintf("Quota/rate limit hit (%d/%d): %s", waits, maxQuotaWaits, errMsg), string(dataJSON), now)
		return err
	})
	return waits, transitioned, err
}

// ResumeFromUsageLimited atomically transitions a goal back from usage_limited to active ONLY if
// it is still usage_limited with matching runGen (never reactivating a paused or canceled goal).
func (s *Store) ResumeFromUsageLimited(goalID string, waveNum int, runGen int64, backoff time.Duration) (bool, error) {
	now := nowUTC()
	var resumed bool
	err := s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			UPDATE goals
			SET status = ?, updated_at = ?
			WHERE id = ? AND status = ? AND run_gen = ?
		`, StatusActive, now, goalID, StatusUsageLimited, runGen)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		resumed = true
		_, err = conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'quota_resumed', ?, '{}', ?)
		`, goalID, waveNum, fmt.Sprintf("Quota backoff (%s) finished; resuming wave loop", backoff), now)
		return err
	})
	return resumed, err
}

// TransitionToBudgetLimited atomically closes an optional wave and marks the goal budget_limited
// ONLY if still active/usage_limited with matching runGen.
func (s *Store) TransitionToBudgetLimited(goalID string, waveNum int, runGen int64, handoffReason, termReason, errMsg string, durationSec float64, eventType, eventMsg string) (bool, error) {
	now := nowUTC()
	var transitioned bool
	err := s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		if waveNum > 0 {
			if _, err := conn.ExecContext(ctx, `
				UPDATE waves
				SET status = ?,
					handoff_reason = ?,
					termination_reason = CASE WHEN ? != '' THEN ? ELSE termination_reason END,
					error = CASE WHEN ? != '' THEN ? ELSE error END,
					verify_passed = 0,
					duration_seconds = CASE WHEN ? > duration_seconds THEN ? ELSE duration_seconds END,
					ended_at = ?
				WHERE goal_id = ? AND wave_num = ? AND run_gen = ?
			`, WaveBudgetLimited, handoffReason, termReason, termReason, errMsg, errMsg, durationSec, durationSec, now, goalID, waveNum, runGen); err != nil {
				return err
			}
		}
		res, err := conn.ExecContext(ctx, `
			UPDATE goals
			SET status = ?, updated_at = ?
			WHERE id = ? AND run_gen = ? AND status IN (?, ?)
		`, StatusBudgetLimited, now, goalID, runGen, StatusActive, StatusUsageLimited)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		transitioned = true
		_, err = conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, ?, ?, '{}', ?)
		`, goalID, waveNum, eventType, eventMsg, now)
		return err
	})
	return transitioned, err
}

// AddWallSecondsContext adds elapsed wall time to a goal atomically while honoring ctx deadlines.
func (s *Store) AddWallSecondsContext(ctx context.Context, goalID string, delta float64) error {
	if delta <= 0 {
		return nil
	}
	now := nowUTC()
	return s.withWriteTxCtx(ctx, func(txCtx context.Context, conn *sql.Conn) error {
		_, err := conn.ExecContext(txCtx, `UPDATE goals SET wall_seconds = wall_seconds + ?, updated_at = ? WHERE id = ?`, delta, now, goalID)
		return err
	})
}

// AddWallSeconds adds elapsed wall time to a goal atomically.
func (s *Store) AddWallSeconds(goalID string, delta float64) error {
	return s.AddWallSecondsContext(context.Background(), goalID, delta)
}

func loadProcessSnapshotTx(ctx context.Context, conn *sql.Conn, goalID string) (ProcessSnapshot, error) {
	var snap ProcessSnapshot
	if err := conn.QueryRowContext(ctx, `
		SELECT supervisor_pid, supervisor_pgid, supervisor_start_ticks
		FROM goals WHERE id = ?
	`, goalID).Scan(&snap.SupervisorPID, &snap.SupervisorPGID, &snap.SupervisorStartTicks); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return snap, ErrNotFound
		}
		return snap, err
	}
	var activeWaveNum int
	var activeRunGen int64
	var cpid, cpgid, vpid, vpgid int
	var cticks, vticks string
	err := conn.QueryRowContext(ctx, `
		SELECT wave_num, run_gen, child_pid, child_pgid, child_start_ticks, verify_pid, verify_pgid, verify_start_ticks
		FROM waves WHERE goal_id = ? AND status = ? ORDER BY wave_num DESC LIMIT 1
	`, goalID, WaveActive).Scan(&activeWaveNum, &activeRunGen, &cpid, &cpgid, &cticks, &vpid, &vpgid, &vticks)
	if err == nil {
		snap.ChildPID = cpid
		snap.ChildPGID = cpgid
		snap.ChildStartTicks = cticks
		snap.VerifyPID = vpid
		snap.VerifyPGID = vpgid
		snap.VerifyStartTicks = vticks

		svRows, svErr := conn.QueryContext(ctx, `
			SELECT verify_pid, verify_pgid, verify_start_ticks
			FROM stop_executions
			WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND verify_pgid > 1
		`, goalID, activeWaveNum, activeRunGen)
		if svErr != nil {
			return snap, svErr
		}
		for svRows.Next() {
			var sv ProcessIdentity
			if err := svRows.Scan(&sv.PID, &sv.PGID, &sv.StartTicks); err != nil {
				_ = svRows.Close()
				return snap, err
			}
			snap.StopVerifiers = append(snap.StopVerifiers, sv)
		}
		_ = svRows.Close()
		if err := svRows.Err(); err != nil {
			return snap, err
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return snap, err
	}
	return snap, nil
}

// PauseGoalWithProcesses conditionally transitions an active or usage_limited goal to paused
// inside BEGIN IMMEDIATE and returns the captured ProcessSnapshot for immediate signaling.
func (s *Store) PauseGoalWithProcesses(goalID string) (*Goal, ProcessSnapshot, error) {
	now := nowUTC()
	var snap ProcessSnapshot
	err := s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		var status string
		var curWave int
		if err := conn.QueryRowContext(ctx, `SELECT status, current_wave FROM goals WHERE id = ?`, goalID).Scan(&status, &curWave); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		var snapErr error
		snap, snapErr = loadProcessSnapshotTx(ctx, conn, goalID)
		if snapErr != nil {
			return snapErr
		}

		res, err := conn.ExecContext(ctx, `
			UPDATE goals
			SET status = ?, updated_at = ?
			WHERE id = ? AND status IN (?, ?)
		`, StatusPaused, now, goalID, StatusActive, StatusUsageLimited)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("cannot pause goal %s in status %q (must be active or usage_limited)", goalID, status)
		}
		_, err = conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'goal_paused', 'Goal paused', '{}', ?)
		`, goalID, curWave, now)
		return err
	})
	if err != nil {
		return nil, snap, err
	}
	g, err := s.GetGoal(goalID)
	return g, snap, err
}

// PauseGoal conditionally transitions an active or usage_limited goal to paused.
func (s *Store) PauseGoal(goalID string) (*Goal, error) {
	g, _, err := s.PauseGoalWithProcesses(goalID)
	return g, err
}

// CancelGoalWithProcesses conditionally transitions any non-terminal goal to canceled,
// closes any active waves, and returns ProcessSnapshot for immediate signaling.
func (s *Store) CancelGoalWithProcesses(goalID string) (*Goal, ProcessSnapshot, error) {
	now := nowUTC()
	var snap ProcessSnapshot
	err := s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		var status string
		var curWave int
		if err := conn.QueryRowContext(ctx, `SELECT status, current_wave FROM goals WHERE id = ?`, goalID).Scan(&status, &curWave); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		var snapErr error
		snap, snapErr = loadProcessSnapshotTx(ctx, conn, goalID)
		if snapErr != nil {
			return snapErr
		}

		res, err := conn.ExecContext(ctx, `
			UPDATE goals
			SET status = ?, updated_at = ?
			WHERE id = ? AND status NOT IN (?, ?)
		`, StatusCanceled, now, goalID, StatusComplete, StatusCanceled)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("cannot cancel goal %s in terminal status %q", goalID, status)
		}
		if _, err := conn.ExecContext(ctx, `
			UPDATE waves
			SET status = ?, handoff_reason = 'canceled', ended_at = ?
			WHERE goal_id = ? AND status = ?
		`, WaveInterrupted, now, goalID, WaveActive); err != nil {
			return err
		}
		_, err = conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'goal_canceled', 'Goal canceled', '{}', ?)
		`, goalID, curWave, now)
		return err
	})
	if err != nil {
		return nil, snap, err
	}
	g, err := s.GetGoal(goalID)
	return g, snap, err
}

// CancelGoal safely transitions a non-terminal goal to canceled and closes active waves.
func (s *Store) CancelGoal(goalID string) (*Goal, error) {
	g, _, err := s.CancelGoalWithProcesses(goalID)
	return g, err
}

type stopVerifierEntry struct {
	waveNum         int
	runGen          int64
	executionNum    int
	ownerPID        int
	ownerStartTicks string
	verifyPID       int
	verifyPGID      int
	verifyTicks     string
}

func (s *Store) listStopVerifiersForWave(goalID string, waveNum int, runGen int64) ([]stopVerifierEntry, error) {
	rows, err := s.db.Query(`
		SELECT execution_num, owner_pid, owner_start_ticks, verify_pid, verify_pgid, verify_start_ticks
		FROM stop_executions
		WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND verify_pgid > 1
		ORDER BY execution_num ASC
	`, goalID, waveNum, runGen)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []stopVerifierEntry
	for rows.Next() {
		var e stopVerifierEntry
		e.waveNum = waveNum
		e.runGen = runGen
		if err := rows.Scan(&e.executionNum, &e.ownerPID, &e.ownerStartTicks, &e.verifyPID, &e.verifyPGID, &e.verifyTicks); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// CleanupDeadStopVerifiers terminates and clears any per-execution Stop-hook verify process groups
// on (goalID, waveNum, runGen) whose owning Stop hook process is confirmed dead (e.g., after a wave
// timeout killed agy + its Stop hook while the hook's Setpgid verify_cmd survived).
func (s *Store) CleanupDeadStopVerifiers(ctx context.Context, goalID string, waveNum int, runGen int64) error {
	entries, err := s.listStopVerifiersForWave(goalID, waveNum, runGen)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !IsProcessConfirmedDead(e.ownerPID, e.ownerStartTicks) {
			continue
		}
		if _, termErr := TerminateProcessGroup(e.verifyPID, e.verifyPGID, e.verifyTicks, 800*time.Millisecond); termErr != nil {
			return fmt.Errorf("cannot confirm termination of orphaned stop execution %d verify group %d: %w", e.executionNum, e.verifyPGID, termErr)
		}
		if clearErr := s.ClearStopExecutionVerifyProcessContext(ctx, goalID, waveNum, runGen, e.executionNum, e.ownerPID, e.ownerStartTicks, e.verifyPID, e.verifyPGID, e.verifyTicks); clearErr != nil && !errors.Is(clearErr, ErrStaleGeneration) {
			return fmt.Errorf("clear orphaned stop execution %d verify process: %w", e.executionNum, clearErr)
		}
	}
	return nil
}

// RecoverOrphanedWaves checks & terminates any surviving orphaned child, outer verify, AND
// per-execution Stop-hook verify process groups recorded on active waves BEFORE atomically
// marking those waves interrupted in SQLite. Refuses to mark waves interrupted if termination
// of any live group cannot be confirmed (ESRCH).
func (s *Store) RecoverOrphanedWaves(goalID string) (int, error) {
	// First inspect active waves outside the write lock to cleanly terminate surviving orphan groups.
	waves, err := s.ListWaves(goalID)
	if err != nil {
		return 0, err
	}
	killedPGIDs := make(map[int]bool)
	var cleanedStopVerifiers []stopVerifierEntry
	for _, w := range waves {
		if w.Status != WaveActive {
			continue
		}
		pgid := w.ChildPGID
		pid := w.ChildPID
		if pgid <= 0 {
			pgid = w.PID
		}
		if pid <= 0 {
			pid = w.PID
		}
		if pgid > 1 {
			signaled, termErr := TerminateProcessGroup(pid, pgid, w.ChildStartTicks, 800*time.Millisecond)
			if termErr != nil {
				return 0, fmt.Errorf("cannot confirm termination of orphaned wave %d child group %d: %w", w.WaveNum, pgid, termErr)
			}
			if signaled {
				killedPGIDs[w.WaveNum] = true
			}
		}
		if w.VerifyPGID > 1 {
			signaled, termErr := TerminateProcessGroup(w.VerifyPID, w.VerifyPGID, w.VerifyStartTicks, 800*time.Millisecond)
			if termErr != nil {
				return 0, fmt.Errorf("cannot confirm termination of orphaned wave %d verify group %d: %w", w.WaveNum, w.VerifyPGID, termErr)
			}
			if signaled {
				killedPGIDs[w.WaveNum] = true
			}
		}
		svEntries, svErr := s.listStopVerifiersForWave(goalID, w.WaveNum, w.RunGen)
		if svErr != nil {
			return 0, svErr
		}
		for _, sv := range svEntries {
			signaled, termErr := TerminateProcessGroup(sv.verifyPID, sv.verifyPGID, sv.verifyTicks, 800*time.Millisecond)
			if termErr != nil {
				return 0, fmt.Errorf("cannot confirm termination of orphaned wave %d stop exec %d verify group %d: %w", w.WaveNum, sv.executionNum, sv.verifyPGID, termErr)
			}
			if signaled {
				killedPGIDs[w.WaveNum] = true
			}
			cleanedStopVerifiers = append(cleanedStopVerifiers, sv)
		}
	}

	now := nowUTC()
	var recoveredCount int
	err = s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		rows, err := conn.QueryContext(ctx, `SELECT wave_num FROM waves WHERE goal_id = ? AND status = ? ORDER BY wave_num ASC`, goalID, WaveActive)
		if err != nil {
			return err
		}
		var orphaned []int
		for rows.Next() {
			var wn int
			if err := rows.Scan(&wn); err != nil {
				_ = rows.Close()
				return err
			}
			orphaned = append(orphaned, wn)
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(orphaned) == 0 {
			return nil
		}
		if _, err := conn.ExecContext(ctx, `
			UPDATE waves
			SET status = ?,
				handoff_reason = 'interrupted',
				verify_pid = 0,
				verify_pgid = 0,
				verify_start_ticks = '',
				ended_at = ?
			WHERE goal_id = ? AND status = ?
		`, WaveInterrupted, now, goalID, WaveActive); err != nil {
			return err
		}
		for _, sv := range cleanedStopVerifiers {
			if _, err := conn.ExecContext(ctx, `
				UPDATE stop_executions
				SET verify_pid = 0, verify_pgid = 0, verify_start_ticks = ''
				WHERE goal_id = ? AND wave_num = ? AND run_gen = ? AND execution_num = ?
				  AND verify_pid = ? AND verify_pgid = ? AND verify_start_ticks = ?
			`, goalID, sv.waveNum, sv.runGen, sv.executionNum, sv.verifyPID, sv.verifyPGID, sv.verifyTicks); err != nil {
				return err
			}
		}
		for _, wn := range orphaned {
			msg := "Recovered orphaned active wave after crash/SIGKILL"
			if killedPGIDs[wn] {
				msg = "Terminated surviving orphaned process group(s) and recovered active wave"
			}
			if _, err := conn.ExecContext(ctx, `
				INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
				VALUES(?, ?, 'wave_interrupted', ?, '{}', ?)
			`, goalID, wn, msg, now); err != nil {
				return err
			}
		}
		recoveredCount = len(orphaned)
		return nil
	})
	return recoveredCount, err
}

// PrepareResume validates the goal (real verification gate & explicit consent for legacy yolo=1),
// reconciles & terminates orphaned child/verify process groups, closes orphaned waves, resets
// no_progress_streak to 0 on explicit human resume, applies optional overrides, and marks the goal
// active using an atomic CAS on the originally observed (status, run_gen) so a concurrent pause or
// cancel committed during orphan cleanup is NEVER overwritten.
// Callers MUST hold the exclusive workspace lock before calling PrepareResume in production.
func (s *Store) PrepareResume(goalID string, opts ResumeOverrides) (*Goal, int, error) {
	g, err := s.GetGoal(goalID)
	if err != nil {
		return nil, 0, err
	}
	if s.dbPath != "" && s.dbPath != ":memory:" && !strings.HasPrefix(s.dbPath, "file::memory:") && PathWithinDir(s.dbPath, g.Cwd) {
		return nil, 0, fmt.Errorf("%w: ledger path %q must be outside goal workspace %q", ErrInvalidPath, s.dbPath, g.Cwd)
	}
	if g.Status == StatusComplete || g.Status == StatusCanceled {
		return nil, 0, fmt.Errorf("cannot resume goal %s in terminal status %q", goalID, g.Status)
	}
	if strings.TrimSpace(g.VerifyCmd) == "" && len(g.Deliverables) == 0 {
		return nil, 0, fmt.Errorf("cannot resume goal %s: no verification gate configured (verify_cmd and deliverables are empty)", goalID)
	}
	if err := verify.ValidateDeliverables(g.Deliverables); err != nil {
		return nil, 0, fmt.Errorf("cannot resume goal %s: invalid deliverables: %w", goalID, err)
	}
	if g.Yolo && !g.YoloExplicit && opts.Yolo == nil {
		return nil, 0, fmt.Errorf("cannot resume legacy goal %s with ambiguous yolo=true without explicit consent; re-run with --yolo to confirm permission bypass (or --yolo=false to disable)", goalID)
	}

	expectedStatus := g.Status
	expectedRunGen := g.RunGen

	recovered, err := s.RecoverOrphanedWaves(goalID)
	if err != nil {
		return nil, 0, err
	}

	yolo := g.Yolo
	yoloExplicit := g.YoloExplicit
	if opts.Yolo != nil {
		yolo = *opts.Yolo
		yoloExplicit = *opts.Yolo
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
	tokenBudget := g.TokenBudget
	if opts.TokenBudget > 0 {
		tokenBudget = opts.TokenBudget
	}

	now := nowUTC()
	err = s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			UPDATE goals
			SET status = ?,
				no_progress_streak = 0,
				last_error_hash = '',
				quota_waits = 0,
				completed_at = '',
				yolo = ?,
				yolo_explicit = ?,
				agy_bin = ?,
				max_waves = ?,
				quota_backoff_ms = ?,
				verify_timeout_sec = ?,
				wave_timeout_sec = ?,
				wall_budget_sec = ?,
				token_budget = ?,
				updated_at = ?
			WHERE id = ? AND status = ? AND run_gen = ?
		`, StatusActive, boolToInt(yolo), boolToInt(yoloExplicit), agyBin, maxWaves, quotaBackoffMS, verifyTimeout, waveTimeout, wallBudget, tokenBudget, now, goalID, expectedStatus, expectedRunGen)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var curStatus string
			var curGen int64
			_ = conn.QueryRowContext(ctx, `SELECT status, run_gen FROM goals WHERE id = ?`, goalID).Scan(&curStatus, &curGen)
			return fmt.Errorf("cannot resume goal %s: state changed concurrently during resume (expected status=%q gen=%d, now status=%q gen=%d)",
				goalID, expectedStatus, expectedRunGen, curStatus, curGen)
		}
		dataJSON, _ := json.Marshal(map[string]any{
			"previous_status": expectedStatus,
			"recovered_waves": recovered,
			"previous_streak": g.NoProgressStreak,
		})
		_, err = conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, 'goal_resumed', ?, ?, ?)
		`, goalID, g.CurrentWave, fmt.Sprintf("Resumed from %s (recovered %d orphaned wave(s), streak reset to 0)", expectedStatus, recovered), string(dataJSON), now)
		return err
	})
	if err != nil {
		return nil, recovered, err
	}
	updated, err := s.GetGoal(goalID)
	return updated, recovered, err
}

// LogEvent appends an audit event to the ledger inside BEGIN IMMEDIATE with retry.
func (s *Store) LogEvent(goalID string, waveNum int, eventType, message string, data any) error {
	dataJSON := "{}"
	if data != nil {
		if b, err := json.Marshal(data); err == nil {
			dataJSON = string(b)
		}
	}
	now := nowUTC()
	return s.withWriteTx(func(ctx context.Context, conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
			INSERT INTO events(goal_id, wave_num, event_type, message, data_json, created_at)
			VALUES(?, ?, ?, ?, ?, ?)
		`, goalID, waveNum, eventType, message, dataJSON, now)
		return err
	})
}

// ListEvents returns events for a goal ordered chronologically (or latest N if limit > 0).
func (s *Store) ListEvents(goalID string, limit int) ([]*Event, error) {
	if s.empty {
		return nil, nil
	}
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
