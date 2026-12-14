package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// ModeInSession identifies an in-session persistent goal bound to a live Antigravity chat.
	ModeInSession = "in_session"

	armedDirName     = "armed"
	maxArmedFileSize = 64 * 1024
	maxConvIDLength  = 128
)

// ArmedSession stores the private registry record for an in-session persistent goal
// under <stateDir>/armed/<sha256_hex(conversationId)>.json (strictly outside target cwd).
type ArmedSession struct {
	GoalID         string `json:"goal_id"`
	RunToken       string `json:"run_token"`
	RunGen         int64  `json:"run_gen"`
	Wave           int    `json:"wave"`
	DBPath         string `json:"db_path"`
	ConversationID string `json:"conversation_id"`
	Cwd            string `json:"cwd"`
	Mode           string `json:"mode"`
	ArmedAt        string `json:"armed_at"`
}

// ValidateConversationID validates a conversationId for safe armed-registry use:
// non-empty, max 128 bytes, no leading/trailing whitespace, no path separators, and no control chars.
func ValidateConversationID(id string) error {
	if id == "" {
		return errors.New("conversation_id is required")
	}
	if id != strings.TrimSpace(id) {
		return fmt.Errorf("conversation_id %q must not have leading or trailing whitespace", id)
	}
	if len(id) > maxConvIDLength {
		return fmt.Errorf("conversation_id exceeds maximum length (%d > %d)", len(id), maxConvIDLength)
	}
	for _, r := range id {
		if r == '/' || r == '\\' {
			return fmt.Errorf("conversation_id %q must not contain path separators", id)
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return fmt.Errorf("conversation_id contains disallowed control character")
		}
	}
	return nil
}

// ArmedDir returns the private armed registry directory under stateDir.
func ArmedDir(stateDir string) string {
	return filepath.Join(filepath.Clean(stateDir), armedDirName)
}

func armedFilename(conversationID string) string {
	sum := sha256.Sum256([]byte(conversationID))
	return hex.EncodeToString(sum[:]) + ".json"
}

// ArmedSessionPath computes the private armed registry file path for conversationID.
func ArmedSessionPath(stateDir, conversationID string) (string, error) {
	trimmedDir := strings.TrimSpace(stateDir)
	if trimmedDir == "" || !filepath.IsAbs(trimmedDir) || hasDotDotSegment(trimmedDir) {
		return "", fmt.Errorf("%w: state dir must be a clean absolute path (%q)", ErrInvalidPath, stateDir)
	}
	if err := ValidateConversationID(conversationID); err != nil {
		return "", err
	}
	return filepath.Join(ArmedDir(trimmedDir), armedFilename(conversationID)), nil
}

// HasAnyArmedSessions performs a single cheap os.ReadDir check on <stateDir>/armed/.
// Returns false on ENOENT, error, or empty directory without reading stdin or opening SQLite.
func HasAnyArmedSessions(stateDir string) bool {
	trimmedDir := strings.TrimSpace(stateDir)
	if trimmedDir == "" || !filepath.IsAbs(trimmedDir) {
		return false
	}
	entries, err := os.ReadDir(ArmedDir(trimmedDir))
	if err != nil || len(entries) == 0 {
		return false
	}
	for _, e := range entries {
		name := e.Name()
		if strings.HasSuffix(name, ".json") && !strings.HasPrefix(name, ".tmp-") {
			return true
		}
	}
	return false
}

// SaveArmedSession atomically writes <stateDir>/armed/<sha256_hex(conversationId)>.json
// with strict 0700 dir / 0600 file permissions (Unix) and symlink rejection everywhere.
func SaveArmedSession(stateDir string, sess ArmedSession) (string, error) {
	trimmedDir := strings.TrimSpace(stateDir)
	if trimmedDir == "" || !filepath.IsAbs(trimmedDir) || hasDotDotSegment(trimmedDir) {
		return "", fmt.Errorf("%w: state dir must be a clean absolute path (%q)", ErrInvalidPath, stateDir)
	}
	if err := ValidateConversationID(sess.ConversationID); err != nil {
		return "", err
	}
	if strings.TrimSpace(sess.GoalID) == "" {
		return "", errors.New("armed session requires goal_id")
	}
	if strings.TrimSpace(sess.RunToken) == "" {
		return "", errors.New("armed session requires run_token")
	}
	if sess.RunGen <= 0 || sess.Wave <= 0 {
		return "", errors.New("armed session requires positive run_gen and wave")
	}
	if !filepath.IsAbs(sess.DBPath) || hasDotDotSegment(sess.DBPath) {
		return "", fmt.Errorf("%w: armed session db_path must be clean absolute (%q)", ErrInvalidPath, sess.DBPath)
	}
	if !filepath.IsAbs(sess.Cwd) {
		return "", fmt.Errorf("%w: armed session cwd must be absolute (%q)", ErrInvalidPath, sess.Cwd)
	}
	normCwd, err := NormalizeWorkspacePath(sess.Cwd)
	if err != nil {
		return "", err
	}
	sess.Cwd = normCwd
	sess.DBPath = filepath.Clean(sess.DBPath)
	if sess.Mode == "" {
		sess.Mode = ModeInSession
	}
	if sess.Mode != ModeInSession {
		return "", fmt.Errorf("unsupported armed session mode %q", sess.Mode)
	}
	if sess.ArmedAt == "" {
		sess.ArmedAt = nowUTC()
	}

	cleanState := filepath.Clean(trimmedDir)
	armedDir := ArmedDir(cleanState)
	if PathWithinDir(armedDir, normCwd) {
		return "", fmt.Errorf("%w: armed registry %q must be outside workspace %q", ErrInvalidPath, armedDir, normCwd)
	}
	if PathWithinDir(sess.DBPath, normCwd) {
		return "", fmt.Errorf("%w: ledger path %q must be outside workspace %q", ErrInvalidPath, sess.DBPath, normCwd)
	}

	if err := CreateMissingDirs0700(cleanState); err != nil {
		return "", fmt.Errorf("create state dir: %w", err)
	}
	if err := ValidatePrivateDir(cleanState, true); err != nil {
		return "", fmt.Errorf("validate state dir: %w", err)
	}
	if err := CreateMissingDirs0700(armedDir); err != nil {
		return "", fmt.Errorf("create armed dir: %w", err)
	}
	if err := ValidatePrivateDir(armedDir, true); err != nil {
		return "", fmt.Errorf("validate armed dir: %w", err)
	}

	finalPath := filepath.Join(armedDir, armedFilename(sess.ConversationID))
	if linfo, lerr := os.Lstat(finalPath); lerr == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			return "", fmt.Errorf("%w: armed session path %s must not be a symlink or non-regular file", ErrInvalidPath, finalPath)
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return "", fmt.Errorf("%w: stat armed session %s: %w", ErrStorageIO, finalPath, lerr)
	}

	payload, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal armed session: %w", err)
	}
	payload = append(payload, '\n')

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("generate temp armed filename: %w", err)
	}
	tmpPath := filepath.Join(armedDir, fmt.Sprintf(".tmp-%s.json", hex.EncodeToString(rnd[:])))
	f, err := openNoFollow(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", fmt.Errorf("create temp armed session file: %w", err)
	}
	_, writeErr := f.Write(payload)
	chmodErr := chmodFile0600(f)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("write armed session: %w", writeErr)
	}
	if chmodErr != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("chmod armed session: %w", chmodErr)
	}
	if syncErr != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("sync armed session: %w", syncErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("close armed session: %w", closeErr)
	}

	// Re-check finalPath is not a symlink before atomic rename.
	if linfo, lerr := os.Lstat(finalPath); lerr == nil {
		if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
			_ = os.Remove(tmpPath)
			return "", fmt.Errorf("%w: armed session path %s must not be a symlink", ErrInvalidPath, finalPath)
		}
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("commit armed session: %w", err)
	}
	return finalPath, nil
}

// LoadArmedSession validates <stateDir>/armed and <sha256(conversationId)>.json permissions,
// ownership, and non-symlink status (fail-closed), parses JSON, and verifies exact conversation_id match.
// Returns ErrNotFound when the armed directory or file does not exist.
func LoadArmedSession(stateDir, conversationID string) (*ArmedSession, error) {
	trimmedDir := strings.TrimSpace(stateDir)
	if trimmedDir == "" || !filepath.IsAbs(trimmedDir) || hasDotDotSegment(trimmedDir) {
		return nil, fmt.Errorf("%w: state dir must be a clean absolute path (%q)", ErrInvalidPath, stateDir)
	}
	if err := ValidateConversationID(conversationID); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPath, err)
	}

	armedDir := ArmedDir(trimmedDir)
	if _, err := os.Lstat(armedDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		if isNotDirError(err) {
			return nil, fmt.Errorf("%w: armed dir %s: %w", ErrInvalidPath, armedDir, err)
		}
		return nil, fmt.Errorf("%w: stat armed dir %s: %w", ErrStorageIO, armedDir, err)
	}
	if err := ValidatePrivateDir(armedDir, true); err != nil {
		return nil, err
	}

	filePath := filepath.Join(armedDir, armedFilename(conversationID))
	sess, err := loadArmedFileStrict(filePath)
	if err != nil {
		return nil, err
	}
	if sess.ConversationID != conversationID {
		return nil, fmt.Errorf("%w: armed session conversation_id mismatch", ErrInvalidPath)
	}
	return sess, nil
}

func loadArmedFileStrict(filePath string) (*ArmedSession, error) {
	linfo, err := os.Lstat(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		if isNotDirError(err) {
			return nil, fmt.Errorf("%w: stat armed file %s: %w", ErrInvalidPath, filePath, err)
		}
		return nil, fmt.Errorf("%w: stat armed file %s: %w", ErrStorageIO, filePath, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: armed session file %s must be a regular non-symlink file", ErrInvalidPath, filePath)
	}
	if err := checkFileOwnerAndMode(filePath, "armed session file", linfo); err != nil {
		return nil, err
	}

	f, err := openNoFollow(filePath, os.O_RDONLY, 0)
	if err != nil {
		if isSymlinkError(err) {
			return nil, fmt.Errorf("%w: armed session file %s must not be a symlink", ErrInvalidPath, filePath)
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("%w: open armed session file %s: %w", ErrStorageIO, filePath, err)
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: fstat armed session file %s: %w", ErrStorageIO, filePath, err)
	}
	if !finfo.Mode().IsRegular() || !sameFileIdentity(linfo, finfo) {
		return nil, fmt.Errorf("%w: armed session file %s changed during open", ErrInvalidPath, filePath)
	}
	if err := checkFileOwnerAndMode(filePath, "armed session file", finfo); err != nil {
		return nil, err
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxArmedFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read armed session file %s: %w", ErrStorageIO, filePath, err)
	}
	if len(raw) > maxArmedFileSize {
		return nil, fmt.Errorf("%w: armed session file %s exceeds size limit", ErrInvalidPath, filePath)
	}

	var sess ArmedSession
	if err := json.Unmarshal(raw, &sess); err != nil {
		return nil, fmt.Errorf("%w: parse armed session %s: %v", ErrInvalidPath, filePath, err)
	}
	if err := ValidateConversationID(sess.ConversationID); err != nil {
		return nil, fmt.Errorf("%w: invalid armed session conversation_id: %v", ErrInvalidPath, err)
	}
	if strings.TrimSpace(sess.GoalID) == "" || strings.TrimSpace(sess.RunToken) == "" || sess.RunGen <= 0 || sess.Wave <= 0 {
		return nil, fmt.Errorf("%w: armed session %s missing required auth fields", ErrInvalidPath, filePath)
	}
	if !filepath.IsAbs(sess.DBPath) || hasDotDotSegment(sess.DBPath) || !filepath.IsAbs(sess.Cwd) {
		return nil, fmt.Errorf("%w: armed session %s has unsafe db_path or cwd", ErrInvalidPath, filePath)
	}
	if sess.Mode != ModeInSession {
		return nil, fmt.Errorf("%w: armed session %s has unsupported mode %q", ErrInvalidPath, filePath, sess.Mode)
	}
	return &sess, nil
}

// RemoveArmedSession safely removes <stateDir>/armed/<sha256_hex(conversationId)>.json.
// Ignores ENOENT cleanly and rejects symlinked armed directories.
func RemoveArmedSession(stateDir, conversationID string) error {
	trimmedDir := strings.TrimSpace(stateDir)
	if trimmedDir == "" || !filepath.IsAbs(trimmedDir) || hasDotDotSegment(trimmedDir) {
		return fmt.Errorf("%w: state dir must be a clean absolute path (%q)", ErrInvalidPath, stateDir)
	}
	if err := ValidateConversationID(conversationID); err != nil {
		return err
	}
	armedDir := ArmedDir(trimmedDir)
	info, err := os.Lstat(armedDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("%w: armed directory %s must not be a symlink", ErrInvalidPath, armedDir)
	}
	target := filepath.Join(armedDir, armedFilename(conversationID))
	if err := os.Remove(target); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// FindArmedSessionByGoalID searches <stateDir>/armed/ for a valid armed session matching goalID.
func FindArmedSessionByGoalID(stateDir, goalID string) (*ArmedSession, error) {
	trimmedDir := strings.TrimSpace(stateDir)
	if trimmedDir == "" || !filepath.IsAbs(trimmedDir) || hasDotDotSegment(trimmedDir) {
		return nil, fmt.Errorf("%w: state dir must be a clean absolute path (%q)", ErrInvalidPath, stateDir)
	}
	goalID = strings.TrimSpace(goalID)
	if goalID == "" {
		return nil, ErrNotFound
	}

	armedDir := ArmedDir(trimmedDir)
	if _, err := os.Lstat(armedDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if err := ValidatePrivateDir(armedDir, true); err != nil {
		return nil, err
	}

	entries, err := os.ReadDir(armedDir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".tmp-") {
			continue
		}
		sess, loadErr := loadArmedFileStrict(filepath.Join(armedDir, name))
		if loadErr != nil {
			continue
		}
		if armedFilename(sess.ConversationID) != name {
			continue
		}
		if sess.GoalID == goalID {
			return sess, nil
		}
	}
	return nil, ErrNotFound
}

// RemoveArmedSessionByGoalID removes any armed session file referencing goalID.
func RemoveArmedSessionByGoalID(stateDir, goalID string) error {
	sess, err := FindArmedSessionByGoalID(stateDir, goalID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	return RemoveArmedSession(stateDir, sess.ConversationID)
}

// CleanupStaleArmedSessions removes armed files in <stateDir>/armed/ whose referenced goal
// is confirmed missing or no longer active (or whose run_gen no longer matches).
// Never removes files on transient storage/IO errors.
func CleanupStaleArmedSessions(stateDir string) int {
	trimmedDir := strings.TrimSpace(stateDir)
	if trimmedDir == "" || !filepath.IsAbs(trimmedDir) || hasDotDotSegment(trimmedDir) {
		return 0
	}
	armedDir := ArmedDir(trimmedDir)
	if err := ValidatePrivateDir(armedDir, true); err != nil {
		return 0
	}
	entries, err := os.ReadDir(armedDir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".tmp-") {
			continue
		}
		filePath := filepath.Join(armedDir, name)
		sess, loadErr := loadArmedFileStrict(filePath)
		if loadErr != nil {
			continue
		}
		if armedFilename(sess.ConversationID) != name {
			continue
		}
		if isArmedGoalConfirmedStale(sess) {
			if rmErr := os.Remove(filePath); rmErr == nil {
				removed++
			}
		}
	}
	return removed
}

func isArmedGoalConfirmedStale(sess *ArmedSession) bool {
	if sess == nil {
		return false
	}
	if _, err := os.Lstat(sess.DBPath); errors.Is(err, os.ErrNotExist) {
		return true
	}
	st, err := OpenExistingForGoal(sess.DBPath, sess.GoalID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return true
		}
		return false
	}
	defer st.Close()
	g, err := st.GetGoal(sess.GoalID)
	if err != nil {
		return errors.Is(err, ErrNotFound)
	}
	if g.Status != StatusActive || g.RunGen != sess.RunGen || g.CurrentWave != sess.Wave {
		return true
	}
	w, err := st.GetWave(sess.GoalID, sess.Wave)
	if err != nil {
		return errors.Is(err, ErrNotFound)
	}
	if w == nil || w.Status != WaveActive || w.RunGen != sess.RunGen || w.ConversationID != sess.ConversationID {
		return true
	}
	return false
}
