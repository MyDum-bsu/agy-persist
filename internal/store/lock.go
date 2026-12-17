package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// ErrWorkspaceLocked indicates another active supervisor already holds the exclusive workspace lock.
var ErrWorkspaceLocked = errors.New("workspace is locked by another active agy-persistent supervisor")

// WorkspaceLock holds an OS-level exclusive lock for a normalized workspace path.
type WorkspaceLock struct {
	file     *os.File
	identity *os.File // Optional v0.2 device/inode alias lock, acquired second.
	path     string
	cwd      string
}

// NormalizeWorkspacePath resolves symlinks and canonical filesystem case (including via deepest
// existing ancestor, using F_GETPATH on macOS) into a canonical path for locking, containment,
// and workspace matching.
func NormalizeWorkspacePath(cwd string) (string, error) {
	abs, err := filepath.Abs(cwd)
	if err != nil {
		return "", fmt.Errorf("abs cwd: %w", err)
	}
	abs = filepath.Clean(abs)
	if resolved, err := canonicalizeExistingPath(abs); err == nil {
		return filepath.Clean(resolved), nil
	}
	cur := abs
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := canonicalizeExistingPath(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...)), nil
		}
	}
}

func sameNormalizedPath(a, b string, caseInsensitive bool) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if caseInsensitive {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

// SameWorkspacePath returns true when two workspace paths refer to the same filesystem object
// (via OS filesystem identity when both exist, falling back to canonicalized case-aware comparison).
func SameWorkspacePath(a, b string) bool {
	if ia, ea := os.Stat(a); ea == nil {
		if ib, eb := os.Stat(b); eb == nil {
			return os.SameFile(ia, ib)
		}
	}
	na, ea := NormalizeWorkspacePath(a)
	if ea != nil {
		na = filepath.Clean(a)
	}
	nb, eb := NormalizeWorkspacePath(b)
	if eb != nil {
		nb = filepath.Clean(b)
	}
	caseInsensitive := runtime.GOOS == "windows" || isPathCaseInsensitive(na) || isPathCaseInsensitive(nb)
	return sameNormalizedPath(na, nb, caseInsensitive)
}

func pathWithinNormalizedDir(normTarget, normDir string, caseInsensitive bool) bool {
	volTarget := filepath.VolumeName(normTarget)
	volDir := filepath.VolumeName(normDir)
	if (volTarget != "" || volDir != "") && !strings.EqualFold(volTarget, volDir) {
		return false
	}
	cmpDir, cmpTarget := normDir, normTarget
	if caseInsensitive {
		cmpDir = strings.ToLower(cmpDir)
		cmpTarget = strings.ToLower(cmpTarget)
	}
	rel, err := filepath.Rel(cmpDir, cmpTarget)
	if err != nil {
		return true
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// PathWithinDir returns true when targetPath is equal to or inside dirPath after canonicalization
// and filesystem-identity ancestor inspection (preventing case-insensitive or alias bypasses).
// Fails closed (returns true) if either path cannot be normalized.
func PathWithinDir(targetPath, dirPath string) bool {
	normTarget, err1 := NormalizeWorkspacePath(targetPath)
	normDir, err2 := NormalizeWorkspacePath(dirPath)
	if err1 != nil || err2 != nil {
		return true
	}
	// Primary check: walk targetPath ancestors comparing real OS filesystem identity (dev, ino / vol, file index).
	if dirInfo, err := os.Stat(normDir); err == nil {
		cur := normTarget
		for {
			if curInfo, cErr := os.Stat(cur); cErr == nil && os.SameFile(curInfo, dirInfo) {
				return true
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			cur = parent
		}
	}
	caseInsensitive := runtime.GOOS == "windows" || isPathCaseInsensitive(normDir) || isPathCaseInsensitive(normTarget)
	return pathWithinNormalizedDir(normTarget, normDir, caseInsensitive)
}

func workspaceLockKey(normCwd string) string {
	if idKey, ok := workspaceIdentityKey(normCwd); ok {
		return idKey
	}
	if runtime.GOOS == "windows" || isPathCaseInsensitive(normCwd) {
		return strings.ToLower(normCwd)
	}
	return normCwd
}

// AcquireWorkspaceLock acquires a non-blocking exclusive lock stored under the absolute private
// state locks directory (<stateDir>/locks/<sha256(normCwd)>.lock), never inside cwd and never
// falling back to a relative path.
func AcquireWorkspaceLock(cwd string) (*WorkspaceLock, error) {
	lockDir, stateDir, err := resolveLockDir()
	if err != nil {
		return nil, fmt.Errorf("resolve locks dir: %w", err)
	}
	return acquireWorkspaceLock(nil, stateDir, lockDir, cwd)
}

// Lock order: workspace, conversation, verifier gate, SQLite. nil ctx is
// reserved for the legacy single-try AcquireWorkspaceLock adapter.
func pollFileLock(ctx context.Context, try func() (*os.File, error)) (*os.File, error) {
	if ctx == nil {
		return try()
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f, err := try()
		if err == nil && ctx.Err() != nil {
			_ = f.Close()
			return nil, ctx.Err()
		}
		if !errors.Is(err, ErrWorkspaceLocked) {
			return f, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
}

func validateStatePath(stateDir string) error {
	if !filepath.IsAbs(stateDir) || hasDotDotSegment(stateDir) || strings.TrimSpace(stateDir) != stateDir {
		return fmt.Errorf("%w: state directory must be a clean absolute path", ErrInvalidPath)
	}
	return nil
}

func privateSubdir(stateDir, name string) (string, error) {
	if err := validateStatePath(stateDir); err != nil {
		return "", err
	}
	dir := filepath.Join(stateDir, name)
	for _, p := range []string{stateDir, dir} {
		if err := CreateMissingDirs0700(p); err != nil {
			return "", err
		}
		if err := ValidatePrivateDir(p, true); err != nil {
			return "", err
		}
	}
	return dir, nil
}

func AcquireWorkspaceLockContext(ctx context.Context, stateDir, cwd string) (*WorkspaceLock, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := validateStatePath(stateDir); err != nil {
		return nil, err
	}
	return acquireWorkspaceLock(ctx, stateDir, filepath.Join(stateDir, "locks"), cwd)
}

// AcquireVerifyGateLockContext serializes final release against revoke+kill.
func AcquireVerifyGateLockContext(ctx context.Context, stateDir, goalID string) (*WorkspaceLock, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if goalID == "" {
		return nil, ErrInvalidPath
	}
	dir, err := privateSubdir(stateDir, "locks")
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "gate-"+armedHashHex(goalID)+".lock")
	f, err := pollFileLock(ctx, func() (*os.File, error) { return openAndLockArmedFile(path) })
	if err != nil {
		return nil, err
	}
	return &WorkspaceLock{file: f, path: path}, nil
}

func acquireWorkspaceLock(ctx context.Context, stateDir, lockDir, cwd string) (*WorkspaceLock, error) {
	if strings.TrimSpace(cwd) == "" {
		return nil, ErrInvalidPath
	}
	normCwd, err := NormalizeWorkspacePath(cwd)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(lockDir) {
		return nil, fmt.Errorf("%w: locks directory must be absolute (%q)", ErrInvalidPath, lockDir)
	}
	if PathWithinDir(lockDir, normCwd) {
		return nil, fmt.Errorf("%w: workspace locks directory %s must be outside workspace %s", ErrInvalidPath, lockDir, normCwd)
	}

	if stateDir != "" {
		if err := CreateMissingDirs0700(stateDir); err != nil {
			return nil, fmt.Errorf("create state dir: %w", err)
		}
		if err := ValidatePrivateDir(stateDir, true); err != nil {
			return nil, fmt.Errorf("validate state dir: %w", err)
		}
	}
	if err := CreateMissingDirs0700(lockDir); err != nil {
		return nil, fmt.Errorf("create locks dir: %w", err)
	}
	if err := ValidatePrivateDir(lockDir, true); err != nil {
		return nil, fmt.Errorf("validate locks dir: %w", err)
	}

	// Keep the path lock stable even if the final directory is created after
	// acquisition. Keep compatibility with existing v0.2 identity locks too.
	lockPath := filepath.Join(lockDir, armedHashHex(normCwd)+".lock")
	f, err := pollFileLock(ctx, func() (*os.File, error) { return openAndLockWorkspaceFile(lockPath, normCwd) })
	if err != nil {
		return nil, err
	}
	var identity *os.File
	if key := workspaceLockKey(normCwd); key != normCwd {
		aliasPath := filepath.Join(lockDir, armedHashHex(key)+".lock")
		identity, err = pollFileLock(ctx, func() (*os.File, error) { return openAndLockWorkspaceFile(aliasPath, normCwd) })
		if err != nil {
			_ = f.Close()
			return nil, err
		}
	}

	// Best-effort diagnostic metadata inside the held lock file.
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = fmt.Fprintf(f, "pid=%d\ncwd=%s\n", os.Getpid(), normCwd)

	return &WorkspaceLock{
		file:     f,
		identity: identity,
		path:     lockPath,
		cwd:      normCwd,
	}, nil
}

// Path returns the private lock file path.
func (l *WorkspaceLock) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Release unlocks and closes the workspace lock file without unlinking it (avoiding lock unlink races).
func (l *WorkspaceLock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	f := l.file
	l.file = nil
	var err error
	if l.identity != nil {
		err = errors.Join(unlockWorkspaceFile(l.identity), l.identity.Close())
		l.identity = nil
	}
	return errors.Join(err, unlockWorkspaceFile(f), f.Close())
}
