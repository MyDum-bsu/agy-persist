package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ErrWorkspaceLocked indicates another active supervisor already holds the exclusive workspace lock.
var ErrWorkspaceLocked = errors.New("workspace is locked by another active agy-persist supervisor")

// WorkspaceLock holds an OS-level exclusive lock for a normalized workspace path.
type WorkspaceLock struct {
	file *os.File
	path string
	cwd  string
}

// NormalizeWorkspacePath resolves symlinks (including via deepest existing ancestor) and cleans
// path into a canonical path for locking, containment checks, and matching.
func NormalizeWorkspacePath(cwd string) (string, error) {
	abs, err := filepath.Abs(cwd)
	if err != nil {
		return "", fmt.Errorf("abs cwd: %w", err)
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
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
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...)), nil
		}
	}
}

// SameWorkspacePath returns true when two normalized workspace paths refer to the same directory
// (case-insensitive on Windows, exact match on Unix).
func SameWorkspacePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

// PathWithinDir returns true when targetPath is equal to or inside dirPath after canonicalization.
// Fails closed (returns true) if either path cannot be normalized.
func PathWithinDir(targetPath, dirPath string) bool {
	normTarget, err1 := NormalizeWorkspacePath(targetPath)
	normDir, err2 := NormalizeWorkspacePath(dirPath)
	if err1 != nil || err2 != nil {
		return true
	}
	volTarget := filepath.VolumeName(normTarget)
	volDir := filepath.VolumeName(normDir)
	if (volTarget != "" || volDir != "") && !strings.EqualFold(volTarget, volDir) {
		return false
	}
	cmpDir, cmpTarget := normDir, normTarget
	if runtime.GOOS == "windows" {
		cmpDir = strings.ToLower(cmpDir)
		cmpTarget = strings.ToLower(cmpTarget)
	}
	rel, err := filepath.Rel(cmpDir, cmpTarget)
	if err != nil {
		return true
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// AcquireWorkspaceLock acquires a non-blocking exclusive lock stored under the absolute private
// state locks directory (<stateDir>/locks/<sha256(normCwd)>.lock), never inside cwd and never
// falling back to a relative path.
func AcquireWorkspaceLock(cwd string) (*WorkspaceLock, error) {
	normCwd, err := NormalizeWorkspacePath(cwd)
	if err != nil {
		return nil, err
	}

	lockDir, stateDir, err := resolveLockDir()
	if err != nil {
		return nil, fmt.Errorf("resolve locks dir: %w", err)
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

	hashInput := normCwd
	if runtime.GOOS == "windows" {
		hashInput = strings.ToLower(normCwd)
	}
	sum := sha256.Sum256([]byte(hashInput))
	lockPath := filepath.Join(lockDir, hex.EncodeToString(sum[:])+".lock")

	f, err := openAndLockWorkspaceFile(lockPath, normCwd)
	if err != nil {
		return nil, err
	}

	// Best-effort diagnostic metadata inside the held lock file.
	_ = f.Truncate(0)
	_, _ = f.Seek(0, 0)
	_, _ = fmt.Fprintf(f, "pid=%d\ncwd=%s\n", os.Getpid(), normCwd)

	return &WorkspaceLock{
		file: f,
		path: lockPath,
		cwd:  normCwd,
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
	unlockErr := unlockWorkspaceFile(f)
	closeErr := f.Close()
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}
