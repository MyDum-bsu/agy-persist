package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ErrWorkspaceLocked indicates another active supervisor already holds the exclusive workspace lock.
var ErrWorkspaceLocked = errors.New("workspace is locked by another active agy-persist supervisor")

// WorkspaceLock holds an OS-level exclusive flock for a normalized workspace path.
type WorkspaceLock struct {
	file *os.File
	path string
	cwd  string
}

// NormalizeWorkspacePath resolves symlinks and cleans cwd into a canonical path for locking and matching.
func NormalizeWorkspacePath(cwd string) (string, error) {
	abs, err := filepath.Abs(cwd)
	if err != nil {
		return "", fmt.Errorf("abs cwd: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	return filepath.Clean(abs), nil
}

// AcquireWorkspaceLock acquires a non-blocking exclusive flock stored under the private 0700
// state locks directory (~/.local/state/agy-persist/locks/<sha256(normCwd)>.lock), never inside cwd.
func AcquireWorkspaceLock(cwd string) (*WorkspaceLock, error) {
	normCwd, err := NormalizeWorkspacePath(cwd)
	if err != nil {
		return nil, err
	}

	lockDir := filepath.Join(DefaultStateDir(), "locks")
	if err := CreateMissingDirs0700(lockDir); err != nil {
		return nil, fmt.Errorf("create locks dir: %w", err)
	}
	if err := ValidatePrivateDir(lockDir, true); err != nil {
		return nil, fmt.Errorf("validate locks dir: %w", err)
	}

	sum := sha256.Sum256([]byte(normCwd))
	lockPath := filepath.Join(lockDir, hex.EncodeToString(sum[:])+".lock")

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open workspace lock %s: %w", lockPath, err)
	}

	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat workspace lock: %w", err)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("workspace lock %s is not a regular file", lockPath)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		_ = f.Close()
		return nil, fmt.Errorf("workspace lock %s is not owned by current user", lockPath)
	}
	_ = f.Chmod(0o600)

	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, fmt.Errorf("%w (%s)", ErrWorkspaceLocked, normCwd)
		}
		return nil, fmt.Errorf("flock %s: %w", lockPath, err)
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

// Release unlocks and closes the workspace lock file without unlinking it (avoiding flock unlink races).
func (l *WorkspaceLock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	f := l.file
	l.file = nil
	unlockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	closeErr := f.Close()
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}
