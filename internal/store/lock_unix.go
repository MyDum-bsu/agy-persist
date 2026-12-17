//go:build unix

package store

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func openAndLockWorkspaceFile(lockPath, normCwd string) (*os.File, error) {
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
	return f, nil
}

func openAndLockArmedFile(lockPath string) (*os.File, error) {
	f, err := openNoFollow(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err == nil {
		if chmodErr := chmodFile0600(f); chmodErr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("chmod armed lock %s: %w", lockPath, chmodErr)
		}
	} else if errors.Is(err, os.ErrExist) {
		f, err = openNoFollow(lockPath, os.O_RDWR, 0)
		if err != nil {
			if isSymlinkError(err) {
				return nil, fmt.Errorf("%w: armed lock %s must not be a symlink", ErrInvalidPath, lockPath)
			}
			return nil, fmt.Errorf("open armed lock %s: %w", lockPath, err)
		}
		info, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("stat armed lock %s: %w", lockPath, statErr)
		}
		if !info.Mode().IsRegular() {
			_ = f.Close()
			return nil, fmt.Errorf("%w: armed lock %s is not a regular file", ErrInvalidPath, lockPath)
		}
		if secErr := checkFileOwnerAndMode(lockPath, "armed lock", info); secErr != nil {
			_ = f.Close()
			return nil, secErr
		}
	} else if isSymlinkError(err) {
		return nil, fmt.Errorf("%w: armed lock %s must not be a symlink", ErrInvalidPath, lockPath)
	} else {
		return nil, fmt.Errorf("open armed lock %s: %w", lockPath, err)
	}

	for {
		flockErr := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if flockErr == nil {
			return f, nil
		}
		if errors.Is(flockErr, syscall.EINTR) {
			continue
		}
		_ = f.Close()
		if errors.Is(flockErr, syscall.EWOULDBLOCK) || errors.Is(flockErr, syscall.EAGAIN) {
			return nil, ErrWorkspaceLocked
		}
		return nil, fmt.Errorf("flock armed lock %s: %w", lockPath, flockErr)
	}
}

func unlockWorkspaceFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
