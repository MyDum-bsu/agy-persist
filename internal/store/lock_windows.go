//go:build windows

package store

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

const windowsLockOffset uint32 = 0x40000000

func openAndLockWorkspaceFile(lockPath, normCwd string) (*os.File, error) {
	if linfo, lerr := os.Lstat(lockPath); lerr == nil {
		if linfo.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: workspace lock %s must not be a symlink", ErrInvalidPath, lockPath)
		}
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open workspace lock %s: %w", lockPath, err)
	}

	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat workspace lock: %w", err)
	}
	linfo, lerr := os.Lstat(lockPath)
	if lerr != nil || linfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(linfo, info) {
		_ = f.Close()
		return nil, fmt.Errorf("%w: workspace lock %s must not be a symlink", ErrInvalidPath, lockPath)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("workspace lock %s is not a regular file", lockPath)
	}

	ol := &windows.Overlapped{Offset: windowsLockOffset}
	err = windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0,
		1,
		0,
		ol,
	)
	if err != nil {
		_ = f.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, fmt.Errorf("%w (%s)", ErrWorkspaceLocked, normCwd)
		}
		return nil, fmt.Errorf("LockFileEx %s: %w", lockPath, err)
	}
	return f, nil
}

func unlockWorkspaceFile(f *os.File) error {
	ol := &windows.Overlapped{Offset: windowsLockOffset}
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
}
