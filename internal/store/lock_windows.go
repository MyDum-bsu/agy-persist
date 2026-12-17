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
	f, err := OpenPrivateFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err != nil {
		if isSymlinkError(err) {
			return nil, fmt.Errorf("%w: workspace lock %s must not be a symlink", ErrInvalidPath, lockPath)
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("open workspace lock %s: %w", lockPath, err)
		}
		f, err = openNoFollow(lockPath, os.O_RDWR, 0)
		if err != nil {
			if isSymlinkError(err) {
				return nil, fmt.Errorf("%w: workspace lock %s must not be a symlink", ErrInvalidPath, lockPath)
			}
			return nil, fmt.Errorf("open workspace lock %s: %w", lockPath, err)
		}
		info, statErr := f.Stat()
		if statErr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("stat workspace lock: %w", statErr)
		}
		if !info.Mode().IsRegular() {
			_ = f.Close()
			return nil, fmt.Errorf("%w: workspace lock %s is not a regular file", ErrInvalidPath, lockPath)
		}
		if secErr := checkFileOwnerAndMode(lockPath, "workspace lock", info); secErr != nil {
			_ = f.Close()
			return nil, secErr
		}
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

func openAndLockArmedFile(lockPath string) (*os.File, error) {
	f, err := OpenPrivateFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err != nil {
		if isSymlinkError(err) {
			return nil, fmt.Errorf("%w: armed lock %s must not be a symlink", ErrInvalidPath, lockPath)
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("open armed lock %s: %w", lockPath, err)
		}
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
			return nil, fmt.Errorf("%w: armed lock %s must be a regular non-symlink file", ErrInvalidPath, lockPath)
		}
		if secErr := checkFileOwnerAndMode(lockPath, "armed lock", info); secErr != nil {
			_ = f.Close()
			return nil, secErr
		}
	}

	ol := &windows.Overlapped{Offset: windowsLockOffset}
	if err := windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0,
		1,
		0,
		ol,
	); err != nil {
		_ = f.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, ErrWorkspaceLocked
		}
		return nil, fmt.Errorf("LockFileEx armed lock %s: %w", lockPath, err)
	}
	return f, nil
}

func unlockWorkspaceFile(f *os.File) error {
	ol := &windows.Overlapped{Offset: windowsLockOffset}
	return windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, ol)
}
