//go:build windows

package mcp

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"agy-persist/internal/store"
	"golang.org/x/sys/windows"
)

func configureDetached(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
		HideWindow:    true,
	}
}

func openPrivateAppendLog(path string) (*os.File, error) {
	if linfo, lerr := os.Lstat(path); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: run log %s must not be a symlink", store.ErrInvalidPath, path)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	finfo, serr := f.Stat()
	linfo, lerr := os.Lstat(path)
	if serr != nil || lerr != nil || linfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(linfo, finfo) || !finfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: run log %s must be a regular non-symlink file", store.ErrInvalidPath, path)
	}
	if err := store.ApplyPrivateFileACL(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("apply private ACL to run log %s: %w", path, err)
	}
	return f, nil
}
