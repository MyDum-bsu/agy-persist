//go:build windows

package mcp

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"agy-persistent/internal/store"
	"golang.org/x/sys/windows"
)

func configureDetached(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
		HideWindow:    true,
	}
}

func openPrivateAppendLog(path string) (*os.File, error) {
	f, err := store.OpenPrivateFile(path, os.O_CREATE|os.O_EXCL|os.O_APPEND|os.O_WRONLY)
	if err == nil {
		return f, nil
	}
	if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	f, err = store.OpenPrivateFile(path, os.O_APPEND|os.O_WRONLY)
	if err != nil {
		return nil, err
	}
	finfo, serr := f.Stat()
	linfo, lerr := os.Lstat(path)
	if serr != nil || lerr != nil || linfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(linfo, finfo) || !finfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: run log %s must be a regular non-symlink file", store.ErrInvalidPath, path)
	}
	if err := store.ValidatePrivateFile(path, "run log"); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
