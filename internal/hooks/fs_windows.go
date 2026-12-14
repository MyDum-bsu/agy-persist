//go:build windows

package hooks

import (
	"fmt"
	"os"

	"agy-persist/internal/store"
)

func openExclusivePrivateFile(path string) (*os.File, error) {
	if linfo, lerr := os.Lstat(path); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: masked log path %s must not be a symlink", store.ErrInvalidPath, path)
	}
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
}

func chmodPrivateFile(f *os.File) error {
	return store.ApplyPrivateFileACL(f)
}
