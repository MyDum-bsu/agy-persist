//go:build unix

package hooks

import (
	"os"
	"syscall"
)

func openExclusivePrivateFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
}

func chmodPrivateFile(f *os.File) error {
	return f.Chmod(0o600)
}
