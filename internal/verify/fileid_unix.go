//go:build unix

package verify

import (
	"errors"
	"os"
	"syscall"
)

type fileID struct {
	dev uint64
	ino uint64
}

func rootedFileID(_ *os.Root, _ string, info os.FileInfo) (fileID, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return fileID{}, false
	}
	return fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}, true
}

func isSymlinkLoopError(err error) bool {
	return errors.Is(err, syscall.ELOOP)
}
