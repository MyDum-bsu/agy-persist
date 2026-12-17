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

// A concurrent replacement with a FIFO must not block the rooted open.
const rootedReadFlags = os.O_RDONLY | syscall.O_NONBLOCK

func rootedFileID(_ *os.File, info os.FileInfo) (fileID, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return fileID{}, errors.New("directory identity unavailable")
	}
	return fileID{dev: uint64(st.Dev), ino: uint64(st.Ino)}, nil
}

func isSymlinkLoopError(err error) bool {
	return errors.Is(err, syscall.ELOOP)
}
