//go:build windows

package verify

import (
	"errors"
	"os"
	"syscall"
)

type fileID struct {
	volSerial uint32
	idxHigh   uint32
	idxLow    uint32
}

const rootedReadFlags = os.O_RDONLY

func rootedFileID(f *os.File, _ os.FileInfo) (fileID, error) {
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &info); err != nil {
		return fileID{}, err
	}
	return fileID{info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow}, nil
}

func isSymlinkLoopError(err error) bool {
	const errorCantResolveFilename syscall.Errno = 1921
	return errors.Is(err, errorCantResolveFilename) || errors.Is(err, syscall.ELOOP)
}
