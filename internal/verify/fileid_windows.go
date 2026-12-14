//go:build windows

package verify

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

type fileID struct {
	volSerial uint32
	idxHigh   uint32
	idxLow    uint32
}

func rootedFileID(root *os.Root, rel string, _ os.FileInfo) (fileID, bool) {
	if root == nil {
		return fileID{}, false
	}
	f, err := root.Open(rel)
	if err != nil {
		return fileID{}, false
	}
	defer f.Close()

	var bhfi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &bhfi); err != nil {
		return fileID{}, false
	}
	return fileID{
		volSerial: bhfi.VolumeSerialNumber,
		idxHigh:   bhfi.FileIndexHigh,
		idxLow:    bhfi.FileIndexLow,
	}, true
}

func isSymlinkLoopError(err error) bool {
	return errors.Is(err, windows.ERROR_CANT_RESOLVE_FILENAME) || errors.Is(err, syscall.ELOOP)
}
