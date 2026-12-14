//go:build windows

package store

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/windows"
)

var errSymlinkNotAllowed = errors.New("symlink not allowed")

func openNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	if linfo, lerr := os.Lstat(path); lerr == nil {
		if linfo.Mode()&os.ModeSymlink != 0 {
			return nil, &os.PathError{Op: "open", Path: path, Err: errSymlinkNotAllowed}
		}
	}
	f, err := os.OpenFile(path, flag, perm)
	if err != nil {
		return nil, err
	}
	finfo, serr := f.Stat()
	linfo, lerr := os.Lstat(path)
	if serr != nil || lerr != nil || linfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(linfo, finfo) {
		_ = f.Close()
		return nil, &os.PathError{Op: "open", Path: path, Err: errSymlinkNotAllowed}
	}
	return f, nil
}

func isSymlinkError(err error) bool {
	return errors.Is(err, errSymlinkNotAllowed) || errors.Is(err, windows.ERROR_CANT_RESOLVE_FILENAME)
}

func isNotDirError(err error) bool {
	return errors.Is(err, windows.ERROR_DIRECTORY)
}

func chmodDir0700(path string) error {
	_ = path
	return nil
}

func chmodFile0600(f *os.File) error {
	_ = f
	return nil
}

func checkDirOwnerAndMode(dir string, info os.FileInfo, strictPrivate bool) error {
	// Windows does not use POSIX chmod bits; symlink and IsDir validation are enforced by caller.
	_ = dir
	_ = info
	_ = strictPrivate
	return nil
}

func checkFileOwnerAndMode(path, label string, info os.FileInfo) error {
	// Windows does not use POSIX chmod bits; symlink and IsRegular validation are enforced by caller.
	_ = path
	_ = label
	_ = info
	return nil
}

func tightenSidecarMode0600(path string) {
	_ = path
}

func sameFileIdentity(a, b os.FileInfo) bool {
	return os.SameFile(a, b)
}

func statChangedPlatform(a, b os.FileInfo) bool {
	if !os.SameFile(a, b) {
		return true
	}
	sa, oka := a.Sys().(*syscall.Win32FileAttributeData)
	sb, okb := b.Sys().(*syscall.Win32FileAttributeData)
	if oka && okb {
		if sa.CreationTime != sb.CreationTime ||
			sa.LastWriteTime != sb.LastWriteTime ||
			sa.FileSizeHigh != sb.FileSizeHigh ||
			sa.FileSizeLow != sb.FileSizeLow ||
			sa.FileAttributes != sb.FileAttributes {
			return true
		}
	}
	return false
}
