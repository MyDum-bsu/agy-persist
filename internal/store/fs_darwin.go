//go:build darwin

package store

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	// _PC_CASE_SENSITIVE from macOS <sys/unistd.h> (returns 1 on case-sensitive volumes, 0 on case-insensitive APFS/HFS+).
	darwinPCCaseSensitive = 11
	darwinMaxPathLen      = 1024
)

func darwinGetPath(path string) (string, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		fd, err = unix.Open(path, unix.O_EVTONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return "", err
		}
	}
	defer unix.Close(fd)

	var buf [darwinMaxPathLen]byte
	_, _, errno := syscall.Syscall(unix.SYS_FCNTL, uintptr(fd), uintptr(unix.F_GETPATH), uintptr(unsafe.Pointer(&buf[0])))
	if errno != 0 {
		return "", errno
	}
	got := unix.ByteSliceToString(buf[:])
	if got == "" || !filepath.IsAbs(got) {
		return "", errors.New("F_GETPATH returned invalid path")
	}
	cleanGot := filepath.Clean(got)
	inInfo, err1 := os.Stat(path)
	gotInfo, err2 := os.Stat(cleanGot)
	if err1 != nil || err2 != nil || !os.SameFile(inInfo, gotInfo) {
		return "", errors.New("F_GETPATH identity mismatch")
	}
	return cleanGot, nil
}

// canonicalizeExistingPath resolves symlinks AND canonical on-disk filesystem case on macOS
// via fcntl(fd, F_GETPATH) so differently cased APFS/HFS+ aliases map to the exact same path.
func canonicalizeExistingPath(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	cleanResolved := filepath.Clean(resolved)
	if realPath, fErr := darwinGetPath(cleanResolved); fErr == nil && realPath != "" {
		return realPath, nil
	}
	return cleanResolved, nil
}

// isPathCaseInsensitive queries macOS pathconf(_PC_CASE_SENSITIVE) on the deepest existing
// ancestor of path, failing closed (true) on darwin when indeterminate.
func isPathCaseInsensitive(path string) bool {
	cur := filepath.Clean(path)
	for {
		if _, err := os.Lstat(cur); err == nil {
			val, pErr := unix.Pathconf(cur, darwinPCCaseSensitive)
			if pErr == nil {
				return val == 0
			}
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return true
		}
		cur = parent
	}
}

func statChangedPlatform(a, b os.FileInfo) bool {
	sa, oka := a.Sys().(*syscall.Stat_t)
	sb, okb := b.Sys().(*syscall.Stat_t)
	if oka && okb {
		if sa.Dev != sb.Dev || sa.Ino != sb.Ino || sa.Ctimespec != sb.Ctimespec || sa.Mtimespec != sb.Mtimespec {
			return true
		}
	}
	return false
}
