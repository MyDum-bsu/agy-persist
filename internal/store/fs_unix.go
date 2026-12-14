//go:build unix

package store

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func openNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, flag|syscall.O_NOFOLLOW, perm)
}

func isSymlinkError(err error) bool {
	return errors.Is(err, syscall.ELOOP)
}

func isNotDirError(err error) bool {
	return errors.Is(err, syscall.ENOTDIR)
}

func chmodDir0700(path string) error {
	return os.Chmod(path, 0o700)
}

func chmodFile0600(f *os.File) error {
	return f.Chmod(0o600)
}

// ApplyPrivateFileACL enforces private owner-only permissions on an already-open file.
func ApplyPrivateFileACL(f *os.File) error {
	return chmodFile0600(f)
}

func workspaceIdentityKey(normPath string) (string, bool) {
	info, err := os.Stat(normPath)
	if err != nil {
		return "", false
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Ino != 0 {
		return fmt.Sprintf("unix-devino:%d:%d", uint64(st.Dev), uint64(st.Ino)), true
	}
	return "", false
}

func checkDirOwnerAndMode(dir string, info os.FileInfo, strictPrivate bool) error {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if st.Uid != uint32(os.Geteuid()) {
			return fmt.Errorf("%w: directory %s is owned by uid %d (expected %d)", ErrInvalidPath, dir, st.Uid, os.Geteuid())
		}
	}
	perm := info.Mode().Perm()
	if strictPrivate {
		if perm&0o077 != 0 {
			return fmt.Errorf("%w: private directory %s has unsafe mode %04o (expected 0700)", ErrInvalidPath, dir, perm)
		}
	} else {
		if perm&0o022 != 0 {
			return fmt.Errorf("%w: directory %s is group- or world-writable (%04o)", ErrInvalidPath, dir, perm)
		}
	}
	return nil
}

func checkFileOwnerAndMode(path, label string, info os.FileInfo) error {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%w: %s %s is owned by uid %d (expected %d)", ErrInvalidPath, label, path, st.Uid, os.Geteuid())
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%w: %s %s is group- or world-accessible (%04o; max 0600 required)", ErrInvalidPath, label, path, perm)
	}
	return nil
}

func tightenSidecarMode0600(path string) {
	// CRITICAL: NEVER open()+close() a live SQLite DB/WAL/SHM file from a process holding
	// an open SQLite connection — POSIX close() releases ALL fcntl locks held by the process
	// on that inode, causing other processes to unlink the active WAL/SHM out from under us!
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != uint32(os.Geteuid()) {
		return
	}
	if info.Mode().Perm() != 0o600 {
		_ = os.Chmod(path, 0o600)
	}
}

func sameFileIdentity(a, b os.FileInfo) bool {
	return os.SameFile(a, b)
}
