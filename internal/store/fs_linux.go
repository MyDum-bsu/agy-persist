//go:build linux

package store

import (
	"os"
	"path/filepath"
	"syscall"
)

func canonicalizeExistingPath(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	return filepath.Clean(resolved), nil
}

func isPathCaseInsensitive(path string) bool {
	_ = path
	return false
}

func statChangedPlatform(a, b os.FileInfo) bool {
	sa, oka := a.Sys().(*syscall.Stat_t)
	sb, okb := b.Sys().(*syscall.Stat_t)
	if oka && okb {
		if sa.Dev != sb.Dev || sa.Ino != sb.Ino || sa.Ctim != sb.Ctim || sa.Mtim != sb.Mtim {
			return true
		}
	}
	return false
}
