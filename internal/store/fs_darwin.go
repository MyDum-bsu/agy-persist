//go:build darwin

package store

import (
	"os"
	"syscall"
)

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
