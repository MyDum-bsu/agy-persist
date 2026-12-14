//go:build linux

package store

import (
	"os"
	"syscall"
)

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
