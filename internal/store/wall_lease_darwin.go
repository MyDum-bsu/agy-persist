package store

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func CurrentBootID() (string, error) {
	boot, err := unix.SysctlTimeval("kern.boottime")
	if err != nil {
		return "", err
	}
	if boot == nil || boot.Sec <= 0 {
		return "", ErrInvalidWallLease
	}
	return fmt.Sprintf("%d.%06d", boot.Sec, boot.Usec), nil
}
