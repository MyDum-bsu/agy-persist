package store

import (
	"strconv"
	"time"

	"golang.org/x/sys/windows"
)

// DurationSinceBoot calls GetTickCount64. Round to the nearest second to
// suppress timer tick jitter across processes; drift fails closed on recovery.
func CurrentBootID() (string, error) {
	if err := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetTickCount64").Find(); err != nil {
		return "", err
	}
	up := windows.DurationSinceBoot()
	boot := time.Now().Add(-up).Round(time.Second).Unix()
	if up <= 0 || boot <= 0 {
		return "", ErrInvalidWallLease
	}
	return strconv.FormatInt(boot, 10), nil
}
