//go:build windows

package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const stillActiveExitCode uint32 = 259 // Win32 STILL_ACTIVE

var openJobObjectW = windows.NewLazySystemDLL("kernel32.dll").NewProc("OpenJobObjectW")

func terminateVerifier(ctx context.Context, snap ProcessSnapshot) error {
	if snap.JobName == "" {
		_, err := terminateVerifiedWindowsProcess(snap.VerifyPID, snap.VerifyPGID, snap.VerifyStartTicks)
		return err
	}
	const jobObjectTerminate, jobObjectQuery = 0x0008, 0x0004
	name, err := windows.UTF16PtrFromString(snap.JobName)
	if err != nil {
		return err
	}
	h, _, openErr := openJobObjectW.Call(jobObjectTerminate|windows.SYNCHRONIZE|jobObjectQuery, 0, uintptr(unsafe.Pointer(name)))
	if h == 0 {
		if errors.Is(openErr, windows.ERROR_FILE_NOT_FOUND) {
			return nil
		}
		return fmt.Errorf("OpenJobObjectW: %w", openErr)
	}
	job := windows.Handle(h)
	defer windows.CloseHandle(job)
	if err := windows.TerminateJobObject(job, 1); err != nil {
		return fmt.Errorf("TerminateJobObject: %w", err)
	}
	// Job handles are not reliably signaled on last process exit.
	for {
		var accounting struct {
			Times                                                            [4]int64
			PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses uint32
		}
		if err := windows.QueryInformationJobObject(job, windows.JobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&accounting)), uint32(unsafe.Sizeof(accounting)), nil); err != nil {
			return err
		}
		if accounting.ActiveProcesses == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
}

func queryWindowsProcessHandle(h windows.Handle) (alive bool, creationTicks string, err error) {
	var exitCode uint32
	if err := windows.GetExitCodeProcess(h, &exitCode); err != nil {
		return true, "", err
	}
	if exitCode != stillActiveExitCode {
		return false, "", os.ErrNotExist
	}
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return true, "", err
	}
	ns := creation.Nanoseconds()
	if ns <= 0 {
		return true, "", errors.New("invalid process creation time")
	}
	return true, strconv.FormatInt(ns, 10), nil
}

func queryWindowsProcess(pid int) (alive bool, creationTicks string, err error) {
	if pid <= 0 {
		return false, "", os.ErrNotExist
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return false, "", os.ErrNotExist
		}
		// Access denied or unexpected error: fail closed (do not assume dead).
		return true, "", err
	}
	defer windows.CloseHandle(h)
	return queryWindowsProcessHandle(h)
}

// ProcessStartTicks returns the Windows process creation timestamp (nanoseconds) as a decimal string
// for PID reuse verification. Returns "" (fail-closed) if the process is exited or inaccessible.
func ProcessStartTicks(pid int) string {
	alive, ticks, err := queryWindowsProcess(pid)
	if !alive || err != nil {
		return ""
	}
	return ticks
}

// ProcessIdentityAlive returns true iff pid is openable, STILL_ACTIVE, and its creation time matches expectedStartTicks.
func ProcessIdentityAlive(pid int, expectedStartTicks string) bool {
	if pid <= 0 || strings.TrimSpace(expectedStartTicks) == "" || expectedStartTicks == "0" {
		return false
	}
	alive, ticks, err := queryWindowsProcess(pid)
	return err == nil && alive && ticks == expectedStartTicks
}

// ProcessGroupAlive returns true if the tracked Windows process (pgid == leader PID) is still active
// or cannot be confirmed absent.
func ProcessGroupAlive(pgid int) bool {
	if pgid <= 0 {
		return false
	}
	alive, _, err := queryWindowsProcess(pgid)
	return alive || (err != nil && !errors.Is(err, os.ErrNotExist))
}

// IsProcessConfirmedDead returns true ONLY when pid is confirmed exited or replaced by a new process
// with a different creation timestamp. Returns false on uncertainty (e.g. access denied).
func IsProcessConfirmedDead(pid int, expectedStartTicks string) bool {
	if pid <= 0 {
		return true
	}
	alive, ticks, err := queryWindowsProcess(pid)
	if !alive || errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err != nil {
		return false
	}
	if expectedStartTicks != "" && ticks != expectedStartTicks {
		return true
	}
	return false
}

// InspectProcessGroup verifies whether the recorded process is absent (alive=false, owned=false, err=nil),
// live and confirmed to match expectedStartTicks (alive=true, owned=true, err=nil), or unresolved
// (err wrapping ErrUnresolvedProcessOwnership).
func InspectProcessGroup(pid, pgid int, expectedStartTicks string) (alive bool, owned bool, err error) {
	targetPID := pid
	if targetPID <= 0 {
		targetPID = pgid
	}
	if targetPID <= 0 {
		return false, false, nil
	}

	procAlive, ticks, qErr := queryWindowsProcess(targetPID)
	if !procAlive && errors.Is(qErr, os.ErrNotExist) {
		return false, false, nil
	}

	selfPID := os.Getpid()
	if targetPID == selfPID || pgid == selfPID {
		return true, false, fmt.Errorf("%w: recorded pid=%d pgid=%d collides with current process pid=%d", ErrUnresolvedProcessOwnership, pid, pgid, selfPID)
	}

	if strings.TrimSpace(expectedStartTicks) == "" || expectedStartTicks == "0" {
		return true, false, fmt.Errorf("%w: live process %d has no recorded start_ticks", ErrUnresolvedProcessOwnership, targetPID)
	}
	parsed, parseErr := strconv.ParseUint(expectedStartTicks, 10, 64)
	if parseErr != nil || parsed == 0 {
		return true, false, fmt.Errorf("%w: live process %d has invalid start_ticks %q", ErrUnresolvedProcessOwnership, targetPID, expectedStartTicks)
	}

	if qErr != nil {
		return true, false, fmt.Errorf("%w: inspect process %d: %v", ErrUnresolvedProcessOwnership, targetPID, qErr)
	}
	if ticks != expectedStartTicks {
		return true, false, fmt.Errorf("%w: live process %d has start_ticks=%q (expected %q)", ErrUnresolvedProcessOwnership, targetPID, ticks, expectedStartTicks)
	}
	return true, true, nil
}

func terminateVerifiedWindowsProcess(pid, pgid int, expectedStartTicks string) (bool, error) {
	alive, owned, err := InspectProcessGroup(pid, pgid, expectedStartTicks)
	if err != nil {
		return false, err
	}
	if !alive {
		return false, nil
	}
	if !owned {
		return false, fmt.Errorf("%w: process %d ownership could not be confirmed", ErrUnresolvedProcessOwnership, pid)
	}

	targetPID := pid
	if targetPID <= 0 {
		targetPID = pgid
	}
	h, err := windows.OpenProcess(
		windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE,
		false,
		uint32(targetPID),
	)
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return false, nil
		}
		return false, fmt.Errorf("%w: open process %d for termination: %v", ErrUnresolvedProcessOwnership, targetPID, err)
	}
	defer windows.CloseHandle(h)

	// Re-verify process identity on the held handle before terminating to prevent PID reuse races.
	stillAlive, ticks, qErr := queryWindowsProcessHandle(h)
	if !stillAlive && errors.Is(qErr, os.ErrNotExist) {
		return false, nil
	}
	if qErr != nil {
		return false, fmt.Errorf("%w: re-verify process %d before terminate: %v", ErrUnresolvedProcessOwnership, targetPID, qErr)
	}
	if ticks != expectedStartTicks {
		return false, fmt.Errorf("%w: process %d recycled before terminate (start_ticks=%q expected=%q)", ErrUnresolvedProcessOwnership, targetPID, ticks, expectedStartTicks)
	}

	if err := windows.TerminateProcess(h, 1); err != nil {
		// Re-check if process exited concurrently.
		if sAlive, _, _ := queryWindowsProcessHandle(h); !sAlive {
			return true, nil
		}
		return false, fmt.Errorf("TerminateProcess(%d): %w", targetPID, err)
	}
	waitRes, _ := windows.WaitForSingleObject(h, 2000)
	if waitRes == windows.WAIT_OBJECT_0 {
		return true, nil
	}
	if sAlive, _, _ := queryWindowsProcessHandle(h); sAlive {
		return true, fmt.Errorf("process %d did not exit after TerminateProcess", targetPID)
	}
	return true, nil
}

// TerminateProcessGroup verifies process identity via ProcessStartTicks before calling TerminateProcess.
// Never terminates an unverified or recycled PID.
func TerminateProcessGroup(pid, pgid int, expectedStartTicks string, grace time.Duration) (bool, error) {
	_ = grace
	return terminateVerifiedWindowsProcess(pid, pgid, expectedStartTicks)
}

// ForceTerminateProcessGroup verifies process identity and forcibly terminates the target process.
func ForceTerminateProcessGroup(pid, pgid int, expectedStartTicks string) (bool, error) {
	return terminateVerifiedWindowsProcess(pid, pgid, expectedStartTicks)
}

// TerminateOwnedProcessGroup terminates a process directly spawned by this process and confirms exit.
func TerminateOwnedProcessGroup(pgid int, grace time.Duration) error {
	_ = grace
	if pgid <= 0 || pgid == os.Getpid() {
		return nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pgid))
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil
		}
		return fmt.Errorf("open owned process %d: %w", pgid, err)
	}
	defer windows.CloseHandle(h)
	if alive, _, _ := queryWindowsProcessHandle(h); !alive {
		return nil
	}
	if err := windows.TerminateProcess(h, 1); err != nil {
		if alive, _, _ := queryWindowsProcessHandle(h); !alive {
			return nil
		}
		return fmt.Errorf("TerminateProcess owned %d: %w", pgid, err)
	}
	waitRes, _ := windows.WaitForSingleObject(h, 2000)
	if waitRes == windows.WAIT_OBJECT_0 {
		return nil
	}
	if alive, _, _ := queryWindowsProcessHandle(h); alive {
		return fmt.Errorf("owned process %d did not exit after TerminateProcess", pgid)
	}
	return nil
}

// SignalGoalProcesses terminates verified live supervisor, child, and verify processes on pause/cancel.
func SignalGoalProcesses(snap ProcessSnapshot) bool {
	signaled := false
	selfPID := os.Getpid()

	tryTerminate := func(pid, pgid int, ticks string) {
		if pid <= 0 || pid == selfPID || strings.TrimSpace(ticks) == "" {
			return
		}
		if killed, err := terminateVerifiedWindowsProcess(pid, pgid, ticks); err == nil && killed {
			signaled = true
		}
	}

	tryTerminate(snap.SupervisorPID, snap.SupervisorPGID, snap.SupervisorStartTicks)
	tryTerminate(snap.ChildPID, snap.ChildPGID, snap.ChildStartTicks)
	tryVerifier := func(pid, pgid int, ticks, name string) {
		if name == "" {
			tryTerminate(pid, pgid, ticks)
			return
		}
		if TerminateVerifyProcess(context.Background(), ProcessSnapshot{VerifyPID: pid, VerifyPGID: pgid, VerifyStartTicks: ticks, JobName: name}) == nil {
			signaled = true
		}
	}
	tryVerifier(snap.VerifyPID, snap.VerifyPGID, snap.VerifyStartTicks, snap.JobName)
	for _, sv := range snap.StopVerifiers {
		tryVerifier(sv.PID, sv.PGID, sv.StartTicks, sv.JobName)
	}
	return signaled
}
