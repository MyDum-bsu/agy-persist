package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ErrUnresolvedProcessOwnership indicates a process group is still alive (or could not be confirmed
// absent via ESRCH), while /proc identity inspection could not safely confirm ownership.
// Callers MUST NOT signal an unverified group and MUST refuse recovery/resume on uncertainty.
var ErrUnresolvedProcessOwnership = errors.New("live process group ownership could not be verified")

var procFSRoot = "/proc"

// ProcessSnapshot records process identities associated with a running goal/wave.
type ProcessSnapshot struct {
	SupervisorPID        int
	SupervisorPGID       int
	SupervisorStartTicks string
	ChildPID             int
	ChildPGID            int
	ChildStartTicks      string
	VerifyPID            int
	VerifyPGID           int
	VerifyStartTicks     string
}

type procStatInfo struct {
	pgrp       int
	startTicks string
}

func readProcStatErr(pid int) (procStatInfo, error) {
	if pid <= 0 {
		return procStatInfo{}, os.ErrNotExist
	}
	data, err := os.ReadFile(filepath.Join(procFSRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return procStatInfo{}, err
	}
	s := string(data)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return procStatInfo{}, fmt.Errorf("malformed /proc/%d/stat", pid)
	}
	fields := strings.Fields(s[idx+2:])
	// After ") ": index 0 is field 3 (state), index 2 is field 5 (pgrp), index 19 is field 22 (starttime).
	if len(fields) < 20 {
		return procStatInfo{}, fmt.Errorf("short /proc/%d/stat (%d fields)", pid, len(fields))
	}
	pgrp, err := strconv.Atoi(fields[2])
	if err != nil {
		return procStatInfo{}, fmt.Errorf("parse pgrp in /proc/%d/stat: %w", pid, err)
	}
	return procStatInfo{
		pgrp:       pgrp,
		startTicks: fields[19],
	}, nil
}

func readProcStat(pid int) (procStatInfo, bool) {
	info, err := readProcStatErr(pid)
	if err != nil {
		return procStatInfo{}, false
	}
	return info, true
}

// ProcessStartTicks returns Linux /proc/<pid>/stat starttime ticks for PID reuse verification.
func ProcessStartTicks(pid int) string {
	info, ok := readProcStat(pid)
	if !ok {
		return ""
	}
	return info.startTicks
}

// ProcessGroupAlive returns true if any process exists in -pgid (kill(-pgid, 0) != ESRCH).
func ProcessGroupAlive(pgid int) bool {
	if pgid <= 1 {
		return false
	}
	err := syscall.Kill(-pgid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

// IsProcessConfirmedDead returns true ONLY when pid is confirmed dead (invalid <=1, ESRCH,
// or /proc/<pid>/stat proves PID reuse via mismatched startTicks). Returns false on uncertainty.
func IsProcessConfirmedDead(pid int, expectedStartTicks string) bool {
	if pid <= 1 {
		return true
	}
	err := syscall.Kill(pid, 0)
	if errors.Is(err, syscall.ESRCH) {
		return true
	}
	if err != nil {
		// EPERM or unexpected error: process may still be alive; do not assume dead.
		return false
	}
	if expectedStartTicks != "" {
		st, statErr := readProcStatErr(pid)
		if errors.Is(statErr, os.ErrNotExist) {
			return true
		}
		if statErr == nil && st.startTicks != expectedStartTicks {
			return true
		}
	}
	return false
}

// InspectProcessGroup distinguishes confirmed absence (ESRCH -> alive=false, owned=false, err=nil),
// confirmed owned live group (alive=true, owned=true, err=nil), and unresolved live/inspection states
// (err wrapping ErrUnresolvedProcessOwnership). NEVER returns (false, false, nil) on uncertainty.
func InspectProcessGroup(pid, pgid int, expectedStartTicks string) (alive bool, owned bool, err error) {
	if pgid <= 1 {
		return false, false, nil
	}
	killErr := syscall.Kill(-pgid, 0)
	if errors.Is(killErr, syscall.ESRCH) {
		return false, false, nil
	}
	if killErr != nil {
		return true, false, fmt.Errorf("%w: process group %d exists or could not be probed (kill -0: %v)", ErrUnresolvedProcessOwnership, pgid, killErr)
	}

	selfPID := os.Getpid()
	selfPGID := syscall.Getpgrp()
	if pgid == selfPID || pgid == selfPGID || pid == selfPID {
		return true, false, fmt.Errorf("%w: recorded pid=%d pgid=%d collides with current process pid=%d pgid=%d", ErrUnresolvedProcessOwnership, pid, pgid, selfPID, selfPGID)
	}

	if strings.TrimSpace(expectedStartTicks) == "" {
		return true, false, fmt.Errorf("%w: live process group %d has no recorded start_ticks", ErrUnresolvedProcessOwnership, pgid)
	}
	expectedVal, parseErr := strconv.ParseUint(expectedStartTicks, 10, 64)
	if parseErr != nil {
		return true, false, fmt.Errorf("%w: live process group %d has invalid start_ticks %q", ErrUnresolvedProcessOwnership, pgid, expectedStartTicks)
	}

	if pid > 1 {
		st, statErr := readProcStatErr(pid)
		if statErr == nil {
			if st.startTicks == expectedStartTicks && st.pgrp == pgid {
				return true, true, nil
			}
			return true, false, fmt.Errorf("%w: live process group %d leader pid %d has start_ticks=%q pgrp=%d (expected start_ticks=%q pgrp=%d)",
				ErrUnresolvedProcessOwnership, pgid, pid, st.startTicks, st.pgrp, expectedStartTicks, pgid)
		}
		if !errors.Is(statErr, os.ErrNotExist) {
			if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
				return false, false, nil
			}
			return true, false, fmt.Errorf("%w: inspect leader pid %d in group %d: %v", ErrUnresolvedProcessOwnership, pid, pgid, statErr)
		}
	}

	// Leader PID exited while a descendant may remain in the same process group.
	entries, dirErr := os.ReadDir(procFSRoot)
	if dirErr != nil {
		if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
			return false, false, nil
		}
		return true, false, fmt.Errorf("%w: read %s for live group %d: %v", ErrUnresolvedProcessOwnership, procFSRoot, pgid, dirErr)
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		memberPID, convErr := strconv.Atoi(e.Name())
		if convErr != nil || memberPID <= 1 {
			continue
		}
		st, statErr := readProcStatErr(memberPID)
		if statErr != nil || st.pgrp != pgid {
			continue
		}
		if memberPID == selfPID {
			return true, false, fmt.Errorf("%w: live process group %d contains current process %d", ErrUnresolvedProcessOwnership, pgid, selfPID)
		}
		memberVal, mErr := strconv.ParseUint(st.startTicks, 10, 64)
		if mErr == nil && memberVal >= expectedVal {
			return true, true, nil
		}
	}

	// Re-probe in case the last descendant exited during the /proc scan.
	if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
		return false, false, nil
	}
	return true, false, fmt.Errorf("%w: live process group %d has no verified member matching start_ticks %s", ErrUnresolvedProcessOwnership, pgid, expectedStartTicks)
}

// ProcessMatchesIdentity verifies a recorded PID/PGID is alive, belongs to the current user,
// is not our own process/group, and matches recorded start ticks (preventing PID-reuse kills).
func ProcessMatchesIdentity(pid, pgid int, expectedStartTicks string) bool {
	alive, owned, err := InspectProcessGroup(pid, pgid, expectedStartTicks)
	return err == nil && alive && owned
}

// TerminateProcessGroup sends SIGTERM to an authenticated orphaned process group, polls group
// liveness via syscall.Kill(-pgid, 0) (not just leader pid), escalates to SIGKILL on -pgid if
// any member survives past grace, and verifies -pgid returns ESRCH before succeeding.
// Returns (false, nil) ONLY on confirmed absence (ESRCH). Returns (false, ErrUnresolvedProcessOwnership)
// WITHOUT signaling when the group is live but ownership cannot be verified.
func TerminateProcessGroup(pid, pgid int, expectedStartTicks string, grace time.Duration) (bool, error) {
	alive, owned, err := InspectProcessGroup(pid, pgid, expectedStartTicks)
	if err != nil {
		return false, err
	}
	if !alive {
		return false, nil
	}
	if !owned {
		return false, fmt.Errorf("%w: process group %d ownership could not be confirmed", ErrUnresolvedProcessOwnership, pgid)
	}
	if grace <= 0 {
		grace = 800 * time.Millisecond
	}

	if err := syscall.Kill(-pgid, syscall.SIGTERM); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return true, nil
		}
		return false, fmt.Errorf("SIGTERM process group %d: %w", pgid, err)
	}

	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
			return true, nil
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Group was authenticated prior to SIGTERM and remained continuously live (PGID cannot be
	// recycled while any descendant remains in it). Escalate directly to SIGKILL on -pgid even
	// if the group leader already exited on SIGTERM while descendants survived.
	if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return true, fmt.Errorf("SIGKILL process group %d: %w", pgid, err)
	}

	killDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(killDeadline) {
		err := syscall.Kill(-pgid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return true, nil
		}
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		time.Sleep(25 * time.Millisecond)
	}

	if err := syscall.Kill(-pgid, 0); !errors.Is(err, syscall.ESRCH) {
		return true, fmt.Errorf("process group %d did not terminate after SIGTERM+SIGKILL (kill -0: %v)", pgid, err)
	}
	return true, nil
}

// TerminateOwnedProcessGroup terminates a process group directly spawned by this process
// (SIGTERM -> grace -> SIGKILL -> confirm ESRCH on -pgid).
func TerminateOwnedProcessGroup(pgid int, grace time.Duration) error {
	if pgid <= 1 || pgid == os.Getpid() || pgid == syscall.Getpgrp() {
		return nil
	}
	if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
		return nil
	}
	if grace <= 0 {
		grace = 800 * time.Millisecond
	}
	if err := syscall.Kill(-pgid, syscall.SIGTERM); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return fmt.Errorf("SIGTERM owned process group %d: %w", pgid, err)
	}
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("SIGKILL owned process group %d: %w", pgid, err)
	}
	killDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(killDeadline) {
		if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
			return nil
		}
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		time.Sleep(25 * time.Millisecond)
	}
	if err := syscall.Kill(-pgid, 0); !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("owned process group %d did not terminate after SIGTERM+SIGKILL (kill -0: %v)", pgid, err)
	}
	return nil
}

// SignalGoalProcesses notifies a live supervisor, active child, and/or active outer verify process group on pause/cancel.
func SignalGoalProcesses(snap ProcessSnapshot) bool {
	signaled := false
	selfPID := os.Getpid()
	selfPGID := syscall.Getpgrp()

	if snap.SupervisorPID > 1 && snap.SupervisorPID != selfPID {
		if syscall.Kill(snap.SupervisorPID, 0) == nil {
			matched := true
			if snap.SupervisorStartTicks != "" {
				matched = ProcessStartTicks(snap.SupervisorPID) == snap.SupervisorStartTicks
			}
			if matched {
				if err := syscall.Kill(snap.SupervisorPID, syscall.SIGTERM); err == nil {
					signaled = true
				}
			}
		}
	}

	// Signal dedicated supervisor pgid only if it's distinct from our own pgid and matches supervisor pid.
	if snap.SupervisorPGID > 1 && snap.SupervisorPGID == snap.SupervisorPID && snap.SupervisorPGID != selfPGID {
		if ProcessMatchesIdentity(snap.SupervisorPID, snap.SupervisorPGID, snap.SupervisorStartTicks) {
			if err := syscall.Kill(-snap.SupervisorPGID, syscall.SIGTERM); err == nil {
				signaled = true
			}
		}
	}

	// Signal the child process group directly as well (child always runs with Setpgid: true).
	if snap.ChildPGID > 1 && ProcessMatchesIdentity(snap.ChildPID, snap.ChildPGID, snap.ChildStartTicks) {
		if err := syscall.Kill(-snap.ChildPGID, syscall.SIGTERM); err == nil {
			signaled = true
		}
	}

	// Signal any active outer verify process group as well.
	if snap.VerifyPGID > 1 && ProcessMatchesIdentity(snap.VerifyPID, snap.VerifyPGID, snap.VerifyStartTicks) {
		if err := syscall.Kill(-snap.VerifyPGID, syscall.SIGTERM); err == nil {
			signaled = true
		}
	}

	return signaled
}
