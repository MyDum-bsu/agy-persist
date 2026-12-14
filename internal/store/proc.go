package store

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ProcessSnapshot records process identities associated with a running goal/wave.
type ProcessSnapshot struct {
	SupervisorPID        int
	SupervisorPGID       int
	SupervisorStartTicks string
	ChildPID             int
	ChildPGID            int
	ChildStartTicks      string
}

type procStatInfo struct {
	pgrp       int
	startTicks string
}

func readProcStat(pid int) (procStatInfo, bool) {
	if pid <= 0 {
		return procStatInfo{}, false
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return procStatInfo{}, false
	}
	s := string(data)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 >= len(s) {
		return procStatInfo{}, false
	}
	fields := strings.Fields(s[idx+2:])
	// After ") ": index 0 is field 3 (state), index 2 is field 5 (pgrp), index 19 is field 22 (starttime).
	if len(fields) < 20 {
		return procStatInfo{}, false
	}
	pgrp, err := strconv.Atoi(fields[2])
	if err != nil {
		return procStatInfo{}, false
	}
	return procStatInfo{
		pgrp:       pgrp,
		startTicks: fields[19],
	}, true
}

// ProcessStartTicks returns Linux /proc/<pid>/stat starttime ticks for PID reuse verification.
func ProcessStartTicks(pid int) string {
	info, ok := readProcStat(pid)
	if !ok {
		return ""
	}
	return info.startTicks
}

// ProcessGroupAlive returns true if any process owned by the current user exists in -pgid.
func ProcessGroupAlive(pgid int) bool {
	if pgid <= 1 {
		return false
	}
	return syscall.Kill(-pgid, 0) == nil
}

// ProcessMatchesIdentity verifies a recorded PID/PGID is alive, belongs to the current user,
// is not our own process/group, and matches recorded start ticks (preventing PID-reuse kills).
func ProcessMatchesIdentity(pid, pgid int, expectedStartTicks string) bool {
	if pgid <= 1 {
		return false
	}
	selfPID := os.Getpid()
	selfPGID := syscall.Getpgrp()
	if pgid == selfPID || pgid == selfPGID || pid == selfPID {
		return false
	}
	if !ProcessGroupAlive(pgid) {
		return false
	}
	if expectedStartTicks == "" {
		// Without start ticks, only confirm if /proc/<pid> exists and belongs to the same pgrp.
		if pid > 1 {
			if st, ok := readProcStat(pid); ok {
				return st.pgrp == pgid
			}
		}
		return false
	}
	if pid > 1 {
		if st, ok := readProcStat(pid); ok {
			return st.startTicks == expectedStartTicks
		}
	}
	// Leader PID may have exited while a descendant remains in the same process group.
	expectedVal, err := strconv.ParseUint(expectedStartTicks, 10, 64)
	if err != nil {
		return false
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		memberPID, err := strconv.Atoi(e.Name())
		if err != nil || memberPID <= 1 || memberPID == selfPID {
			continue
		}
		st, ok := readProcStat(memberPID)
		if !ok || st.pgrp != pgid {
			continue
		}
		memberVal, err := strconv.ParseUint(st.startTicks, 10, 64)
		if err == nil && memberVal >= expectedVal {
			return true
		}
	}
	return false
}

// TerminateProcessGroup sends SIGTERM to an authenticated orphaned process group, waits grace,
// and escalates to SIGKILL if it survives. Returns true if a live matching group was signaled.
func TerminateProcessGroup(pid, pgid int, expectedStartTicks string, grace time.Duration) bool {
	if !ProcessMatchesIdentity(pid, pgid, expectedStartTicks) {
		return false
	}
	if grace <= 0 {
		grace = 800 * time.Millisecond
	}
	_ = syscall.Kill(-pgid, syscall.SIGTERM)

	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if !ProcessGroupAlive(pgid) {
			return true
		}
		time.Sleep(25 * time.Millisecond)
	}

	if ProcessMatchesIdentity(pid, pgid, expectedStartTicks) {
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		killDeadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(killDeadline) {
			if !ProcessGroupAlive(pgid) {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	return true
}

// SignalGoalProcesses notifies a live supervisor and/or active child process group on pause/cancel.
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

	return signaled
}
