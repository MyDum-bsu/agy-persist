//go:build darwin

package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type darwinProcInfo struct {
	pgrp       int
	ppid       int
	startTicks string
}

func readDarwinProcErr(pid int) (darwinProcInfo, error) {
	if pid <= 0 {
		return darwinProcInfo{}, os.ErrNotExist
	}
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
			return darwinProcInfo{}, os.ErrNotExist
		}
		// On macOS, sysctl(kern.proc.pid, deadPID) succeeds with length 0, which
		// x/sys/unix.SysctlKinfoProc translates into unix.EIO (n != SizeofKinfoProc).
		// Confirm absence via kill(pid, 0) == ESRCH before mapping to os.ErrNotExist.
		if errors.Is(err, unix.EIO) && errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return darwinProcInfo{}, os.ErrNotExist
		}
		return darwinProcInfo{}, err
	}
	if kp == nil || int(kp.Proc.P_pid) != pid {
		return darwinProcInfo{}, os.ErrNotExist
	}
	sec := kp.Proc.P_starttime.Sec
	usec := kp.Proc.P_starttime.Usec
	if sec < 0 || usec < 0 {
		return darwinProcInfo{}, fmt.Errorf("invalid kinfo_proc start time for pid %d", pid)
	}
	ticks := uint64(sec)*1_000_000 + uint64(usec)
	if ticks == 0 {
		return darwinProcInfo{}, fmt.Errorf("zero kinfo_proc start time for pid %d", pid)
	}
	return darwinProcInfo{
		pgrp:       int(kp.Eproc.Pgid),
		ppid:       int(kp.Eproc.Ppid),
		startTicks: strconv.FormatUint(ticks, 10),
	}, nil
}

// ProcessStartTicks returns macOS kinfo_proc start time in microseconds for PID reuse verification.
func ProcessStartTicks(pid int) string {
	info, err := readDarwinProcErr(pid)
	if err != nil {
		return ""
	}
	return info.startTicks
}

// ProcessIdentityAlive returns true iff pid is alive and its kinfo_proc start time matches expectedStartTicks.
func ProcessIdentityAlive(pid int, expectedStartTicks string) bool {
	if pid <= 1 || strings.TrimSpace(expectedStartTicks) == "" {
		return false
	}
	if err := syscall.Kill(pid, 0); err != nil {
		return false
	}
	info, err := readDarwinProcErr(pid)
	return err == nil && info.startTicks == expectedStartTicks
}

const (
	darwinStatZombie int8  = 5          // SZOMB from <sys/proc.h>
	darwinFlagWExit  int32 = 0x00002000 // P_WEXIT from <sys/proc.h>
)

// darwinProcessGroupAlive returns true if any NON-ZOMBIE process exists in process group pgid.
// On Darwin XNU, kill(-pgid, SIGTERM/SIGKILL) returns EPERM when the sole remaining member(s)
// of pgid are already exiting (P_WEXIT) or un-reaped zombies (SZOMB) waiting on Wait().
func darwinProcessGroupAlive(pgid int) bool {
	if pgid <= 1 {
		return false
	}
	if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
		return false
	}
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.pgrp", pgid)
	if err != nil {
		if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.ENOENT) {
			return false
		}
		return !errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH)
	}
	for i := range procs {
		if procs[i].Proc.P_stat != darwinStatZombie {
			return true
		}
	}
	return false
}

// darwinConfirmGoneAfterEPERM confirms whether an EPERM from kill(-pgid, sig) was caused by
// XNU signaling a zombie/exiting process group rather than a genuine live foreign process.
func darwinConfirmGoneAfterEPERM(pgid int) bool {
	if !darwinProcessGroupAlive(pgid) {
		return true
	}
	deadline := time.Now().Add(150 * time.Millisecond)
	for time.Now().Before(deadline) {
		procs, err := unix.SysctlKinfoProcSlice("kern.proc.pgrp", pgid)
		if err != nil {
			if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
				return true
			}
			return false
		}
		if len(procs) == 0 {
			return true
		}
		allDeadOrExiting := true
		for i := range procs {
			if procs[i].Proc.P_stat != darwinStatZombie && (procs[i].Proc.P_flag&darwinFlagWExit) == 0 {
				allDeadOrExiting = false
				break
			}
		}
		if !allDeadOrExiting {
			return false
		}
		if !darwinProcessGroupAlive(pgid) {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return !darwinProcessGroupAlive(pgid)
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
// or kinfo_proc proves PID reuse via mismatched startTicks). Returns false on uncertainty.
func IsProcessConfirmedDead(pid int, expectedStartTicks string) bool {
	if pid <= 1 {
		return true
	}
	err := syscall.Kill(pid, 0)
	if errors.Is(err, syscall.ESRCH) {
		return true
	}
	if err != nil {
		return false
	}
	if expectedStartTicks != "" {
		info, kErr := readDarwinProcErr(pid)
		if errors.Is(kErr, os.ErrNotExist) {
			return true
		}
		if kErr == nil && info.startTicks != expectedStartTicks {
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
	if _, parseErr := strconv.ParseUint(expectedStartTicks, 10, 64); parseErr != nil {
		return true, false, fmt.Errorf("%w: live process group %d has invalid start_ticks %q", ErrUnresolvedProcessOwnership, pgid, expectedStartTicks)
	}
	if pid <= 1 {
		return true, false, fmt.Errorf("%w: live process group %d has no recorded leader pid", ErrUnresolvedProcessOwnership, pgid)
	}

	info, kErr := readDarwinProcErr(pid)
	if kErr == nil {
		if info.startTicks == expectedStartTicks && info.pgrp == pgid {
			return true, true, nil
		}
		return true, false, fmt.Errorf("%w: live process group %d leader pid %d has start_ticks=%q pgrp=%d (expected start_ticks=%q pgrp=%d)",
			ErrUnresolvedProcessOwnership, pgid, pid, info.startTicks, info.pgrp, expectedStartTicks, pgid)
	}
	if errors.Is(kErr, os.ErrNotExist) {
		if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
			return false, false, nil
		}
		return true, false, fmt.Errorf("%w: live process group %d leader pid %d exited; cannot independently verify remaining members", ErrUnresolvedProcessOwnership, pgid, pid)
	}
	if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
		return false, false, nil
	}
	return true, false, fmt.Errorf("%w: inspect leader pid %d in group %d: %v", ErrUnresolvedProcessOwnership, pid, pgid, kErr)
}

// TerminateProcessGroup sends SIGTERM to an authenticated orphaned process group, polls group
// liveness via syscall.Kill(-pgid, 0), escalates to SIGKILL on -pgid if any member survives past
// grace, and verifies -pgid returns ESRCH before succeeding.
func TerminateProcessGroup(pid, pgid int, expectedStartTicks string, grace time.Duration) (bool, error) {
	return terminateGroupContext(context.Background(), pid, pgid, expectedStartTicks, grace)
}

func terminateVerifier(ctx context.Context, snap ProcessSnapshot) error {
	if snap.JobName != "" {
		return ErrUnresolvedProcessOwnership
	}
	_, err := terminateGroupContext(ctx, snap.VerifyPID, snap.VerifyPGID, snap.VerifyStartTicks, 1500*time.Millisecond)
	return err
}

func terminateGroupContext(ctx context.Context, pid, pgid int, expectedStartTicks string, grace time.Duration) (bool, error) {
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

	if !darwinProcessGroupAlive(pgid) {
		return true, nil
	}
	if err := syscall.Kill(-pgid, syscall.SIGTERM); err != nil {
		if errors.Is(err, syscall.ESRCH) || (errors.Is(err, syscall.EPERM) && darwinConfirmGoneAfterEPERM(pgid)) {
			return true, nil
		}
		return false, fmt.Errorf("SIGTERM process group %d: %w", pgid, err)
	}

	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if !darwinProcessGroupAlive(pgid) {
			return true, nil
		}
		select {
		case <-ctx.Done():
			return true, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
	if err := ctx.Err(); err != nil {
		return true, err
	}
	if st, err := readDarwinProcErr(pid); err == nil {
		if st.startTicks != expectedStartTicks || st.pgrp != pgid {
			return true, ErrUnresolvedProcessOwnership
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return true, err
	}

	if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		if errors.Is(err, syscall.EPERM) && darwinConfirmGoneAfterEPERM(pgid) {
			return true, nil
		}
		return true, fmt.Errorf("SIGKILL process group %d: %w", pgid, err)
	}

	killDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(killDeadline) {
		if !darwinProcessGroupAlive(pgid) {
			return true, nil
		}
		select {
		case <-ctx.Done():
			return true, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}

	if darwinProcessGroupAlive(pgid) {
		return true, fmt.Errorf("process group %d did not terminate after SIGTERM+SIGKILL (kill -0: %v)", pgid, syscall.Kill(-pgid, 0))
	}
	return true, nil
}

// ForceTerminateProcessGroup verifies ownership via InspectProcessGroup and immediately sends SIGKILL
// to -pgid, verifying ESRCH before returning.
func ForceTerminateProcessGroup(pid, pgid int, expectedStartTicks string) (bool, error) {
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
	if !darwinProcessGroupAlive(pgid) {
		return true, nil
	}
	if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		if errors.Is(err, syscall.EPERM) && darwinConfirmGoneAfterEPERM(pgid) {
			return true, nil
		}
		return false, fmt.Errorf("SIGKILL process group %d: %w", pgid, err)
	}
	killDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(killDeadline) {
		if !darwinProcessGroupAlive(pgid) {
			return true, nil
		}
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		time.Sleep(25 * time.Millisecond)
	}
	if darwinProcessGroupAlive(pgid) {
		return true, fmt.Errorf("process group %d did not terminate after SIGKILL (kill -0: %v)", pgid, syscall.Kill(-pgid, 0))
	}
	return true, nil
}

// TerminateOwnedProcessGroup terminates a process group directly spawned by this process
// (SIGTERM -> grace -> SIGKILL -> confirm ESRCH on -pgid).
func TerminateOwnedProcessGroup(pgid int, grace time.Duration) error {
	if pgid <= 1 || pgid == os.Getpid() || pgid == syscall.Getpgrp() {
		return nil
	}
	if !darwinProcessGroupAlive(pgid) {
		return nil
	}
	if grace <= 0 {
		grace = 800 * time.Millisecond
	}
	if err := syscall.Kill(-pgid, syscall.SIGTERM); err != nil {
		if errors.Is(err, syscall.ESRCH) || (errors.Is(err, syscall.EPERM) && darwinConfirmGoneAfterEPERM(pgid)) {
			return nil
		}
		return fmt.Errorf("SIGTERM owned process group %d: %w", pgid, err)
	}
	deadline := time.Now().Add(grace)
	for time.Now().Before(deadline) {
		if !darwinProcessGroupAlive(pgid) {
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		if errors.Is(err, syscall.EPERM) && darwinConfirmGoneAfterEPERM(pgid) {
			return nil
		}
		return fmt.Errorf("SIGKILL owned process group %d: %w", pgid, err)
	}
	killDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(killDeadline) {
		if !darwinProcessGroupAlive(pgid) {
			return nil
		}
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		time.Sleep(25 * time.Millisecond)
	}
	if darwinProcessGroupAlive(pgid) {
		return fmt.Errorf("owned process group %d did not terminate after SIGTERM+SIGKILL (kill -0: %v)", pgid, syscall.Kill(-pgid, 0))
	}
	return nil
}

// SignalGoalProcesses notifies a live supervisor, active child, and/or active outer verify process group on pause/cancel.
func SignalGoalProcesses(snap ProcessSnapshot) bool {
	signaled := false
	selfPID := os.Getpid()
	selfPGID := syscall.Getpgrp()

	if snap.SupervisorPID > 1 && snap.SupervisorPID != selfPID && snap.SupervisorStartTicks != "" {
		if syscall.Kill(snap.SupervisorPID, 0) == nil && ProcessStartTicks(snap.SupervisorPID) == snap.SupervisorStartTicks {
			if err := syscall.Kill(snap.SupervisorPID, syscall.SIGTERM); err == nil {
				signaled = true
			}
		}
	}

	if snap.SupervisorPGID > 1 && snap.SupervisorPGID == snap.SupervisorPID && snap.SupervisorPGID != selfPGID {
		if ProcessMatchesIdentity(snap.SupervisorPID, snap.SupervisorPGID, snap.SupervisorStartTicks) {
			if err := syscall.Kill(-snap.SupervisorPGID, syscall.SIGTERM); err == nil {
				signaled = true
			}
		}
	}

	if snap.ChildPGID > 1 && ProcessMatchesIdentity(snap.ChildPID, snap.ChildPGID, snap.ChildStartTicks) {
		if err := syscall.Kill(-snap.ChildPGID, syscall.SIGTERM); err == nil {
			signaled = true
		}
	}

	if snap.VerifyPGID > 1 && ProcessMatchesIdentity(snap.VerifyPID, snap.VerifyPGID, snap.VerifyStartTicks) {
		if err := syscall.Kill(-snap.VerifyPGID, syscall.SIGTERM); err == nil {
			signaled = true
		}
	}

	for _, sv := range snap.StopVerifiers {
		if sv.PGID > 1 && ProcessMatchesIdentity(sv.PID, sv.PGID, sv.StartTicks) {
			if err := syscall.Kill(-sv.PGID, syscall.SIGTERM); err == nil {
				signaled = true
			}
		}
	}

	return signaled
}
