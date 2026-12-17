package store

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrUnresolvedProcessOwnership indicates a process group is still alive (or could not be confirmed
// absent), while OS process identity inspection could not safely confirm ownership.
// Callers MUST NOT signal an unverified group and MUST refuse recovery/resume on uncertainty.
var ErrUnresolvedProcessOwnership = errors.New("live process group ownership could not be verified")

// ProcessIdentity identifies a tracked process group by leader PID, PGID, and OS start ticks/creation time.
type ProcessIdentity struct {
	PID        int
	PGID       int
	StartTicks string
	JobName    string
}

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
	JobName              string
	Slot                 StopExecutionRecord
	StopVerifiers        []ProcessIdentity
}

// TerminateVerifyProcess only targets a verifier, never the supervisor or
// interactive host. Failure (including timeout) must preserve the slot.
func TerminateVerifyProcess(ctx context.Context, snap ProcessSnapshot) error {
	if err := ctx.Err(); err != nil {
		return errors.Join(ErrUnresolvedProcessOwnership, err)
	}
	if snap.VerifyPID == 0 && snap.VerifyPGID == 0 && snap.JobName == "" {
		return nil
	}
	if snap.JobName == "" && (snap.VerifyPGID <= 1 || snap.VerifyPID != snap.VerifyPGID) {
		return ErrUnresolvedProcessOwnership
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if err := terminateVerifier(ctx, snap); err != nil {
		return fmt.Errorf("%w: %w", ErrUnresolvedProcessOwnership, err)
	}
	return nil
}

// ProcessMatchesIdentity verifies a recorded PID/PGID is alive, belongs to the current user,
// is not our own process/group, and matches recorded start ticks (preventing PID-reuse kills).
func ProcessMatchesIdentity(pid, pgid int, expectedStartTicks string) bool {
	alive, owned, err := InspectProcessGroup(pid, pgid, expectedStartTicks)
	return err == nil && alive && owned
}
