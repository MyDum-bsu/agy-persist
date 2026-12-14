//go:build unix

package verify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func configureDetachedGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
}

// terminateVerifyProcessGroup terminates any remaining members in -pgid and requires
// confirmed syscall.ESRCH before returning nil.
func terminateVerifyProcessGroup(pgid int, grace time.Duration) error {
	if pgid <= 1 || pgid == os.Getpid() || pgid == syscall.Getpgrp() {
		return nil
	}
	if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
		return nil
	}
	if grace > 0 {
		if err := syscall.Kill(-pgid, syscall.SIGTERM); err != nil {
			if errors.Is(err, syscall.ESRCH) {
				return nil
			}
			return fmt.Errorf("SIGTERM verify process group %d: %w", pgid, err)
		}
		graceDeadline := time.Now().Add(grace)
		for time.Now().Before(graceDeadline) {
			if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
				return nil
			}
			time.Sleep(15 * time.Millisecond)
		}
	}
	if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("SIGKILL verify process group %d: %w", pgid, err)
	}
	killDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(killDeadline) {
		if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
			return nil
		}
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		time.Sleep(20 * time.Millisecond)
	}
	if err := syscall.Kill(-pgid, 0); !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("verify process group %d did not exit after SIGKILL (kill -0: %v)", pgid, err)
	}
	return nil
}

func runShellWithContext(runCtx, parentCtx context.Context, cwd, command string, onStart func(ctx context.Context, pid, pgid int) error) (exitCode int, timedOut bool, output string, registerErr error, cleanupErr error) {
	_ = parentCtx
	if err := runCtx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return 124, true, "", nil, nil
		}
		return 130, false, "", nil, nil
	}

	var cmd *exec.Cmd
	var gateR, gateW *os.File
	if onStart != nil {
		var pipeErr error
		gateR, gateW, pipeErr = os.Pipe()
		if pipeErr != nil {
			return 127, false, fmt.Sprintf("failed to create verify gate pipe: %v", pipeErr), nil, nil
		}
		cmd = exec.Command("sh", "-c", `IFS= read -r g <&3 || exit 125; [ "$g" = "go" ] || exit 125; exec 3<&-; exec sh -c "$1"`, "agy-verify-gate", command)
		cmd.ExtraFiles = []*os.File{gateR}
	} else {
		cmd = exec.Command("sh", "-c", command)
	}
	cmd.Dir = cwd
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second

	buf := newBoundedBuffer(maxCapturedBytes)
	cmd.Stdout = buf
	cmd.Stderr = buf

	if err := cmd.Start(); err != nil {
		if gateR != nil {
			_ = gateR.Close()
		}
		if gateW != nil {
			_ = gateW.Close()
		}
		return 127, false, fmt.Sprintf("failed to start verify command: %v", err), nil, nil
	}
	if gateR != nil {
		_ = gateR.Close()
	}

	pid := cmd.Process.Pid
	pgid := pid

	var gateMu sync.Mutex
	gateClosed := false
	closeGate := func() {
		if gateW == nil {
			return
		}
		gateMu.Lock()
		if !gateClosed {
			gateClosed = true
			_ = gateW.Close()
		}
		gateMu.Unlock()
	}
	releaseGate := func() error {
		if gateW == nil {
			return nil
		}
		gateMu.Lock()
		defer gateMu.Unlock()
		if gateClosed {
			return os.ErrClosed
		}
		_, wErr := gateW.Write([]byte("go\n"))
		gateClosed = true
		cErr := gateW.Close()
		if wErr != nil {
			return wErr
		}
		return cErr
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	// Start cancellation/deadline watcher BEFORE blocking registration so slow registration
	// can never let the verify process exceed runCtx/wallDeadline.
	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	var watchFired atomic.Bool
	go func() {
		defer close(watchDone)
		select {
		case <-stopWatch:
			return
		case <-runCtx.Done():
			watchFired.Store(true)
			closeGate()
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		}
	}()

	if onStart != nil {
		if err := onStart(runCtx, pid, pgid); err != nil {
			closeGate()
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			close(stopWatch)
			<-watchDone
			<-done
			cErr := terminateVerifyProcessGroup(pgid, 0)
			if errors.Is(err, context.DeadlineExceeded) && errors.Is(runCtx.Err(), context.DeadlineExceeded) {
				return 124, true, fmt.Sprintf("verify process registration timed out: %v", err), err, cErr
			}
			return 1, false, fmt.Sprintf("failed to register verify process: %v", err), err, cErr
		}
		if err := releaseGate(); err != nil {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		}
	}

	waitErr := <-done
	close(stopWatch)
	<-watchDone

	// ALWAYS terminate & confirm ESRCH on -pgid even after normal leader exit so detached
	// background children cannot outlive verification.
	grace := 150 * time.Millisecond
	if watchFired.Load() || runCtx.Err() != nil {
		grace = 0
	}
	cleanupErr = terminateVerifyProcessGroup(pgid, grace)

	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return 124, true, buf.String(), nil, cleanupErr
	}
	if runCtx.Err() != nil {
		return 130, false, buf.String(), nil, cleanupErr
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return exitErr.ExitCode(), false, buf.String(), nil, cleanupErr
		}
		return 1, false, buf.String() + "\n" + waitErr.Error(), nil, cleanupErr
	}
	return 0, false, buf.String(), nil, cleanupErr
}
