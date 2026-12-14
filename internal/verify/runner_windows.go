//go:build windows

package verify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

func configureDetachedGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP,
	}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
}

func runShellWithContext(runCtx, parentCtx context.Context, cwd, command string, onStart func(ctx context.Context, pid, pgid int) error) (exitCode int, timedOut bool, output string, registerErr error, cleanupErr error) {
	_ = parentCtx
	if err := runCtx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return 124, true, "", nil, nil
		}
		return 130, false, "", nil, nil
	}

	comspec := strings.TrimSpace(os.Getenv("COMSPEC"))
	if comspec == "" {
		comspec = "cmd.exe"
	}

	job, jobErr := NewProcessJob()
	if jobErr != nil {
		return 127, false, fmt.Sprintf("failed to create verify job object: %v", jobErr), nil, nil
	}
	defer func() {
		_ = job.Close()
	}()

	cmd := exec.Command(comspec)
	cmd.Dir = cwd
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:       fmt.Sprintf(`"%s" /D /S /C "%s"`, comspec, command),
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_SUSPENDED,
	}
	cmd.WaitDelay = 2 * time.Second

	buf := newBoundedBuffer(maxCapturedBytes)
	cmd.Stdout = buf
	cmd.Stderr = buf

	if err := cmd.Start(); err != nil {
		return 127, false, fmt.Sprintf("failed to start verify command: %v", err), nil, nil
	}

	pid := cmd.Process.Pid
	pgid := pid

	if err := job.AssignPID(pid); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return 127, false, fmt.Sprintf("failed to assign verify process to job object: %v", err), nil, nil
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	// Start cancellation/deadline watcher BEFORE registration and resume so slow registration
	// can never let the verify process exceed runCtx/wallDeadline.
	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-stopWatch:
			return
		case <-runCtx.Done():
			_ = job.Terminate(1)
		}
	}()

	if onStart != nil {
		if err := onStart(runCtx, pid, pgid); err != nil {
			tErr := job.Terminate(1)
			close(stopWatch)
			<-watchDone
			<-done
			cErr := job.Close()
			if tErr != nil && cErr == nil {
				cErr = tErr
			}
			if errors.Is(err, context.DeadlineExceeded) && errors.Is(runCtx.Err(), context.DeadlineExceeded) {
				return 124, true, fmt.Sprintf("verify process registration timed out: %v", err), err, cErr
			}
			return 1, false, fmt.Sprintf("failed to register verify process: %v", err), err, cErr
		}
	}

	if err := ResumeProcessThreads(pid); err != nil {
		_ = job.Terminate(1)
		close(stopWatch)
		<-watchDone
		<-done
		cErr := job.Close()
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return 124, true, buf.String(), nil, cErr
		}
		if runCtx.Err() != nil {
			return 130, false, buf.String(), nil, cErr
		}
		return 127, false, fmt.Sprintf("failed to resume verify process: %v", err), nil, cErr
	}

	waitErr := <-done
	close(stopWatch)
	<-watchDone

	// ALWAYS terminate the entire Job Object on completion or timeout so no background child outlives verification.
	tErr := job.Terminate(1)
	cErr := job.Close()
	if tErr != nil {
		cleanupErr = tErr
	} else {
		cleanupErr = cErr
	}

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
