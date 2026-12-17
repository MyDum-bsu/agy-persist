//go:build windows

package verify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agy-persistent/internal/safety"
)

func configureDetachedGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
}

func processStartTicks(pid int) (string, error) {
	const processQueryLimitedInformation = 0x1000
	h, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(pid))
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return "", err
	}
	if creation.Nanoseconds() <= 0 {
		return "", errors.New("invalid process creation time")
	}
	return strconv.FormatInt(creation.Nanoseconds(), 10), nil
}

func startGatedCommand(cwd, command string, out io.Writer) (*gatedCommand, error) {
	comspec := strings.TrimSpace(os.Getenv("COMSPEC"))
	if comspec == "" {
		comspec = "cmd.exe"
	}
	job, err := NewProcessJob()
	if err != nil {
		return nil, err
	}
	const createSuspended = 0x00000004
	cmd := exec.Command(comspec)
	cmd.Dir = cwd
	cmd.Env = safety.SanitizeVerifierEnv(cmd.Environ(), nil)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CmdLine:       fmt.Sprintf(`"%s" /D /S /C "%s"`, comspec, command),
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | createSuspended,
	}
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		job.Close()
		return nil, err
	}
	pid := cmd.Process.Pid
	ticks, err := processStartTicks(pid)
	if err == nil {
		err = job.AssignPID(pid)
	}
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		job.Close()
		return nil, err
	}
	return &gatedCommand{
		cmd:      cmd,
		identity: ProcIdentity{PID: pid, PGID: 0, StartTicks: ticks, JobName: job.JobName()},
		kill: func() {
			if err := job.Terminate(1); err != nil {
				_ = cmd.Process.Kill()
			}
		},
		release: func() error { return ResumeProcessThreads(pid) },
		cleanup: func(context.Context) error {
			return errors.Join(job.Terminate(1), job.waitEmpty(), job.Close())
		},
	}, nil
}
