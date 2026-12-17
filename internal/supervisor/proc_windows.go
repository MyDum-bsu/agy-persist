//go:build windows

package supervisor

import (
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"agy-persistent/internal/verify"
	"golang.org/x/sys/windows"
)

func currentProcessGroupID() int {
	return os.Getpid()
}

func configureGitSnapCmd(cmd *exec.Cmd) {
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

func checkExecutableAccessible(absBin string) error {
	binfo, statErr := os.Stat(absBin)
	if statErr != nil || binfo.IsDir() {
		return fmt.Errorf("executable not accessible")
	}
	return nil
}

type waveChildProcess struct {
	cmd        *exec.Cmd
	pid        int
	pgid       int
	stdoutR    *os.File
	stderrR    *os.File
	job        *verify.ProcessJob
	gateMu     sync.Mutex
	gateClosed bool
}

func startGatedWaveProcess(absBin string, args []string, cwd string, env []string) (*waveChildProcess, error) {
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		return nil, fmt.Errorf("stderr pipe: %w", err)
	}

	job, jobErr := verify.NewProcessJob()
	if jobErr != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		return nil, fmt.Errorf("create job object: %w", jobErr)
	}

	cmd := exec.Command(absBin, args...)
	cmd.Dir = cwd
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_SUSPENDED,
	}
	cmd.WaitDelay = pipeDrainTimeout
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	cmd.Env = env

	if err := cmd.Start(); err != nil {
		_ = job.Close()
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		return nil, err
	}

	_ = stdoutW.Close()
	_ = stderrW.Close()

	pid := cmd.Process.Pid
	if err := job.AssignPID(pid); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		_ = job.Close()
		_ = stdoutR.Close()
		_ = stderrR.Close()
		return nil, fmt.Errorf("assign wave process to job object: %w", err)
	}

	return &waveChildProcess{
		cmd:     cmd,
		pid:     pid,
		pgid:    pid,
		stdoutR: stdoutR,
		stderrR: stderrR,
		job:     job,
	}, nil
}

func (p *waveChildProcess) closeGate() {
	p.gateMu.Lock()
	p.gateClosed = true
	p.gateMu.Unlock()
}

func (p *waveChildProcess) releaseGate() error {
	p.gateMu.Lock()
	if p.gateClosed {
		p.gateMu.Unlock()
		return os.ErrClosed
	}
	p.gateClosed = true
	p.gateMu.Unlock()
	return verify.ResumeProcessThreads(p.pid)
}

func (p *waveChildProcess) forceKillNow() {
	if p.job != nil {
		_ = p.job.Terminate(1)
	}
}

func (p *waveChildProcess) terminateGroup(_ time.Duration) error {
	if p.job == nil {
		return nil
	}
	tErr := p.job.Terminate(1)
	cErr := p.job.Close()
	if tErr != nil {
		return tErr
	}
	return cErr
}

func (p *waveChildProcess) cleanupAfterNormalExit(_ time.Duration) error {
	if p.job == nil {
		return nil
	}
	tErr := p.job.Terminate(1)
	cErr := p.job.Close()
	if tErr != nil {
		return tErr
	}
	return cErr
}
