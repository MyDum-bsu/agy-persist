//go:build unix

package supervisor

import (
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"agy-persistent/internal/store"
)

func currentProcessGroupID() int {
	return syscall.Getpgrp()
}

func configureGitSnapCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
}

func checkExecutableAccessible(absBin string) error {
	binfo, statErr := os.Stat(absBin)
	if statErr != nil || binfo.IsDir() || binfo.Mode().Perm()&0o111 == 0 {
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
	gateW      *os.File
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
	gateR, gateW, err := os.Pipe()
	if err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		return nil, fmt.Errorf("gate pipe: %w", err)
	}

	gateArgs := make([]string, 0, len(args)+4)
	gateArgs = append(gateArgs, "-c", `IFS= read -r g <&3 || exit 125; [ "$g" = "go" ] || exit 125; exec 3<&-; exec "$@"`, "agy-gate", absBin)
	gateArgs = append(gateArgs, args...)
	cmd := exec.Command("sh", gateArgs...)
	cmd.Dir = cwd
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = pipeDrainTimeout
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW
	cmd.ExtraFiles = []*os.File{gateR}
	cmd.Env = env

	if err := cmd.Start(); err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()
		_ = stderrR.Close()
		_ = stderrW.Close()
		_ = gateR.Close()
		_ = gateW.Close()
		return nil, err
	}

	// Close parent write ends (and child gate read end) immediately so EOF propagates cleanly.
	_ = stdoutW.Close()
	_ = stderrW.Close()
	_ = gateR.Close()

	pid := cmd.Process.Pid
	return &waveChildProcess{
		cmd:     cmd,
		pid:     pid,
		pgid:    pid,
		stdoutR: stdoutR,
		stderrR: stderrR,
		gateW:   gateW,
	}, nil
}

func (p *waveChildProcess) closeGate() {
	p.gateMu.Lock()
	if !p.gateClosed && p.gateW != nil {
		p.gateClosed = true
		_ = p.gateW.Close()
	}
	p.gateMu.Unlock()
}

func (p *waveChildProcess) releaseGate() error {
	p.gateMu.Lock()
	defer p.gateMu.Unlock()
	if p.gateClosed || p.gateW == nil {
		return os.ErrClosed
	}
	_, wErr := p.gateW.Write([]byte("go\n"))
	p.gateClosed = true
	cErr := p.gateW.Close()
	if wErr != nil {
		return wErr
	}
	return cErr
}

func (p *waveChildProcess) forceKillNow() {
	_ = syscall.Kill(-p.pgid, syscall.SIGKILL)
}

func (p *waveChildProcess) terminateGroup(grace time.Duration) error {
	return store.TerminateOwnedProcessGroup(p.pgid, grace)
}

func (p *waveChildProcess) cleanupAfterNormalExit(grace time.Duration) error {
	if store.ProcessGroupAlive(p.pgid) {
		return store.TerminateOwnedProcessGroup(p.pgid, grace)
	}
	return nil
}
