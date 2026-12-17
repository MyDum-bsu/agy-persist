//go:build unix

package verify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"agy-persistent/internal/safety"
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

// Read the same process birth identity as store without depending on store.
// Darwin uses microseconds; Linux uses field 22 of /proc/<pid>/stat.
func processStartTicks(pid int) (string, error) {
	if runtime.GOOS == "darwin" {
		// Darwin amd64 and arm64: SYS___SYSCTL, CTL_KERN.KERN_PROC.PID.
		// kinfo_proc starts with extern_proc.p_starttime (a timeval).
		const sysctl = 202
		mib := [...]int32{1, 14, 1, int32(pid)}
		var kp struct {
			start syscall.Timeval
			rest  [0x288 - unsafe.Sizeof(syscall.Timeval{})]byte
		}
		n := unsafe.Sizeof(kp)
		_, _, errno := syscall.Syscall6(sysctl, uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)),
			uintptr(unsafe.Pointer(&kp)), uintptr(unsafe.Pointer(&n)), 0, 0)
		if errno != 0 {
			return "", errno
		}
		if n != unsafe.Sizeof(kp) || kp.start.Sec <= 0 || kp.start.Usec < 0 {
			return "", errors.New("invalid kern.proc.pid birth time")
		}
		return strconv.FormatInt(int64(kp.start.Sec)*1_000_000+int64(kp.start.Usec), 10), nil
	}
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", err
	}
	stat := string(data)
	end := strings.LastIndexByte(stat, ')')
	fields := strings.Fields(stat[end+1:])
	if end < 0 || len(fields) < 20 || fields[2] != strconv.Itoa(pid) {
		return "", errors.New("unverified child process group")
	}
	if _, err := strconv.ParseUint(fields[19], 10, 64); err != nil {
		return "", err
	}
	return fields[19], nil
}

func startGatedCommand(cwd, command string, out io.Writer) (*gatedCommand, error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	cmd := exec.Command("sh", "-c", `IFS= read -r g <&3 || exit 125; [ "$g" = "go" ] || exit 125; exec 3<&-; exec sh -c "$1"`, "agy-verify-gate", command)
	cmd.Dir = cwd
	cmd.Env = safety.SanitizeVerifierEnv(cmd.Environ(), nil)
	cmd.ExtraFiles = []*os.File{reader}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		writer.Close()
		return nil, err
	}
	pid := cmd.Process.Pid
	ticks, err := processStartTicks(pid)
	if err != nil {
		_ = cmd.Process.Kill()
		writer.Close()
		_ = cmd.Wait()
		return nil, fmt.Errorf("identify verify process: %w", err)
	}
	var gate sync.Mutex
	released := false
	return &gatedCommand{
		cmd:      cmd,
		identity: ProcIdentity{PID: pid, PGID: pid, StartTicks: ticks},
		kill: func() {
			gate.Lock()
			defer gate.Unlock()
			if !released {
				// A revoker may already have killed and reaped the gated shell.
				// Use the original process handle, not a possibly recycled PID.
				_ = cmd.Process.Kill()
				_ = writer.Close()
				return
			}
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		},
		release: func() error {
			gate.Lock()
			defer gate.Unlock()
			_, err := writer.WriteString("go\n")
			released = err == nil
			return err
		},
		cleanup: func(ctx context.Context) error {
			_ = writer.Close()
			grace := 150 * time.Millisecond
			if ctx.Err() != nil {
				grace = 0
			}
			return terminateVerifyProcessGroup(pid, grace)
		},
	}, nil
}

// Always require confirmed ESRCH, even on normal leader exit: detached
// background descendants must not outlive the verifier.
func terminateVerifyProcessGroup(pgid int, grace time.Duration) error {
	if pgid <= 1 || pgid == os.Getpid() || pgid == syscall.Getpgrp() {
		return errors.New("invalid verifier process group")
	}
	if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
		return nil
	}
	// Wait has reaped our leader. A new leader with the same PID is not ours.
	if err := syscall.Kill(pgid, 0); !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("cannot confirm ownership of recycled verifier group %d", pgid)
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
		time.Sleep(20 * time.Millisecond)
	}
	if err := syscall.Kill(-pgid, 0); !errors.Is(err, syscall.ESRCH) {
		return fmt.Errorf("verify process group %d did not exit after SIGKILL (kill -0: %v)", pgid, err)
	}
	return nil
}
