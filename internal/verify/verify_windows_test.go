//go:build windows

package verify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

func TestConcurrentWindowsJobsSameGoalID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	t.Setenv("AGY_PERSISTENT_GOAL_ID", "same")
	type run struct {
		cwd     string
		started chan ProcIdentity
		release chan struct{}
		done    chan Result
	}
	var runs [2]run
	var ids [2]ProcIdentity
	for i := range runs {
		r := run{t.TempDir(), make(chan ProcIdentity, 1), make(chan struct{}), make(chan Result, 1)}
		runs[i] = r
		go func() {
			r.done <- RunPlan(ctx, PlanOptions{Cwd: r.cwd, Plan: GatePlan{VerifyCmds: []string{"echo --goal-id same > marker"}}, Hooks: GateHooks{
				OnProcessStart: func(ctx context.Context, _ int, p ProcIdentity) error {
					r.started <- p
					select {
					case <-r.release:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				},
			}})
		}()
	}
	valid := regexp.MustCompile(`^Local\\agy-persistent-job-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	for i, r := range runs {
		select {
		case id := <-r.started:
			if !valid.MatchString(id.JobName) || id.PID <= 0 || id.PGID != 0 || id.StartTicks == "" {
				t.Fatalf("invalid job identity: %+v", id)
			}
			ids[i] = id
		case res := <-r.done:
			t.Fatalf("job never registered: %+v", res)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if _, err := os.Stat(filepath.Join(r.cwd, "marker")); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("suspended process ran before registration")
		}
	}
	if ids[0].JobName == ids[1].JobName {
		t.Fatal("jobs with identical --goal-id collided")
	}
	// Open by the persisted name, as a different database client would.
	ptr, err := syscall.UTF16PtrFromString(ids[0].JobName)
	if err != nil {
		t.Fatal(err)
	}
	const jobObjectTerminate = 0x0008
	h, _, err := kernel32.NewProc("OpenJobObjectW").Call(jobObjectTerminate, 0, uintptr(unsafe.Pointer(ptr)))
	if h == 0 {
		t.Fatalf("OpenJobObjectW: %v", err)
	}
	defer syscall.CloseHandle(syscall.Handle(h))
	if ok, _, err := terminateJob.Call(h, 1); ok == 0 {
		t.Fatalf("TerminateJobObject: %v", err)
	}
	for i, r := range runs {
		close(r.release)
		res := <-r.done
		if res.Passed != (i == 1) {
			t.Fatalf("job %d crossed cancellation boundary: %+v", i, res)
		}
		if _, err := os.Stat(filepath.Join(r.cwd, "marker")); (err == nil) != (i == 1) {
			t.Fatalf("job %d marker: %v", i, err)
		}
	}
}

func TestArtifactWindowsJunctionEscape(t *testing.T) {
	cwd := t.TempDir()
	outside := t.TempDir()
	if err := os.Mkdir(filepath.Join(cwd, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "out", "a-good"), []byte("valid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "outside"), []byte("external"), 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("cmd.exe", "/D", "/C", "mklink", "/J", filepath.Join(cwd, "out", "z-junction"), outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, output)
	}
	if report := InspectDeliverables(context.Background(), cwd, []string{"out"}); report.Passed || len(report.Issues) == 0 {
		t.Fatalf("escaping junction accepted: %+v", report)
	}
}

func TestRunWindowsJobTimeoutAndRegistrationGate(t *testing.T) {
	t.Run("timeout_kills_job_tree", func(t *testing.T) {
		dir := t.TempDir()
		start := time.Now()
		res := Run(context.Background(), Options{
			Cwd:       dir,
			VerifyCmd: "ping -n 30 127.0.0.1 > nul",
			Timeout:   400 * time.Millisecond,
		})
		elapsed := time.Since(start)
		if res.Passed || !res.TimedOut || res.ExitCode != 124 {
			t.Fatalf("expected timeout result, got %+v", res)
		}
		if elapsed > 4*time.Second {
			t.Fatalf("Windows job termination took too long: %s", elapsed)
		}
	})

	t.Run("execution_gated_on_registration", func(t *testing.T) {
		dir := t.TempDir()
		ranMarker := filepath.Join(dir, "ran.marker")
		res := Run(context.Background(), Options{
			Cwd:       dir,
			VerifyCmd: fmt.Sprintf("echo ran > %q", ranMarker),
			Timeout:   5 * time.Second,
			OnProcessStart: func(_ context.Context, _, _ int) error {
				time.Sleep(100 * time.Millisecond)
				return errors.New("simulated registration failure")
			},
		})
		if res.Passed || res.RegisterErr == nil {
			t.Fatalf("expected registration error failure, got %+v", res)
		}
		if _, err := os.Stat(ranMarker); !os.IsNotExist(err) {
			t.Fatalf("verify_cmd executed BEFORE OnProcessStart registration succeeded!")
		}
	})
}
