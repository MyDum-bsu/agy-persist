//go:build windows

package verify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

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
