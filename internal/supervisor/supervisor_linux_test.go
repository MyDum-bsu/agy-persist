//go:build linux

package supervisor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"agy-persist/internal/store"
)

func TestP1RunWaveProcessBoundedWaitWhenGrandchildHoldsPipeOpen(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

	// Child starts a detached background sleeper (inheriting stdout/stderr fds) in a new session,
	// writes its artifact + result event, and exits immediately. Supervisor must NOT hang 30s!
	pidFile := filepath.Join(t.TempDir(), "detached.pid")
	fakeAgy := writeFakeAgy(t, fmt.Sprintf(`
setsid sh -c 'echo $$ > %q; exec sleep 30' &
echo "ok" > done.txt
printf '%%s\n' '{"event":"result","result":{"conversation_id":"conv-pipe","status":"SUCCESS","response":"done","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":100,"output_tokens":20,"total_tokens":120}}}'
`, pidFile))

	defer func() {
		if b, err := os.ReadFile(pidFile); err == nil {
			var pid int
			if _, err := fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &pid); err == nil && pid > 1 {
				_ = syscall.Kill(-pid, syscall.SIGKILL)
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	}()

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	g, err := st.CreateGoal(store.CreateGoalParams{
		Objective:    "bounded pipe drain on detached grandchild",
		Cwd:          cwd,
		VerifyCmd:    "grep -qx ok done.txt",
		Deliverables: []string{"done.txt"},
		AgyBin:       fakeAgy,
	})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	finalGoal, err := New(st, nil).RunGoal(context.Background(), g.ID)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("RunGoal: %v", err)
	}
	if finalGoal.Status != store.StatusComplete {
		t.Fatalf("expected complete, got %s", finalGoal.Status)
	}
	if elapsed > 6*time.Second {
		t.Fatalf("expected bounded pipe drain (~2s), took %s", elapsed)
	}
}
