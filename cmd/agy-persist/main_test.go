package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agy-persist/internal/hooks"
	"agy-persist/internal/store"
)

// TestHelperHookProcess lets integration tests invoke the real CLI hook commands
// as a subprocess from a fake `agy` script without relying on a prebuilt binary.
func TestHelperHookProcess(t *testing.T) {
	if os.Getenv("AGY_PERSIST_TEST_HELPER") != "1" {
		return
	}
	var hookArgs []string
	for i, a := range os.Args {
		if a == "--" && i+1 < len(os.Args) {
			hookArgs = os.Args[i+1:]
			break
		}
	}
	code := runCLI(context.Background(), hookArgs, os.Stdin, os.Stdout, os.Stderr)
	os.Exit(code)
}

func TestCLIEndToEndRunStatusListReportPauseCancelResumeHook(t *testing.T) {
	t.Setenv(hooks.EnvGoalID, "")
	t.Setenv(hooks.EnvDBPath, "")

	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "ledger.db")

	fakeAgy := filepath.Join(t.TempDir(), "fake-agy")
	script := `#!/bin/sh
set -eu
echo "artifact" > out.txt
printf '%s\n' '{"event":"init","conversation_id":"conv-cli-1","init":{"model":"gemini-4-neon","cwd":"."}}'
printf '%s\n' '{"event":"result","result":{"conversation_id":"conv-cli-1","status":"SUCCESS","response":"done","duration_seconds":1.0,"num_turns":2,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":1000,"output_tokens":200,"thinking_tokens":50,"cache_read_tokens":800,"total_tokens":1250}}}'
`
	if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. version
	var out, errBuf bytes.Buffer
	if code := runCLI(context.Background(), []string{"version"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("version failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "agy-persist") {
		t.Fatalf("unexpected version output: %s", out.String())
	}

	// 2. run --json with fake agy
	out.Reset()
	errBuf.Reset()
	code := runCLI(context.Background(), []string{
		"run",
		"--name", "cli-smoke",
		"--goal", "create out.txt",
		"--cwd", cwd,
		"--verify", "grep -qx artifact out.txt",
		"--deliverable", "out.txt",
		"--model", "gemini-4-neon",
		"--effort", "xhigh",
		"--db", dbPath,
		"--agy-bin", fakeAgy,
		"--json",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("run failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	var runGoal store.Goal
	if err := json.Unmarshal(out.Bytes(), &runGoal); err != nil {
		t.Fatalf("unmarshal run json: %v\n%s", err, out.String())
	}
	if runGoal.Status != store.StatusComplete || runGoal.CacheReadTokens != 800 {
		t.Fatalf("unexpected run goal: %+v", runGoal)
	}

	// 3. status <goal-id> --json (flags after positional arg!)
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"status", runGoal.ID, "--db", dbPath, "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("status failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"cache_hit_pct": 80`) {
		t.Fatalf("expected cache_hit_pct 80 in status json: %s", out.String())
	}

	// 4. list --json
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"list", "--db", dbPath, "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), runGoal.ID) {
		t.Fatalf("list failed: code=%d out=%s stderr=%s", code, out.String(), errBuf.String())
	}

	// 5. report <goal-id>
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"report", runGoal.ID, "--db", dbPath}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("report failed: code=%d stderr=%s", code, errBuf.String())
	}
	for _, want := range []string{"# `agy-persist` Telemetry Report:", "| Cache Read Tokens | 800 (80.0%) |", "## Waves", "| 1 | completed |"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in markdown report:\n%s", want, out.String())
		}
	}

	// 6. pause & resume & cancel flow on a second goal
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	cwd2 := t.TempDir()
	g2, err := st.CreateGoal(store.CreateGoalParams{
		Name:         "pause-resume",
		Objective:    "create out.txt",
		Cwd:          cwd2,
		VerifyCmd:    "grep -qx artifact out.txt",
		Deliverables: []string{"out.txt"},
		AgyBin:       fakeAgy,
	})
	if err != nil {
		t.Fatal(err)
	}
	st.Close()

	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"pause", g2.ID, "--db", dbPath}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("pause failed: code=%d stderr=%s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"resume", g2.ID, "--db", dbPath, "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("resume failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	// 7. hook no-op fast path through CLI
	out.Reset()
	errBuf.Reset()
	emptyCwd := t.TempDir()
	if code := runCLI(context.Background(), []string{"hook", "stop"}, strings.NewReader(`{"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":"`+emptyCwd+`"}`), &out, &errBuf); code != 0 {
		t.Fatalf("hook stop failed: code=%d stderr=%s", code, errBuf.String())
	}
	if strings.TrimSpace(out.String()) != "{}" {
		t.Fatalf("expected {}, got %q", out.String())
	}

	// 8. Retired model rejected by CLI
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"run", "--goal", "test", "--model", "gemini-4-argon", "--cwd", cwd, "--db", dbPath}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("expected retired model to fail")
	}
}

func TestTwoLayerHookAndSupervisorWaveRotation(t *testing.T) {
	t.Setenv(hooks.EnvGoalID, "")
	t.Setenv(hooks.EnvDBPath, "")

	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "ledger.db")
	testBin := os.Args[0]

	// Fake agy invokes real SessionStart, PostToolUse (masking >512B), and Stop hooks across 2 waves:
	// - Wave 1 makes edits twice (max_continuations_per_wave=1 -> 1st Stop returns continue, 2nd Stop requests wave_rotation)
	// - Outer supervisor rotates cleanly to Wave 2 without tripping blocked
	// - Wave 2 fixes status.txt, Stop hook passes, outer verify passes -> complete!
	fakeAgy := filepath.Join(t.TempDir(), "fake-agy-2layer")
	script := fmt.Sprintf(`#!/bin/sh
set -eu
run_hook() {
  AGY_PERSIST_TEST_HELPER=1 %q -test.run=^TestHelperHookProcess$ -- hook "$1"
}

wave="${AGY_PERSIST_WAVE:-1}"
printf '{"event":"init","conversation_id":"conv-2l-%%s","init":{"model":"gemini-4-neon","cwd":"."}}\n' "$wave"

# Invoke SessionStart hook
ss=$(printf '{"conversationId":"conv-2l-%%s","cwd":"%%s","modelName":"gemini-4-neon"}' "$wave" "$PWD" | run_hook session-start)
echo "$ss" | grep -q '"injectSteps"'

if [ "$wave" = "1" ]; then
  # Invoke PostToolUse with >512 bytes output to trigger observation masking
  big=$(awk 'BEGIN { for (i=1; i<=80; i++) printf "line-%%02d-payload-0123456789\\n", i }')
  pt=$(printf '{"toolCall":{"id":"t1","name":"run_command"},"stepIdx":1,"result":"%%s","cwd":"%%s"}' "$big" "$PWD" | run_hook post-tool-use)
  echo "$pt" | grep -q '"overwriteResult"'

  echo "attempt-1" > status.txt
  s1=$(printf '{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":"%%s"}' "$PWD" | run_hook stop)
  echo "$s1" | grep -q '"continue"'

  echo "attempt-2" > status.txt
  s2=$(printf '{"executionNum":2,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":"%%s"}' "$PWD" | run_hook stop)
  [ "$s2" = "{}" ]

  printf '{"event":"result","result":{"conversation_id":"conv-2l-1","status":"SUCCESS","response":"rotating","num_turns":2,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":800,"output_tokens":120,"cache_read_tokens":400,"total_tokens":920}}}\n'
  exit 0
fi

echo "PASS" > status.txt
s3=$(printf '{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":"%%s"}' "$PWD" | run_hook stop)
[ "$s3" = "{}" ]
printf '{"event":"result","result":{"conversation_id":"conv-2l-2","status":"SUCCESS","response":"complete","num_turns":1,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":1000,"output_tokens":150,"cache_read_tokens":850,"total_tokens":1150}}}\n'
`, testBin)
	if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{
		"run",
		"--name", "two-layer-rotation",
		"--goal", "make status.txt PASS",
		"--cwd", cwd,
		"--verify", "grep -qx PASS status.txt",
		"--deliverable", "status.txt",
		"--max-continuations-per-wave", "1",
		"--max-no-progress", "3",
		"--mask-bytes", "512",
		"--db", dbPath,
		"--agy-bin", fakeAgy,
		"--json",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("two-layer run failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	var g store.Goal
	if err := json.Unmarshal(out.Bytes(), &g); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, out.String())
	}
	if g.Status != store.StatusComplete {
		t.Fatalf("expected complete, got %s", g.Status)
	}
	if g.CurrentWave != 2 {
		t.Fatalf("expected 2 waves, got %d", g.CurrentWave)
	}
	if g.FalseDoneIntercepts != 2 {
		t.Fatalf("expected 2 false_done_intercepts, got %d", g.FalseDoneIntercepts)
	}
	if g.MaskedToolOutputs != 1 || g.MaskedBytesSaved <= 0 {
		t.Fatalf("expected 1 masked tool output, got outputs=%d saved=%d", g.MaskedToolOutputs, g.MaskedBytesSaved)
	}
	if g.TotalTokens != 2070 || g.CacheReadTokens != 1250 {
		t.Fatalf("unexpected token aggregation: total=%d cache=%d", g.TotalTokens, g.CacheReadTokens)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	waves, err := st.ListWaves(g.ID)
	if err != nil || len(waves) != 2 {
		t.Fatalf("expected 2 waves, got %+v (err=%v)", waves, err)
	}
	if waves[0].Status != store.WaveRotated || waves[0].HandoffReason != "wave_rotation" || waves[0].HookContinuations != 1 {
		t.Fatalf("unexpected wave 1: %+v", waves[0])
	}
	if waves[1].Status != store.WaveCompleted || !waves[1].VerifyPassed {
		t.Fatalf("unexpected wave 2: %+v", waves[1])
	}
}
