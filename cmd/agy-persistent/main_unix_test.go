//go:build unix

package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agy-persistent/internal/hooks"
	"agy-persistent/internal/mcp"
	"agy-persistent/internal/store"
	_ "modernc.org/sqlite"
)

func TestDetachedMCPUsesActualCLIIntent(t *testing.T) {
	clearTestEnv(t)
	t.Setenv("MCP_CLI_TEST_HELPER", "1")
	cwd := t.TempDir()
	db := filepath.Join(t.TempDir(), "state", "ledger.db")
	agy := filepath.Join(t.TempDir(), "fake-agy")
	if err := os.WriteFile(agy, []byte(`#!/bin/sh
printf '%s\n' '{"event":"result","result":{"status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL"}}'
`), 0o755); err != nil {
		t.Fatal(err)
	}
	srv := mcp.NewServer("", nil)
	srv.DefaultDB = db
	srv.SelfBin, srv.SelfPrefixArgs = os.Args[0], []string{"-test.run=^TestHelperHookProcess$", "--"}
	call := func(name string, args map[string]any) (id, intent string) {
		t.Helper()
		req, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := srv.Serve(context.Background(), bytes.NewReader(append(req, '\n')), &out); err != nil {
			t.Fatal(err)
		}
		var frame struct {
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal(out.Bytes(), &frame); err != nil || frame.Result.IsError || len(frame.Result.Content) != 1 {
			t.Fatalf("%s: %s", name, out.String())
		}
		var payload struct {
			ID     string `json:"goal_id"`
			Intent string `json:"intent_id"`
			Status string `json:"status"`
		}
		if err := json.Unmarshal([]byte(frame.Result.Content[0].Text), &payload); err != nil || payload.ID == "" || !uuidV4.MatchString(payload.Intent) || payload.Status == "starting_timeout" {
			t.Fatalf("unconfirmed %s: %s", name, out.String())
		}
		return payload.ID, payload.Intent
	}
	id, intent := call("persist_start", map[string]any{"goal": "two detached runs", "cwd": cwd, "verify_cmds": []string{"test -s ready", "echo passed > verified"}, "max_waves": 1, "agy_bin": agy})
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	waitFor := func(want string, gen int64, expectedIntent string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			g, err := st.GetGoal(id)
			if err == nil && g.Status == want && g.SupervisorPID == 0 && g.RunGen == gen && g.AdmissionPrevGen == gen-1 && g.AdmissionIntentID == expectedIntent {
				if lock, err := store.AcquireWorkspaceLock(cwd); err == nil {
					lock.Release()
					return
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("detached CLI did not finish its own generation %d as %s", gen, want)
	}
	waitFor(store.StatusBlocked, 1, intent)
	if err := os.WriteFile(filepath.Join(cwd, "ready"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	resumed, nextIntent := call("persist_resume", map[string]any{"goal_id": id, "max_waves": 2})
	if id != resumed || intent == nextIntent {
		t.Fatal("resume reused an admission or changed the goal")
	}
	waitFor(store.StatusComplete, 2, nextIntent)
	if data, err := os.ReadFile(filepath.Join(cwd, "verified")); err != nil || string(data) != "passed\n" {
		t.Fatalf("detached ordered gate: %q %v", data, err)
	}
}

func TestCLIStopTerminatesActiveVerifier(t *testing.T) {
	for _, command := range []string{"pause", "cancel"} {
		t.Run(command, func(t *testing.T) {
			clearTestEnv(t)
			cwd := t.TempDir()
			db := filepath.Join(t.TempDir(), "state", "ledger.db")
			agy := filepath.Join(t.TempDir(), "fake-agy")
			if err := os.WriteFile(agy, []byte(`#!/bin/sh
printf '%s\n' '{"event":"result","result":{"status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL"}}'
`), 0o755); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var out, diag bytes.Buffer
			done := make(chan int, 1)
			go func() {
				done <- runCLI(ctx, []string{"run", "--goal-id", "live", "--goal", "long check", "--cwd", cwd, "--db", db, "--agy-bin", agy, "--verify", "echo started > ready; exec sleep 30", "--verify", "touch forbidden", "--json"}, strings.NewReader(""), &out, &diag)
			}()
			for deadline := time.Now().Add(8 * time.Second); ; {
				if _, err := os.Stat(filepath.Join(cwd, "ready")); err == nil {
					break
				}
				if time.Now().After(deadline) {
					cancel()
					<-done
					t.Fatalf("verifier never released: %s", diag.String())
				}
				time.Sleep(20 * time.Millisecond)
			}
			st, err := store.Open(db)
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			wave, err := st.GetWave("live", 1)
			if err != nil || wave.VerifyPID <= 1 || wave.VerifyStartTicks == "" {
				t.Fatalf("verifier not registered: %v", err)
			}
			var stopped, stopErr bytes.Buffer
			if code := runCLI(ctx, []string{command, "live", "--json", "--db", db}, strings.NewReader(""), &stopped, &stopErr); code != 0 {
				t.Fatalf("stop failed: %d %s", code, stopErr.String())
			}
			select {
			case code := <-done:
				if code == 0 {
					t.Fatal("revoked verifier completed the run")
				}
			case <-time.After(6 * time.Second):
				t.Fatal("supervisor did not exit after verifier revoke")
			}
			if !store.IsProcessConfirmedDead(wave.VerifyPID, wave.VerifyStartTicks) {
				t.Fatal("verifier survived revocation")
			}
			if _, err := os.Stat(filepath.Join(cwd, "forbidden")); !os.IsNotExist(err) {
				t.Fatal("a later gate ran after cancellation")
			}
			want := store.StatusPaused
			if command == "cancel" {
				want = store.StatusCanceled
			}
			g, err := st.GetGoal("live")
			if err != nil || g.Status != want || g.SettlementEpoch == 0 {
				t.Fatalf("unfenced disposition: %v", err)
			}
		})
	}
}

func TestCLIOrderedVerifyAndGenerationBoundResume(t *testing.T) {
	clearTestEnv(t)
	cwd := t.TempDir()
	db := filepath.Join(t.TempDir(), "state", "ledger.db")
	agy := filepath.Join(t.TempDir(), "fake-agy")
	if err := os.WriteFile(agy, []byte(`#!/bin/sh
printf '%s\n' '{"event":"result","result":{"status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL"}}'
`), 0o755); err != nil {
		t.Fatal(err)
	}
	cli := func(want int, args ...string) store.Goal {
		t.Helper()
		var out, diag bytes.Buffer
		code := runCLI(context.Background(), append(args, "--db", db, "--json"), strings.NewReader(""), &out, &diag)
		if code != want {
			t.Fatalf("%s: code=%d, want=%d; %s", args[0], code, want, diag.String())
		}
		for _, bad := range []string{"SecretEchoCanary", "privateCommandCanary", `"verify_cmd"`, `"verify_cmds"`, `"run_token"`} {
			if strings.Contains(out.String()+diag.String(), bad) {
				t.Fatalf("%s leaked %q", args[0], bad)
			}
		}
		var goal store.Goal
		if want != 1 {
			if err := json.Unmarshal(out.Bytes(), &goal); err != nil {
				t.Fatal(err)
			}
		}
		return goal
	}
	first := "  printf 'first\\n' >> trace; test -s ready  "
	second := "printf 'second\\n' >> trace; : privateCommandCanary"
	blocked := cli(2, "run", "--goal", "API_KEY=SecretEchoCanary", "--verify", first, "--verify="+second, "--cwd", cwd, "--agy-bin", agy, "--max-waves", "1")
	if blocked.Status != store.StatusBlocked || blocked.RunGen != 1 || !uuidV4.MatchString(blocked.AdmissionIntentID) {
		t.Fatalf("first generation: status=%s gen=%d", blocked.Status, blocked.RunGen)
	}
	if data, err := os.ReadFile(filepath.Join(cwd, "trace")); err != nil || string(data) != "first\n" {
		t.Fatalf("first failed gate did not stop execution: %q %v", data, err)
	}
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	row, err := st.GetGoal(blocked.ID)
	if err != nil || len(row.VerifyCmds) != 2 || row.VerifyCmds[0] != first || row.VerifyCmds[1] != second {
		t.Fatalf("contract changed before execution: %v", err)
	}
	if _, err := st.DB().Exec(`UPDATE goals SET execution_mode='unknown',yolo=1,yolo_explicit=0 WHERE id=?`, blocked.ID); err != nil {
		t.Fatal(err)
	}
	cli(1, "resume", blocked.ID, "--yolo=false")
	cli(1, "resume", blocked.ID, "--reconcile-mode=supervised")
	row, err = st.GetGoal(blocked.ID)
	if err != nil || row.RunGen != 1 || row.ExecutionMode != store.ModeUnknown || row.YoloExplicit {
		t.Fatalf("reconciliation granted implicit consent or changed ownership: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cwd, "ready"), []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	complete := cli(0, "resume", blocked.ID, "--reconcile-mode=supervised", "--yolo=false", "--max-waves", "2")
	if complete.Status != store.StatusComplete || complete.ExecutionMode != store.ModeSupervised || complete.Yolo || complete.RunGen != 2 || complete.AdmissionPrevGen != 1 || complete.AdmissionIntentID == blocked.AdmissionIntentID {
		t.Fatalf("resumed generation: status=%s gen=%d", complete.Status, complete.RunGen)
	}
	if data, err := os.ReadFile(filepath.Join(cwd, "trace")); err != nil || string(data) != "first\nfirst\nsecond\n" {
		t.Fatalf("wrong verify order: %q %v", data, err)
	}
}

func TestCLIRejectsClaimedWorkspaceAcrossDBs(t *testing.T) {
	clearTestEnv(t)
	stateDir, err := store.ResolveStateDir()
	if err != nil {
		t.Fatal(err)
	}
	cwd := t.TempDir()
	owner, err := store.Open(filepath.Join(t.TempDir(), "owner", "ledger.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	winner, err := owner.ArmGoal(context.Background(), stateDir, store.CreateGoalParams{ID: "shared", Objective: "armed owner", Cwd: cwd, VerifyCmd: "exit 0"}, "claim-chat")
	if err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "other", "ledger.db")
	var out, diag bytes.Buffer
	code := runCLI(context.Background(), []string{"run", "--goal-id", winner.ID, "--goal", "contender", "--verify", "exit 0", "--cwd", cwd, "--db", other, "--agy-bin", "/bin/false"}, strings.NewReader(""), &out, &diag)
	if code != 1 || !strings.Contains(diag.String(), store.ErrWorkspaceLocked.Error()) {
		t.Fatalf("cross-DB admission: code=%d %s", code, diag.String())
	}
	loser, err := store.Open(other)
	if err != nil {
		t.Fatal(err)
	}
	defer loser.Close()
	if goals, err := loser.ListGoals(10); err != nil || len(goals) != 0 {
		t.Fatalf("phantom contender: count=%d err=%v", len(goals), err)
	}
	if g, err := owner.GetGoal(winner.ID); err != nil || g.Status != store.StatusActive || g.RunGen != 1 {
		t.Fatalf("winner disturbed: %v", err)
	}
}

func TestCLIEndToEndRunStatusListReportPauseCancelResumeHook(t *testing.T) {
	clearTestEnv(t)

	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")

	argsLog := filepath.Join(t.TempDir(), "agy-args.txt")
	fakeAgy := filepath.Join(t.TempDir(), "fake-agy")
	script := fmt.Sprintf(`#!/bin/sh
set -eu
printf '%%s\n' "$*" >> %q
echo "artifact" > out.txt
printf '%%s\n' '{"event":"init","conversation_id":"conv-cli-1","init":{"model":"gemini-4-neon","cwd":"."}}'
printf '%%s\n' '{"event":"result","result":{"conversation_id":"conv-cli-1","status":"SUCCESS","response":"done","duration_seconds":1.0,"num_turns":2,"finished_reason":"NO_TOOL_CALL","usage":{"input_tokens":1000,"output_tokens":200,"thinking_tokens":50,"cache_read_tokens":800,"total_tokens":1250}}}'
`, argsLog)
	if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. version
	var out, errBuf bytes.Buffer
	if code := runCLI(context.Background(), []string{"version"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("version failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "agy-persistent") {
		t.Fatalf("unexpected version output: %s", out.String())
	}

	// 2. run --json with fake agy (default --yolo=false MUST NOT pass --dangerously-skip-permissions!)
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
	if runGoal.Status != store.StatusComplete || runGoal.CacheReadTokens != 800 || runGoal.Yolo {
		t.Fatalf("unexpected run goal: %+v", runGoal)
	}
	// Verify default --yolo=false omitted --dangerously-skip-permissions.
	loggedArgs, _ := os.ReadFile(argsLog)
	if strings.Contains(string(loggedArgs), "--dangerously-skip-permissions") {
		t.Fatalf("P1 #1 violation: default run passed --dangerously-skip-permissions without explicit --yolo")
	}

	// 2b. Explicit --yolo MUST pass --dangerously-skip-permissions.
	cwdYolo := t.TempDir()
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"run",
		"--name", "cli-yolo",
		"--goal", "create out.txt with yolo",
		"--cwd", cwdYolo,
		"--verify", "grep -qx artifact out.txt",
		"--deliverable", "out.txt",
		"--yolo",
		"--db", dbPath,
		"--agy-bin", fakeAgy,
		"--json",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("yolo run failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	loggedArgs2, _ := os.ReadFile(argsLog)
	if !strings.Contains(string(loggedArgs2), "--dangerously-skip-permissions") {
		t.Fatalf("expected explicit --yolo to pass --dangerously-skip-permissions")
	}

	// 3. status <goal-id> --json (consistent cache_hit_pct: 800/(1000+800) = 44.44%)
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{"status", runGoal.ID, "--db", dbPath, "--json"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("status failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"cache_hit_pct": 44.44`) {
		t.Fatalf("expected consistent cache_hit_pct ~44.44 in status json: %s", out.String())
	}
	// Ensure run_token is NEVER leaked in JSON status output!
	if strings.Contains(out.String(), "run_token") {
		t.Fatalf("security leak: run_token appeared in status json: %s", out.String())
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
	for _, want := range []string{"# `agy-persistent` Telemetry Report:", "| Cache Read Tokens | 800 (44.4%) |", "## Waves", "| 1 | completed |"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in markdown report:\n%s", want, out.String())
		}
	}

	// 6. pause & resume flow on a second goal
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

	// 8. P1 #1: Gateless run (no --verify and no --deliverable) MUST be rejected!
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"run", "--goal", "no gate", "--cwd", cwd, "--db", dbPath, "--agy-bin", fakeAgy}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("expected gateless run to fail non-zero")
	}

	// 9. P1 #1: Missing agy binary MUST fail non-zero and NEVER mark complete!
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"run", "--goal", "missing bin", "--verify", "true", "--cwd", t.TempDir(), "--db", dbPath, "--agy-bin", "/nonexistent/agy-bin"}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("expected missing agy binary to fail non-zero")
	}

	// 10. P1 #2: Escaping/whitespace deliverables rejected at CLI!
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"run", "--goal", "bad deliv", "--deliverable", "../outside.txt", "--cwd", cwd, "--db", dbPath, "--agy-bin", fakeAgy}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("expected escaping deliverable to fail")
	}
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"run", "--goal", "empty deliv", "--deliverable", "   ", "--cwd", cwd, "--db", dbPath, "--agy-bin", fakeAgy}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("expected whitespace deliverable to fail")
	}

	// 11. Retired model rejected by CLI
	out.Reset()
	errBuf.Reset()
	if code := runCLI(context.Background(), []string{"run", "--goal", "test", "--verify", "true", "--model", "gemini-4-argon", "--cwd", cwd, "--db", dbPath}, strings.NewReader(""), &out, &errBuf); code == 0 {
		t.Fatalf("expected retired model to fail")
	}
}

func TestTwoLayerHookAndSupervisorWaveRotationAndProvisionalStop(t *testing.T) {
	clearTestEnv(t)

	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")
	testBin := os.Args[0]

	// Fake agy invokes real SessionStart, PostToolUse (masking >512B), and Stop hooks across 2 waves:
	// - Wave 1 makes edits twice (max_continuations_per_wave=1 -> 1st Stop returns continue, 2nd Stop requests wave_rotation)
	// - Outer supervisor rotates cleanly to Wave 2 without tripping blocked
	// - Wave 2 fixes status.txt, Stop hook records PROVISIONAL pass only, outer verify commits terminal complete!
	fakeAgy := filepath.Join(t.TempDir(), "fake-agy-2layer")
	script := fmt.Sprintf(`#!/bin/sh
set -eu
run_hook() {
  AGY_PERSISTENT_TEST_HELPER=1 %q -test.run=^TestHelperHookProcess$ -- hook "$1"
}

wave="${AGY_PERSISTENT_WAVE:-1}"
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
	if waves[1].Status != store.WaveCompleted || !waves[1].VerifyPassed || !waves[1].HookVerifyPassed {
		t.Fatalf("unexpected wave 2: %+v", waves[1])
	}
}

func TestTwoLayerUserCanceledInStopHookStopsWithoutNextWave(t *testing.T) {
	clearTestEnv(t)

	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")
	testBin := os.Args[0]
	waveCountFile := filepath.Join(t.TempDir(), "waves.count")

	fakeAgy := filepath.Join(t.TempDir(), "fake-agy-user-cancel")
	script := fmt.Sprintf(`#!/bin/sh
set -eu
echo "$AGY_PERSISTENT_WAVE" >> %q
run_hook() {
  AGY_PERSISTENT_TEST_HELPER=1 %q -test.run=^TestHelperHookProcess$ -- hook "$1"
}
s=$(printf '{"executionNum":1,"terminationReason":"USER_CANCELED","fullyIdle":true,"cwd":"%%s"}' "$PWD" | run_hook stop)
[ "$s" = "{}" ]
printf '{"event":"result","result":{"conversation_id":"conv-uc","status":"ERROR","error":"canceled by user","num_turns":1,"finished_reason":"USER_CANCELED"}}\n'
`, waveCountFile, testBin)
	if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{
		"run",
		"--goal", "stop on USER_CANCELED",
		"--cwd", cwd,
		"--verify", "false",
		"--max-waves", "5",
		"--db", dbPath,
		"--agy-bin", fakeAgy,
		"--json",
	}, strings.NewReader(""), &out, &errBuf)
	if code == 0 {
		t.Fatalf("expected non-zero exit code for canceled goal")
	}

	var g store.Goal
	if err := json.Unmarshal(out.Bytes(), &g); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, out.String())
	}
	if g.Status != store.StatusCanceled {
		t.Fatalf("expected canceled status after USER_CANCELED, got %s", g.Status)
	}
	raw, _ := os.ReadFile(waveCountFile)
	if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) != 1 {
		t.Fatalf("expected exactly 1 wave (no retry after USER_CANCELED), got %v", lines)
	}
}

func TestTwoLayerOuterVerifyFailAfterProvisionalStopPassKeepsGoalActive(t *testing.T) {
	clearTestEnv(t)

	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")
	testBin := os.Args[0]

	// Wave 1 passes Stop hook provisionally, then breaks state before exit -> outer verify FAILS,
	// goal stays active with empty completed_at, shifts to Wave 2 which passes both -> complete!
	fakeAgy := filepath.Join(t.TempDir(), "fake-agy-provisional")
	script := fmt.Sprintf(`#!/bin/sh
set -eu
run_hook() {
  AGY_PERSISTENT_TEST_HELPER=1 %q -test.run=^TestHelperHookProcess$ -- hook "$1"
}
wave="${AGY_PERSISTENT_WAVE:-1}"
if [ "$wave" = "1" ]; then
  echo "OK" > target.txt
  s=$(printf '{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":"%%s"}' "$PWD" | run_hook stop)
  [ "$s" = "{}" ]
  # Break target.txt after provisional Stop pass so outer supervisor verify MUST fail!
  echo "BROKEN" > target.txt
  printf '{"event":"result","result":{"conversation_id":"c-p1","status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL"}}\n'
  exit 0
fi
echo "OK" > target.txt
s=$(printf '{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":"%%s"}' "$PWD" | run_hook stop)
[ "$s" = "{}" ]
printf '{"event":"result","result":{"conversation_id":"c-p2","status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL"}}\n'
`, testBin)
	if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{
		"run",
		"--goal", "provisional stop then outer fail then wave 2 pass",
		"--cwd", cwd,
		"--verify", "grep -qx OK target.txt",
		"--deliverable", "target.txt",
		"--max-waves", "3",
		"--db", dbPath,
		"--agy-bin", fakeAgy,
		"--json",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("run failed: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}

	st, _ := store.Open(dbPath)
	defer st.Close()
	var g store.Goal
	_ = json.Unmarshal(out.Bytes(), &g)
	if g.Status != store.StatusComplete || g.CurrentWave != 2 {
		t.Fatalf("expected wave 2 complete, got status=%s wave=%d", g.Status, g.CurrentWave)
	}
	waves, _ := st.ListWaves(g.ID)
	if len(waves) != 2 {
		t.Fatalf("expected 2 waves, got %d", len(waves))
	}
	if !waves[0].HookVerifyPassed || waves[0].VerifyPassed {
		t.Fatalf("expected wave 1 hook_verify_passed=true & verify_passed=false, got %+v", waves[0])
	}
	if !waves[1].HookVerifyPassed || !waves[1].VerifyPassed {
		t.Fatalf("expected wave 2 both hook & outer verify passed, got %+v", waves[1])
	}
}

func TestCLICancelSignalsRunningChildPromptly(t *testing.T) {
	clearTestEnv(t)

	cwd := t.TempDir()
	dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")
	readyFile := filepath.Join(cwd, "child.ready")

	fakeAgy := filepath.Join(t.TempDir(), "fake-agy-slow")
	script := fmt.Sprintf("#!/bin/sh\ntouch %q\nexec sleep 30\n", readyFile)
	if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	runDone := make(chan int, 1)
	var runOut, runErr bytes.Buffer
	go func() {
		code := runCLI(context.Background(), []string{
			"run",
			"--goal", "cancel running child",
			"--cwd", cwd,
			"--verify", "false",
			"--db", dbPath,
			"--agy-bin", fakeAgy,
			"--json",
		}, strings.NewReader(""), &runOut, &runErr)
		runDone <- code
	}()

	// Wait until child is running and PID recorded.
	deadline := time.Now().Add(5 * time.Second)
	var goalID string
	for time.Now().Before(deadline) {
		if _, err := os.Stat(readyFile); err == nil {
			st, err := store.Open(dbPath)
			if err == nil {
				if g, err := st.LatestGoal(); err == nil {
					if w, err := st.GetWave(g.ID, 1); err == nil && w.ChildPGID > 0 {
						goalID = g.ID
						st.Close()
						break
					}
				}
				st.Close()
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if goalID == "" {
		t.Fatalf("timed out waiting for active child wave")
	}

	// Issue CLI cancel -> must update SQLite AND signal child so supervisor exits promptly!
	cancelStart := time.Now()
	var cOut, cErr bytes.Buffer
	if code := runCLI(context.Background(), []string{"cancel", goalID, "--db", dbPath}, strings.NewReader(""), &cOut, &cErr); code != 0 {
		t.Fatalf("cli cancel failed: code=%d stderr=%s", code, cErr.String())
	}

	select {
	case <-runDone:
	case <-time.After(4 * time.Second):
		t.Fatalf("running supervisor did not exit promptly after cli cancel")
	}
	if elapsed := time.Since(cancelStart); elapsed > 4*time.Second {
		t.Fatalf("cli cancel took too long to stop child: %s", elapsed)
	}

	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	gFinal, err := st.GetGoal(goalID)
	if err != nil {
		t.Fatal(err)
	}
	if gFinal.Status != store.StatusCanceled {
		t.Fatalf("expected goal status canceled after cli cancel, got %s", gFinal.Status)
	}
}

func TestR2CLITrustBoundaryWallPrecisionLegacyResumeCancelDedupAndHookExitCode(t *testing.T) {
	// 1. Unset HOME, XDG_STATE_HOME, AGY_PERSISTENT_DB -> CLI run MUST fail closed without creating .agy-persistent-state in cwd!
	t.Run("fail_closed_without_env_and_reject_relative_env", func(t *testing.T) {
		cwd := t.TempDir()
		t.Setenv("HOME", "")
		t.Setenv("XDG_STATE_HOME", "")
		t.Setenv("AGY_PERSISTENT_DB", "")
		t.Setenv("AGY_PERSIST_DB", "")
		var out, errBuf bytes.Buffer
		if code := runCLI(context.Background(), []string{
			"run", "--goal", "should fail", "--verify", "true", "--cwd", cwd, "--agy-bin", "/bin/true",
		}, strings.NewReader(""), &out, &errBuf); code == 0 {
			t.Fatalf("expected non-zero exit when HOME/XDG_STATE_HOME/AGY_PERSISTENT_DB unset")
		}
		if _, err := os.Stat(filepath.Join(cwd, ".agy-persistent-state")); !os.IsNotExist(err) {
			t.Fatalf("CLI created relative .agy-persistent-state inside cwd!")
		}

		// Relative XDG_STATE_HOME rejected.
		t.Setenv("XDG_STATE_HOME", "rel-xdg")
		out.Reset()
		errBuf.Reset()
		if code := runCLI(context.Background(), []string{
			"run", "--goal", "rel xdg", "--verify", "true", "--cwd", cwd, "--agy-bin", "/bin/true",
		}, strings.NewReader(""), &out, &errBuf); code == 0 {
			t.Fatalf("expected non-zero exit for relative XDG_STATE_HOME")
		}

		// Relative AGY_PERSISTENT_DB rejected.
		t.Setenv("XDG_STATE_HOME", "")
		t.Setenv("HOME", t.TempDir())
		t.Setenv("AGY_PERSISTENT_DB", "rel/ledger.db")
		out.Reset()
		errBuf.Reset()
		if code := runCLI(context.Background(), []string{
			"run", "--goal", "rel db", "--verify", "true", "--cwd", cwd, "--agy-bin", "/bin/true",
		}, strings.NewReader(""), &out, &errBuf); code == 0 {
			t.Fatalf("expected non-zero exit for relative AGY_PERSISTENT_DB")
		}
	})

	// 2. Reject sub-second / fractional --wall-budget (e.g., 100ms) on both run and resume!
	t.Run("reject_subsecond_wall_budget", func(t *testing.T) {
		clearTestEnv(t)
		cwd := t.TempDir()
		dbPath := filepath.Join(t.TempDir(), "state", "ledger.db")
		var out, errBuf bytes.Buffer
		if code := runCLI(context.Background(), []string{
			"run", "--goal", "subsec wall", "--verify", "true", "--wall-budget", "100ms", "--cwd", cwd, "--db", dbPath,
		}, strings.NewReader(""), &out, &errBuf); code == 0 {
			t.Fatalf("expected --wall-budget 100ms on run to be rejected")
		}
		out.Reset()
		errBuf.Reset()
		if code := runCLI(context.Background(), []string{
			"resume", "g-doesnotmatter", "--wall-budget", "100ms", "--db", dbPath,
		}, strings.NewReader(""), &out, &errBuf); code == 0 {
			t.Fatalf("expected --wall-budget 100ms on resume to be rejected")
		}
	})

	// 3. Legacy v1 DB resume validation (empty gate rejected without wave; yolo=1 requires explicit --yolo on resume).
	t.Run("legacy_v1_resume_gate_and_explicit_yolo", func(t *testing.T) {
		clearTestEnv(t)
		cwd := t.TempDir()
		dbPath := filepath.Join(t.TempDir(), "state", "v1.db")
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
			t.Fatal(err)
		}
		argsLog := filepath.Join(t.TempDir(), "legacy-args.log")
		fakeAgy := filepath.Join(t.TempDir(), "fake-agy-legacy")
		script := fmt.Sprintf(`#!/bin/sh
set -eu
printf '%%s\n' "$*" >> %q
printf '%%s\n' '{"event":"result","result":{"conversation_id":"c-leg","status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL"}}'
`, argsLog)
		if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}

		raw, err := sql.Open("sqlite", "file:"+dbPath)
		if err != nil {
			t.Fatal(err)
		}
		_, err = raw.Exec(`
			CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);
			CREATE TABLE goals (
				id TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '', objective TEXT NOT NULL, cwd TEXT NOT NULL,
				verify_cmd TEXT NOT NULL DEFAULT '', deliverables_json TEXT NOT NULL DEFAULT '[]',
				model TEXT NOT NULL DEFAULT 'gemini-4-neon', effort TEXT NOT NULL DEFAULT 'xhigh',
				use_native_goal INTEGER NOT NULL DEFAULT 0, yolo INTEGER NOT NULL DEFAULT 0,
				agy_bin TEXT NOT NULL DEFAULT 'agy', max_waves INTEGER NOT NULL DEFAULT 10,
				max_continuations_per_wave INTEGER NOT NULL DEFAULT 5, max_no_progress INTEGER NOT NULL DEFAULT 3,
				verify_timeout_sec INTEGER NOT NULL DEFAULT 120, wave_timeout_sec INTEGER NOT NULL DEFAULT 1200,
				wall_budget_sec INTEGER NOT NULL DEFAULT 14400, token_budget INTEGER NOT NULL DEFAULT 0,
				mask_bytes INTEGER NOT NULL DEFAULT 6144, quota_backoff_ms INTEGER NOT NULL DEFAULT 300000,
				max_quota_waits INTEGER NOT NULL DEFAULT 6, status TEXT NOT NULL DEFAULT 'active',
				current_wave INTEGER NOT NULL DEFAULT 0, no_progress_streak INTEGER NOT NULL DEFAULT 0,
				last_error_hash TEXT NOT NULL DEFAULT '', last_error_tail TEXT NOT NULL DEFAULT '',
				last_workspace_fp TEXT NOT NULL DEFAULT '', last_verify_status TEXT NOT NULL DEFAULT '',
				last_verify_exit_code INTEGER NOT NULL DEFAULT 0, last_verify_summary TEXT NOT NULL DEFAULT '',
				false_done_intercepts INTEGER NOT NULL DEFAULT 0, masked_tool_outputs INTEGER NOT NULL DEFAULT 0,
				masked_bytes_saved INTEGER NOT NULL DEFAULT 0, quota_waits INTEGER NOT NULL DEFAULT 0,
				input_tokens INTEGER NOT NULL DEFAULT 0, output_tokens INTEGER NOT NULL DEFAULT 0,
				thinking_tokens INTEGER NOT NULL DEFAULT 0, cache_read_tokens INTEGER NOT NULL DEFAULT 0,
				total_tokens INTEGER NOT NULL DEFAULT 0, wall_seconds REAL NOT NULL DEFAULT 0,
				created_at TEXT NOT NULL, updated_at TEXT NOT NULL, completed_at TEXT NOT NULL DEFAULT ''
			);
			CREATE TABLE waves (
				id INTEGER PRIMARY KEY AUTOINCREMENT, goal_id TEXT NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
				wave_num INTEGER NOT NULL, conversation_id TEXT NOT NULL DEFAULT '', pid INTEGER NOT NULL DEFAULT 0,
				status TEXT NOT NULL DEFAULT 'active', handoff_reason TEXT NOT NULL DEFAULT '',
				termination_reason TEXT NOT NULL DEFAULT '', hook_continuations INTEGER NOT NULL DEFAULT 0,
				num_turns INTEGER NOT NULL DEFAULT 0, input_tokens INTEGER NOT NULL DEFAULT 0,
				output_tokens INTEGER NOT NULL DEFAULT 0, thinking_tokens INTEGER NOT NULL DEFAULT 0,
				cache_read_tokens INTEGER NOT NULL DEFAULT 0, total_tokens INTEGER NOT NULL DEFAULT 0,
				duration_seconds REAL NOT NULL DEFAULT 0, verify_passed INTEGER NOT NULL DEFAULT 0,
				error TEXT NOT NULL DEFAULT '', started_at TEXT NOT NULL, ended_at TEXT NOT NULL DEFAULT '',
				UNIQUE(goal_id, wave_num)
			);
			CREATE TABLE events (
				id INTEGER PRIMARY KEY AUTOINCREMENT, goal_id TEXT NOT NULL REFERENCES goals(id) ON DELETE CASCADE,
				wave_num INTEGER NOT NULL DEFAULT 0, event_type TEXT NOT NULL, message TEXT NOT NULL DEFAULT '',
				data_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
			);
			INSERT INTO schema_migrations VALUES (1, 'init_goals_waves_events', '2026-01-01T00:00:00Z');
		`)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`INSERT INTO goals(id, objective, cwd, verify_cmd, deliverables_json, yolo, agy_bin, status, created_at, updated_at) VALUES ('v1-empty', 'no gate', ?, '', '[]', 0, ?, 'paused', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`, cwd, fakeAgy); err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`INSERT INTO goals(id, objective, cwd, verify_cmd, deliverables_json, yolo, agy_bin, status, created_at, updated_at) VALUES ('v1-yolo', 'legacy yolo', ?, 'true', '[]', 1, ?, 'paused', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`, cwd, fakeAgy); err != nil {
			t.Fatal(err)
		}
		if _, err := raw.Exec(`UPDATE goals SET name='API_KEY=BeforeMigrationCanary', last_error_tail='password=BeforeMigrationCanary' WHERE id='v1-yolo'`); err != nil {
			t.Fatal(err)
		}
		raw.Close()
		if err := os.Chmod(dbPath, 0o600); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		// Empty gate MUST fail immediately without launching any wave!
		if code := runCLI(context.Background(), []string{"resume", "v1-empty", "--db", dbPath}, strings.NewReader(""), &out, &errBuf); code == 0 {
			t.Fatalf("expected legacy v1 empty-gate resume to fail")
		}
		if _, err := os.Stat(argsLog); !os.IsNotExist(err) {
			t.Fatalf("legacy v1 empty-gate resume launched a wave before failing!")
		}

		// A pre-v6 row need not have been sanitized at write time.
		out.Reset()
		errBuf.Reset()
		if code := runCLI(context.Background(), []string{"status", "v1-yolo", "--json", "--db", dbPath}, strings.NewReader(""), &out, &errBuf); code != 0 || strings.Contains(out.String(), "BeforeMigrationCanary") || !strings.Contains(out.String(), "[REDACTED]") {
			t.Fatalf("legacy row was not sanitized on read: code=%d stderr=%s", code, errBuf.String())
		}

		// Legacy yolo=1 WITHOUT --yolo MUST fail without launching any wave!
		out.Reset()
		errBuf.Reset()
		if code := runCLI(context.Background(), []string{"resume", "v1-yolo", "--db", dbPath}, strings.NewReader(""), &out, &errBuf); code == 0 {
			t.Fatalf("expected legacy v1 yolo=1 resume without --yolo to fail")
		}
		if _, err := os.Stat(argsLog); !os.IsNotExist(err) {
			t.Fatalf("legacy v1 yolo=1 resume launched a wave without explicit consent!")
		}

		// Legacy yolo=1 WITH explicit --yolo succeeds and passes --dangerously-skip-permissions!
		out.Reset()
		errBuf.Reset()
		if code := runCLI(context.Background(), []string{"resume", "v1-yolo", "--yolo", "--db", dbPath, "--json"}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("expected legacy v1 yolo=1 resume with --yolo to succeed: code=%d stderr=%s", code, errBuf.String())
		}
		logged, _ := os.ReadFile(argsLog)
		if !strings.Contains(string(logged), "--dangerously-skip-permissions") {
			t.Fatalf("expected confirmed legacy --yolo resume to pass --dangerously-skip-permissions")
		}
	})

	// 4. Two identical passing Stops (execNum=1) + outer verify -> verify_cmd runs EXACTLY TWICE (1 Stop + 1 outer, never 3)!
	//    AND USER_CANCELED with fullyIdle=false + passing verify -> canceled (never complete)!
	t.Run("two_layer_stop_dedup_and_cancel_fullyidle_false", func(t *testing.T) {
		clearTestEnv(t)
		cwd := t.TempDir()
		dbPath := filepath.Join(t.TempDir(), "state", "dedup.db")
		counterFile := filepath.Join(t.TempDir(), "verify.count")
		testBin := os.Args[0]

		fakeAgy := filepath.Join(t.TempDir(), "fake-agy-dup-pass")
		script := fmt.Sprintf(`#!/bin/sh
set -eu
run_hook() {
  AGY_PERSISTENT_TEST_HELPER=1 %q -test.run=^TestHelperHookProcess$ -- hook "$1"
}
s1=$(printf '{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":"%%s"}' "$PWD" | run_hook stop)
s2=$(printf '{"executionNum":1,"terminationReason":"NO_TOOL_CALL","fullyIdle":true,"cwd":"%%s"}' "$PWD" | run_hook stop)
[ "$s1" = "{}" ]
[ "$s2" = "{}" ]
printf '{"event":"result","result":{"conversation_id":"c-dup","status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL"}}\n'
`, testBin)
		if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		if code := runCLI(context.Background(), []string{
			"run", "--goal", "dedup passing stops", "--cwd", cwd,
			"--verify", fmt.Sprintf("echo call >> %q", counterFile),
			"--db", dbPath, "--agy-bin", fakeAgy, "--json",
		}, strings.NewReader(""), &out, &errBuf); code != 0 {
			t.Fatalf("dedup run failed: code=%d stderr=%s", code, errBuf.String())
		}
		raw, _ := os.ReadFile(counterFile)
		if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) != 2 {
			t.Fatalf("expected exactly 2 verify_cmd executions (1 Stop + 1 outer), got %d", len(lines))
		}

		// USER_CANCELED with fullyIdle=false + passing verify_cmd MUST end canceled (never complete)!
		cwdCancel := t.TempDir()
		fakeCancel := filepath.Join(t.TempDir(), "fake-agy-cancel-notidle")
		cScript := fmt.Sprintf(`#!/bin/sh
set -eu
run_hook() {
  AGY_PERSISTENT_TEST_HELPER=1 %q -test.run=^TestHelperHookProcess$ -- hook "$1"
}
s=$(printf '{"executionNum":1,"terminationReason":"USER_CANCELED","fullyIdle":false,"cwd":"%%s"}' "$PWD" | run_hook stop)
[ "$s" = "{}" ]
printf '{"event":"result","result":{"conversation_id":"c-ucni","status":"ERROR","error":"canceled","num_turns":1,"finished_reason":"USER_CANCELED"}}\n'
`, testBin)
		if err := os.WriteFile(fakeCancel, []byte(cScript), 0o755); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		errBuf.Reset()
		code := runCLI(context.Background(), []string{
			"run", "--goal", "cancel with fullyIdle false", "--cwd", cwdCancel,
			"--verify", "true", "--db", dbPath, "--agy-bin", fakeCancel, "--json",
		}, strings.NewReader(""), &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected non-zero exit code for canceled goal")
		}
		var gCancel store.Goal
		if err := json.Unmarshal(out.Bytes(), &gCancel); err != nil {
			t.Fatalf("unmarshal: %v\n%s", err, out.String())
		}
		if gCancel.Status != store.StatusCanceled {
			t.Fatalf("expected canceled (never complete!), got %q", gCancel.Status)
		}
	})

	// 5. CLI hook dispatch returns non-zero exit code on authenticated internal error, while inactive no-op exits 0!
	t.Run("hook_cli_exit_code_on_authenticated_error_vs_inactive_noop", func(t *testing.T) {
		clearTestEnv(t)
		var out, errBuf bytes.Buffer
		// Inactive no-op -> exit 0 + {}
		if code := runCLI(context.Background(), []string{"hook", "post-tool-use"}, strings.NewReader(`{}`), &out, &errBuf); code != 0 || strings.TrimSpace(out.String()) != "{}" {
			t.Fatalf("expected inactive no-op exit 0 with {}, got code=%d out=%q", code, out.String())
		}
		// Unknown hook -> exit 1
		out.Reset()
		errBuf.Reset()
		if code := runCLI(context.Background(), []string{"hook", "does-not-exist"}, strings.NewReader(`{}`), &out, &errBuf); code == 0 {
			t.Fatalf("expected non-zero exit for unknown hook")
		}

		// Authenticate against a real ledger, then distinguish optional spill
		// failure from loss of authoritative storage.
		cwd := t.TempDir()
		stateDir := filepath.Join(t.TempDir(), "state")
		dbPath := filepath.Join(stateDir, "ledger.db")
		st, err := store.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		g, err := st.CreateGoal(store.CreateGoalParams{Objective: "mask err", Cwd: cwd, VerifyCmd: "true", MaskBytes: 16})
		if err != nil {
			t.Fatal(err)
		}
		gen, tok, err := st.StartSupervisorRun(g.ID, os.Getpid(), os.Getpid(), "")
		if err != nil {
			t.Fatal(err)
		}
		w, err := st.StartWave(g.ID, gen)
		if err != nil {
			t.Fatal(err)
		}
		st.Close()

		// Obstruct the custom ledger's spill directory with a regular file.
		if err := os.WriteFile(filepath.Join(stateDir, "tool-logs"), []byte("blocker"), 0o600); err != nil {
			t.Fatal(err)
		}

		t.Setenv(hooks.EnvGoalID, g.ID)
		t.Setenv(hooks.EnvWave, fmt.Sprintf("%d", w.WaveNum))
		t.Setenv(hooks.EnvGen, fmt.Sprintf("%d", gen))
		t.Setenv(hooks.EnvToken, tok)
		t.Setenv(hooks.EnvDBPath, dbPath)

		payload := fmt.Sprintf(`{"toolCall":{"id":"t1","name":"run_command"},"stepIdx":1,"result":"API_KEY=spillCanary%s","cwd":%q}`, strings.Repeat("Z", 128), cwd)
		t.Run("obstructed_spill_returns_bounded_preview", func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := runCLI(context.Background(), []string{"hook", "post-tool-use"}, strings.NewReader(payload), &out, &errBuf)
			var result hooks.PostToolUseOutput
			if code != 0 || json.Unmarshal(out.Bytes(), &result) != nil || result.OverwriteResult == nil {
				t.Fatalf("spill fallback: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
			}
			if preview := *result.OverwriteResult; len(preview) > g.MaskBytes || strings.Contains(preview, "spillCanary") || !strings.Contains(preview, "log unavailable") {
				t.Fatalf("unsafe spill fallback: %q", preview)
			}
		})
		t.Run("corrupt_authenticated_ledger_fails", func(t *testing.T) {
			if err := os.WriteFile(dbPath, bytes.Repeat([]byte("bad ledger"), 512), 0o600); err != nil {
				t.Fatal(err)
			}
			var out, errBuf bytes.Buffer
			code := runCLI(context.Background(), []string{"hook", "post-tool-use"}, strings.NewReader(payload), &out, &errBuf)
			if code == 0 || errBuf.Len() == 0 || strings.TrimSpace(out.String()) != "{}" {
				t.Fatalf("corrupt ledger: code=%d stdout=%s stderr=%s", code, out.String(), errBuf.String())
			}
		})
	})
}

func TestR3Group1CLIRunResumeAndOpenExistingTrustBoundary(t *testing.T) {
	// 1. CLI run with an absolute workspace and an explicit relative --db outside it MUST fail without creating it.
	t.Run("reject_relative_db_flag_on_run_and_resume", func(t *testing.T) {
		clearTestEnv(t)
		workDir := t.TempDir()
		relBase := t.TempDir()
		origWD, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(relBase); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chdir(origWD) })

		relDB := filepath.Join("rel-sub", "ledger.db")
		var out, errBuf bytes.Buffer
		if code := runCLI(context.Background(), []string{
			"run", "--goal", "rel db flag", "--verify", "true", "--cwd", workDir, "--db", relDB, "--agy-bin", "/bin/true",
		}, strings.NewReader(""), &out, &errBuf); code == 0 {
			t.Fatalf("expected CLI run to reject relative --db flag")
		}
		if _, err := os.Stat(filepath.Join(relBase, relDB)); !os.IsNotExist(err) {
			t.Fatalf("CLI run created relative --db file %s!", relDB)
		}

		out.Reset()
		errBuf.Reset()
		if code := runCLI(context.Background(), []string{
			"resume", "g-any", "--db", relDB,
		}, strings.NewReader(""), &out, &errBuf); code == 0 {
			t.Fatalf("expected CLI resume to reject relative --db flag")
		}
	})

	// 2. Exact L2_VERDICT_R3 repro: copy a closed blocked 1-wave ledger into its recorded workspace
	// (0755 dir, 0644 DB) and resume with --max-waves 2 -> MUST fail without chmodding DB or running wave 2!
	// Also verify a 0600 DB inside recorded goal.Cwd is rejected read-only BEFORE migration/execution.
	t.Run("resume_rejects_0644_and_workspace_resident_db_without_chmod_or_writes", func(t *testing.T) {
		clearTestEnv(t)
		cwd := t.TempDir()
		origDB := filepath.Join(t.TempDir(), "state", "orig.db")
		waveMarker := filepath.Join(t.TempDir(), "wave2.ran")

		fakeAgy := filepath.Join(t.TempDir(), "fake-agy-r3")
		script := fmt.Sprintf(`#!/bin/sh
set -eu
if [ "${AGY_PERSISTENT_WAVE:-1}" != "1" ]; then
  touch %q
fi
printf '%%s\n' '{"event":"result","result":{"conversation_id":"c-r3","status":"SUCCESS","num_turns":1,"finished_reason":"NO_TOOL_CALL"}}'
`, waveMarker)
		if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}

		var out, errBuf bytes.Buffer
		// Run 1-wave blocked goal in external ledger.
		code := runCLI(context.Background(), []string{
			"run", "--goal", "blocked wave 1", "--cwd", cwd, "--verify", "false",
			"--max-waves", "1", "--db", origDB, "--agy-bin", fakeAgy, "--json",
		}, strings.NewReader(""), &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected blocked run to exit non-zero")
		}
		var g store.Goal
		if err := json.Unmarshal(out.Bytes(), &g); err != nil {
			t.Fatalf("unmarshal: %v\n%s", err, out.String())
		}
		if g.Status != store.StatusBlocked {
			t.Fatalf("expected blocked status, got %q", g.Status)
		}

		// Copy DB into recorded workspace with 0755 dir and 0644 file.
		wsDBDir := filepath.Join(cwd, "copied-state")
		if err := os.MkdirAll(wsDBDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(wsDBDir, 0o755); err != nil {
			t.Fatal(err)
		}
		rawBytes, err := os.ReadFile(origDB)
		if err != nil {
			t.Fatal(err)
		}
		wsDB := filepath.Join(wsDBDir, "ledger.db")
		if err := os.WriteFile(wsDB, rawBytes, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(wsDB, 0o644); err != nil {
			t.Fatal(err)
		}

		// Case A: 0644 DB inside recorded workspace -> rejected, mode stays 0644, wave 2 does not run.
		out.Reset()
		errBuf.Reset()
		if code := runCLI(context.Background(), []string{
			"resume", g.ID, "--db", wsDB, "--max-waves", "2",
		}, strings.NewReader(""), &out, &errBuf); code == 0 {
			t.Fatalf("expected resume on 0644 workspace DB to fail")
		}
		info, err := os.Lstat(wsDB)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o644 {
			t.Fatalf("CLI resume silently chmodded 0644 DB to %04o!", info.Mode().Perm())
		}
		if _, err := os.Stat(waveMarker); !os.IsNotExist(err) {
			t.Fatalf("CLI resume executed wave 2 from workspace-resident DB!")
		}

		// Case B: Even with 0700 dir and 0600 file, DB inside recorded goal.Cwd MUST be rejected before any write/exec!
		if err := os.Chmod(wsDBDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(wsDB, 0o600); err != nil {
			t.Fatal(err)
		}
		beforeStat, _ := os.Stat(wsDB)
		out.Reset()
		errBuf.Reset()
		if code := runCLI(context.Background(), []string{
			"resume", g.ID, "--db", wsDB, "--max-waves", "2",
		}, strings.NewReader(""), &out, &errBuf); code == 0 {
			t.Fatalf("expected resume on 0600 workspace-resident DB to fail")
		}
		if _, err := os.Stat(waveMarker); !os.IsNotExist(err) {
			t.Fatalf("CLI resume executed wave 2 from 0600 workspace-resident DB!")
		}
		afterStat, _ := os.Stat(wsDB)
		if !afterStat.ModTime().Equal(beforeStat.ModTime()) || afterStat.Size() != beforeStat.Size() {
			t.Fatalf("CLI resume wrote to workspace-resident DB before rejecting it!")
		}

		// Case C: DB inside invocation cwd (even if different from goal.Cwd) MUST be rejected before opening!
		invDir := t.TempDir()
		invStateDir := filepath.Join(invDir, "state")
		if err := os.MkdirAll(invStateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(invStateDir, 0o700); err != nil {
			t.Fatal(err)
		}
		invDB := filepath.Join(invStateDir, "inv-ledger.db")
		if err := os.WriteFile(invDB, rawBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(invDB, 0o600); err != nil {
			t.Fatal(err)
		}
		origWD, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(invDir); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chdir(origWD) })
		out.Reset()
		errBuf.Reset()
		if code := runCLI(context.Background(), []string{
			"resume", g.ID, "--db", invDB, "--max-waves", "2",
		}, strings.NewReader(""), &out, &errBuf); code == 0 {
			t.Fatalf("expected resume to reject DB inside invocation cwd")
		}
		if _, err := os.Stat(waveMarker); !os.IsNotExist(err) {
			t.Fatalf("CLI resume executed wave 2 from invocation-cwd DB!")
		}
	})
}

func TestCLIRunLiveProgressJSONPurityAndQuiet(t *testing.T) {
	clearTestEnv(t)
	dbPath := filepath.Join(t.TempDir(), "state", "progress.db")

	fakeAgy := filepath.Join(t.TempDir(), "fake-agy-progress")
	script := `#!/bin/sh
set -eu
printf '%s\n' '{"event":"init","conversation_id":"conv-prog","init":{"model":"gemini-4-neon"}}'
printf '%s\n' '{"event":"step_update","step_update":{"step_index":3,"state":"ACTIVE","step_type":"tool","tool_name":"run_command","tool_info":{"name":"run_command","parameters":{"CommandLine":"echo \u001b[31mok"}}}}'
printf '%s\n' '{"event":"step_update","step_update":{"step_index":3,"state":"DONE","step_type":"tool","tool_name":"run_command","duration_seconds":1.5,"tool_info":{"name":"run_command","parameters":{"CommandLine":"echo \u001b[31mok"},"output":"Command exited with code 0.\n\nCommand output:\nok\n"}}}'
printf '%s\n' '{"event":"step_update","step_update":{"step_index":4,"state":"DONE","step_type":"agent_response","duration_seconds":0.4,"text_delta":"\u001b]7501;state=error\u001b\\All checks pass cleanly\u0007","usage":{"input_tokens":1000,"cache_read_tokens":9000,"output_tokens":500,"total_tokens":10500}}}'
printf '%s\n' '{"event":"result","result":{"conversation_id":"conv-prog","status":"SUCCESS","num_turns":2,"finished_reason":"NO_TOOL_CALL"}}'
`
	if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Default run (not --json, not --quiet): live progress goes to stdout, ANSI/OSC stripped, NO OSC 7501 on non-TTY buffer.
	var out, errBuf bytes.Buffer
	code := runCLI(context.Background(), []string{
		"run", "--goal", "live progress default", "--cwd", t.TempDir(), "--verify", "true",
		"--db", dbPath, "--agy-bin", fakeAgy,
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("default run failed: code=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "● run  echo ok  → ✓ exit 0 (1.5s)") {
		t.Fatalf("expected live step progress on stdout, got:\n%s", out.String())
	}
	if strings.Count(out.String(), "echo ok") != 1 {
		t.Fatalf("expected tool step printed once (no ACTIVE+DONE duplicate), got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "› All checks pass cleanly") {
		t.Fatalf("expected sanitized assistant snippet on stdout, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "  ↳ W1 · step 4 · 90.0% cache · 10.5k tok · 0.4s") {
		t.Fatalf("expected compact telemetry footer on stdout, got:\n%s", out.String())
	}
	if strings.Contains(out.String(), "\x1b") || strings.Contains(out.String(), "\x07") || strings.Contains(out.String(), "7501") {
		t.Fatalf("raw ANSI/OSC control characters leaked to stdout: %q", out.String())
	}

	// 2. --json run (without --quiet): stdout MUST be 100% pure valid JSON, live progress routes to stderr!
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"run", "--goal", "live progress json", "--cwd", t.TempDir(), "--verify", "true",
		"--db", dbPath, "--agy-bin", fakeAgy, "--json",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("--json run failed: code=%d stderr=%s", code, errBuf.String())
	}
	var parsed store.Goal
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("--json stdout is NOT pure valid JSON (%v):\n%s", err, out.String())
	}
	if parsed.Status != store.StatusComplete {
		t.Fatalf("expected complete status, got %q", parsed.Status)
	}
	if !strings.Contains(errBuf.String(), "● run  echo ok  → ✓ exit 0 (1.5s)") {
		t.Fatalf("expected live progress routed to stderr under --json, got stderr:\n%s", errBuf.String())
	}
	if strings.Contains(errBuf.String(), "\x1b") || strings.Contains(out.String(), "\x1b") {
		t.Fatalf("escape sequences must never appear under --json")
	}

	// 3. --quiet run (with --json AND without --json): suppresses ALL live progress lines!
	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"run", "--goal", "quiet json", "--cwd", t.TempDir(), "--verify", "true",
		"--db", dbPath, "--agy-bin", fakeAgy, "--json", "--quiet",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("--json --quiet run failed: code=%d stderr=%s", code, errBuf.String())
	}
	if strings.TrimSpace(errBuf.String()) != "" {
		t.Fatalf("expected empty stderr with --quiet, got:\n%s", errBuf.String())
	}
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("--json --quiet stdout is not valid JSON: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	code = runCLI(context.Background(), []string{
		"run", "--goal", "quiet plain", "--cwd", t.TempDir(), "--verify", "true",
		"--db", dbPath, "--agy-bin", fakeAgy, "--quiet",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("--quiet plain run failed: code=%d stderr=%s", code, errBuf.String())
	}
	if strings.Contains(out.String(), "[W1") || strings.Contains(out.String(), "[agy-persistent]") || strings.TrimSpace(errBuf.String()) != "" {
		t.Fatalf("expected --quiet to suppress live progress lines, got stdout=%q stderr=%q", out.String(), errBuf.String())
	}
}
