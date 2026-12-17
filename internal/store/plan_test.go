package store

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"agy-persistent/internal/verify"
)

func TestGoalOrderedPlanAndNoCommandJSON(t *testing.T) {
	s := newTestLedger(t)
	cmds := []string{"  echo first-secret  ", "echo second-secret"}
	p := CreateGoalParams{Cwd: t.TempDir(), Objective: "ordered", VerifyCmds: cmds, Deliverables: []string{"report"}}
	g, err := s.CreateGoal(p)
	if err != nil {
		t.Fatal(err)
	}
	plan := g.GatePlan()
	if !slices.Equal(plan.VerifyCmds, cmds) || g.ContractDigest() != (verify.GatePlan{VerifyCmds: cmds, Deliverables: p.Deliverables}).ContractDigest() {
		t.Fatalf("lost gate order: %+v", plan)
	}
	plan.VerifyCmds[0] = "changed"
	if g.VerifyCmds[0] != cmds[0] {
		t.Fatal("mutable plan alias")
	}
	g.VerifyCmd = "legacy-secret"
	data, err := json.Marshal(g)
	if err != nil || strings.Contains(string(data), "secret") || strings.Contains(string(data), "verify_cmd") {
		t.Fatalf("command leaked: %s (%v)", data, err)
	}
	p.VerifyCmd = "mixed"
	if _, err = s.CreateGoal(p); err == nil {
		t.Fatal("accepted mixed commands")
	}
	p.VerifyCmd = ""
	p.VerifyCmds = []string{"valid", "  "}
	if _, err = s.CreateGoal(p); err == nil {
		t.Fatal("accepted blank command")
	}
	p.VerifyCmds = nil
	g, err = s.CreateGoal(p)
	if err != nil || len(g.VerifyCmds) != 0 || g.GatePlan().Validate() != nil {
		t.Fatalf("deliverables-only plan: %+v %v", g, err)
	}
}
