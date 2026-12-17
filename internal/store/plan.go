package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"agy-persistent/internal/verify"
)

// GatePlan returns a detached copy of the executable contract, not a display DTO.
func (g Goal) GatePlan() verify.GatePlan {
	cmds := slices.Clone(g.VerifyCmds)
	if cmds == nil && strings.TrimSpace(g.VerifyCmd) != "" {
		cmds = []string{g.VerifyCmd}
	}
	return verify.GatePlan{VerifyCmds: cmds, Deliverables: slices.Clone(g.Deliverables)}
}

func (g Goal) ContractDigest() string { return g.GatePlan().ContractDigest() }

func (p CreateGoalParams) encodeCommands() (string, error) {
	if p.VerifyCmds != nil && p.VerifyCmd != "" {
		return "", errors.New("verify and verify_cmds are mutually exclusive")
	}
	cmds := p.VerifyCmds
	if cmds == nil {
		cmds = []string{}
	}
	if p.VerifyCmd != "" {
		cmds = []string{p.VerifyCmd}
	}
	if len(cmds) == 0 && len(p.Deliverables) == 0 {
		return "", errors.New("at least one verification gate is required (--verify or --deliverable)")
	}
	if err := (verify.GatePlan{VerifyCmds: cmds, Deliverables: p.Deliverables}).Validate(); err != nil {
		return "", fmt.Errorf("invalid verification gate: %w", err)
	}
	b, err := json.Marshal(cmds)
	return string(b), err
}
