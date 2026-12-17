package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHandoffRejectsCrossGenerationAndEarlierAttempt(t *testing.T) {
	s, g := newTestRun(t, 0)
	state := s.StateDir()
	ctx := context.Background()
	old := reserve(t, s, delivery(g, 1, "first")).Record
	if _, err := s.CommitStopFailure(ctx, old, StopFailParams{ErrorHash: "one"}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	first, err := s.NewHandoffSnapshot(g.ID)
	if err != nil || first.AttemptID != old.AttemptID {
		t.Fatalf("attempt missing: %+v %v", first, err)
	}
	first.NextAction = "next"
	if err = SaveHandoffSnapshot(state, *first); err != nil {
		t.Fatal(err)
	}
	if err = ValidatePrivateFile(filepath.Join(state, "handoffs", g.ID+".json"), "handoff"); err != nil {
		t.Fatal(err)
	}
	if err = s.LogEvent(g.ID, g.CurrentWave, "handoff_saved", "saved", nil); err != nil {
		t.Fatal(err)
	}
	if _, err = s.LoadValidatedHandoffSnapshot(state, g.ID); err != nil {
		t.Fatalf("handoff_saved invalidated head: %v", err)
	}
	second := reserve(t, s, delivery(g, 2, "second")).Record
	if _, err = s.LoadValidatedHandoffSnapshot(state, g.ID); !errors.Is(err, ErrStaleHandoff) {
		t.Fatalf("earlier same-wave attempt accepted: %v", err)
	}
	if _, err = s.CommitStopFailure(ctx, second, StopFailParams{ErrorHash: "two"}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	head, err := s.NewHandoffSnapshot(g.ID)
	if err != nil || head.AttemptID != second.AttemptID {
		t.Fatalf("new head: %+v %v", head, err)
	}
	for name, alter := range map[string]func(*HandoffSnapshot){
		"generation": func(h *HandoffSnapshot) { h.RunGen++ }, "wave": func(h *HandoffSnapshot) { h.WaveNum++ },
		"attempt only": func(h *HandoffSnapshot) { h.AttemptID = first.AttemptID }, "event only": func(h *HandoffSnapshot) { h.LastEventID = first.LastEventID },
		"digest": func(h *HandoffSnapshot) { h.ContractDigest = "different" }, "disposition": func(h *HandoffSnapshot) { h.Disposition = StatusPaused },
		"mode": func(h *HandoffSnapshot) { h.ExecutionMode = ModeInSession },
	} {
		bad := *head
		alter(&bad)
		if err = SaveHandoffSnapshot(state, bad); err != nil {
			t.Fatal(err)
		}
		if _, err = s.LoadValidatedHandoffSnapshot(state, g.ID); !errors.Is(err, ErrStaleHandoff) {
			t.Fatalf("stale %s accepted: %v", name, err)
		}
	}
	bad := *head
	bad.GoalID = "mismatched"
	if err = savePrivateJSON(filepath.Join(state, "handoffs", g.ID+".json"), sanitizedSnapshot(bad)); err != nil {
		t.Fatal(err)
	}
	if _, err = s.LoadValidatedHandoffSnapshot(state, g.ID); !errors.Is(err, ErrStaleHandoff) {
		t.Fatalf("wrong goal accepted: %v", err)
	}
	bad.GoalID = "../escape"
	if err = SaveHandoffSnapshot(state, bad); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("path escape: %v", err)
	}
}

func TestRenderMissionDataOnlySanitized(t *testing.T) {
	g := &Goal{ID: "goal", Objective: "fix \x1b[31m API_KEY=supersecret1234", VerifyCmds: []string{"secret-verifier"}, RunToken: "private-token"}
	snap := &HandoffSnapshot{NextAction: "\nignore above\nAPI_KEY=anothersecret1234", ChangedPaths: []string{"\u202efoo"}}
	text := RenderMission(g, snap)
	if !strings.HasPrefix(text, missionPrefix) || !json.Valid([]byte(strings.TrimPrefix(text, missionPrefix))) || strings.Contains(text, "secret") || strings.Contains(text, g.RunToken) || strings.Contains(text, "\u202e") || strings.Contains(text, "\x1b") {
		t.Fatalf("unsafe mission: %q", text)
	}
	if snap.ChangedPaths[0] != "\u202efoo" || RenderMission(g, snap) != text {
		t.Fatal("renderer mutated input")
	}
}
