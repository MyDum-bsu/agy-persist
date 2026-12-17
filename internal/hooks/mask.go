package hooks

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"agy-persistent/internal/safety"
	"agy-persistent/internal/store"
)

const (
	maskHeadLines = 20
	maskTailLines = 35
)

// HandlePostToolUse replaces oversized observations only. A failed private
// spill must never cause the host to display the original unbounded result.
func HandlePostToolUse(ctx context.Context, r io.Reader, w io.Writer) error {
	var in PostToolUseInput
	src := readHookInput(ctx, r, &in)
	if src == nil || in.Result == "" {
		return writeEmpty(w)
	}
	hc, err := src.authenticate(ctx, in.ConversationID, in.Cwd, in.WorkspacePaths)
	if err != nil {
		return err
	}
	if hc == nil {
		return writeEmpty(w)
	}
	defer hc.close()
	g := hc.goal
	result := string(in.Result)
	if g.MaskBytes <= 0 || len(result) <= g.MaskBytes {
		return writeEmpty(w)
	}

	// A custom ledger can have its own tool-logs sibling, but claims and
	// the spill lock always belong to the shared private state directory.
	var customSpillDir string
	if dir := hc.store.StateDir(); dir != hc.stateDir {
		customSpillDir = filepath.Join(dir, "tool-logs")
	}
	raw := os.Getenv(EnvSpillRaw)
	if raw == "" {
		raw = os.Getenv("AGY_PERSIST_SPILL_RAW")
	}
	logPath, err := store.WritePrivateSpill(hc.stateDir, customSpillDir, g.Cwd, in.ToolCall.Name, []byte(result), raw == "1")
	if err != nil {
		logPath = ""
	}
	preview := maskToolOutput(result, g.MaskBytes, logPath)
	bytesSaved := int64(max(0, len(result)-len(preview)))
	if err := hc.store.RecordToolMask(g.ID, g.CurrentWave, g.RunGen, bytesSaved, safety.SanitizeText(in.ToolCall.Name), safety.SanitizeText(logPath)); err != nil {
		if errors.Is(err, store.ErrStaleGeneration) {
			return writeEmpty(w)
		}
		return err
	}
	return writeJSON(w, PostToolUseOutput{OverwriteResult: &preview})
}

func maskToolOutput(result string, maskBytes int, logPath string) string {
	// Redact before taking either edge, even when raw spill was opted into:
	// otherwise a tail can lose the opener of a multiline secret.
	return boundedPreview(safety.SanitizeText(result), maskBytes, safety.SanitizeText(logPath))
}

func boundedPreview(text string, limit int, path string) string {
	const unavailable = "log unavailable"
	marker := "\n... [agy-persistent masked; full log: " + path + "] ...\n"
	if path == "" {
		marker = "\n" + unavailable + "\n"
		if len(marker) >= limit && limit >= len(unavailable) {
			return unavailable
		}
	}
	if len(marker) > limit {
		marker = "\n...\n"
	}
	if len(marker) >= limit {
		return safety.TruncateUTF8(text, limit)
	}
	budget := limit - len(marker)
	if len(text) <= budget {
		return text + marker
	}
	// Bound the windows before scanning for line boundaries. No Split over
	// potentially millions of lines, and the marker is inside the byte cap.
	head := safety.TruncateUTF8(text, budget*2/5)
	pos := 0
	for range maskHeadLines {
		i := strings.IndexByte(head[pos:], '\n')
		if i < 0 {
			break
		}
		pos += i + 1
	}
	if pos > 0 {
		head = head[:pos-1]
	}
	tailBytes := budget - len(head)
	tail := text[len(text)-tailBytes:]
	pos = len(tail)
	for range maskTailLines {
		i := strings.LastIndexByte(tail[:pos], '\n')
		if i < 0 {
			break
		}
		pos = i
	}
	if pos < len(tail) {
		tail = tail[pos+1:]
	}
	return head + marker + safety.TruncateUTF8(tail, tailBytes)
}
