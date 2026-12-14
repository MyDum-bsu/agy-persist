package supervisor

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"agy-persist/internal/store"
)

const (
	maxSnippetRunes    = 120
	maxBufferedStepLen = 4096
)

// SanitizeTerminalText strips ANSI/OSC/CSI/DCS/APC/PM/SOS escape sequences and all ASCII C0
// (\x00-\x1f), DEL (\x7f), and C1 (\x80-\x9f) control characters so untrusted model output,
// tool names, or error strings can never inject terminal escape sequences.
func SanitizeTerminalText(s string) string {
	if s == "" {
		return ""
	}
	stripped := stripEscapeSequences(s)

	var b strings.Builder
	b.Grow(len(stripped))
	prevSpace := false
	for i := 0; i < len(stripped); {
		r, size := utf8.DecodeRuneInString(stripped[i:])
		if r == utf8.RuneError && size == 1 {
			// Drop invalid raw bytes (including raw 0x80..0x9f bytes).
			i++
			continue
		}
		i += size

		if r == '\n' || r == '\r' || r == '\t' || r == ' ' {
			if b.Len() > 0 && !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		// Drop all C0 (\x00-\x1f), DEL (\x7f), and C1 (\x80-\x9f) control characters.
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			continue
		}
		b.WriteRune(r)
		prevSpace = false
	}
	return strings.TrimSpace(b.String())
}

// stripEscapeSequences removes 7-bit ESC-prefixed and 8-bit C1-prefixed terminal sequences
// (CSI, OSC, DCS, SOS, PM, APC, and short ESC sequences) before character-level control stripping.
func stripEscapeSequences(s string) string {
	var b strings.Builder
	b.Grow(len(s))

	i := 0
	for i < len(s) {
		ch := s[i]
		// 7-bit ESC sequence.
		if ch == 0x1b {
			if i+1 >= len(s) {
				i++
				continue
			}
			next := s[i+1]
			switch next {
			case '[': // CSI: ESC [ params intermediates final(0x40..0x7e)
				i += 2
				for i < len(s) {
					c := s[i]
					i++
					if c >= 0x40 && c <= 0x7e {
						break
					}
				}
				continue
			case ']': // OSC: ESC ] ... (BEL | ST)
				i = skipStringTerminated(s, i+2, true)
				continue
			case 'P', 'X', '^', '_': // DCS, SOS, PM, APC: ... ST
				i = skipStringTerminated(s, i+2, false)
				continue
			case '(', ')', '*', '+', '-', '.', '/': // Charset designation (ESC ( B)
				i += 2
				if i < len(s) {
					i++
				}
				continue
			default:
				i += 2
				continue
			}
		}

		// 8-bit C1 sequence encoded either as UTF-8 (U+0080..U+009F) or raw single byte.
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0x9b || (r == utf8.RuneError && size == 1 && ch == 0x9b) { // 8-bit CSI
			i += size
			for i < len(s) {
				c := s[i]
				i++
				if c >= 0x40 && c <= 0x7e {
					break
				}
			}
			continue
		}
		if r == 0x9d || (r == utf8.RuneError && size == 1 && ch == 0x9d) { // 8-bit OSC
			i = skipStringTerminated(s, i+size, true)
			continue
		}
		if r == 0x90 || r == 0x98 || r == 0x9e || r == 0x9f ||
			(r == utf8.RuneError && size == 1 && (ch == 0x90 || ch == 0x98 || ch == 0x9e || ch == 0x9f)) {
			i = skipStringTerminated(s, i+size, false)
			continue
		}

		if r == utf8.RuneError && size == 1 {
			// Skip stray non-UTF-8 byte.
			i++
			continue
		}
		b.WriteString(s[i : i+size])
		i += size
	}
	return b.String()
}

func skipStringTerminated(s string, i int, allowBEL bool) int {
	for i < len(s) {
		if allowBEL && s[i] == 0x07 {
			return i + 1
		}
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
			return i + 2
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == 0x9c || (r == utf8.RuneError && size == 1 && s[i] == 0x9c) {
			return i + size
		}
		if size <= 0 {
			i++
		} else {
			i += size
		}
	}
	return len(s)
}

// TruncateSanitized sanitizes terminal text and truncates cleanly to maxRunes (adding "..." when clipped).
func TruncateSanitized(s string, maxRunes int) string {
	clean := SanitizeTerminalText(s)
	if maxRunes <= 0 || utf8.RuneCountInString(clean) <= maxRunes {
		return clean
	}
	runes := []rune(clean)
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}

func formatCompactTokens(n int64) string {
	if n >= 1_000_000 {
		return fmt.Sprintf("%.1fM", float64(n)/1_000_000.0)
	}
	if n >= 1_000 {
		return fmt.Sprintf("%.1fk", float64(n)/1_000.0)
	}
	return strconv.FormatInt(n, 10)
}

func isTerminalStepState(state string) bool {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "DONE", "COMPLETED", "COMPLETE", "FINISHED", "SUCCESS", "ERROR", "FAILED", "CANCELED", "CANCELLED":
		return true
	default:
		return false
	}
}

type stepProgressState struct {
	stepType       string
	startedLogged  bool
	finishedLogged bool
	snippetLogged  bool
	textBuf        strings.Builder
}

// waveProgressObserver translates real-time stream-json events into readable, non-spammy,
// sanitized terminal progress lines.
type waveProgressObserver struct {
	waveNum    int
	emit       func(line string)
	steps      map[int]*stepProgressState
	activeStep int
	anySnippet bool
}

func newWaveProgressObserver(waveNum int, emit func(line string)) *waveProgressObserver {
	return &waveProgressObserver{
		waveNum: waveNum,
		emit:    emit,
		steps:   make(map[int]*stepProgressState),
	}
}

func (o *waveProgressObserver) formatStepHeader(stepIdx int, sum StreamSummary) string {
	cachePct := store.CacheHitPct(sum.Usage.InputTokens, sum.Usage.CacheReadTokens)
	tokStr := formatCompactTokens(sum.EffectiveTokens)
	return fmt.Sprintf("[W%d · step %d · %.1f%% cache · %s tok]", o.waveNum, stepIdx, cachePct, tokStr)
}

func (o *waveProgressObserver) flushStepSnippet(stepIdx int) {
	st, ok := o.steps[stepIdx]
	if !ok || st.snippetLogged || st.textBuf.Len() == 0 {
		return
	}
	st.snippetLogged = true
	snippet := TruncateSanitized(st.textBuf.String(), maxSnippetRunes)
	if snippet == "" {
		return
	}
	o.anySnippet = true
	o.emit(fmt.Sprintf("[W%d · step %d] › %s", o.waveNum, stepIdx, snippet))
}

func (o *waveProgressObserver) Observe(ev StreamEvent, sum StreamSummary) {
	if o == nil || o.emit == nil {
		return
	}
	switch ev.Event {
	case "step_update":
		su := ev.StepUpdate
		if su == nil {
			return
		}
		idx := su.StepIndex
		if o.activeStep > 0 && idx > o.activeStep {
			o.flushStepSnippet(o.activeStep)
		}
		if idx > 0 {
			o.activeStep = idx
		}

		st, ok := o.steps[idx]
		if !ok {
			st = &stepProgressState{}
			o.steps[idx] = st
		}

		cleanType := SanitizeTerminalText(su.StepType)
		if cleanType == "" {
			cleanType = st.stepType
		}
		typeChanged := cleanType != "" && st.stepType != "" && cleanType != st.stepType
		if cleanType != "" {
			st.stepType = cleanType
		}

		if su.TextDelta != "" && st.textBuf.Len() < maxBufferedStepLen {
			rem := maxBufferedStepLen - st.textBuf.Len()
			if len(su.TextDelta) > rem {
				st.textBuf.WriteString(su.TextDelta[:rem])
			} else {
				st.textBuf.WriteString(su.TextDelta)
			}
		}

		terminal := isTerminalStepState(su.State)
		label := st.stepType
		if label == "" {
			label = "step"
		}

		if terminal {
			if !st.finishedLogged {
				st.finishedLogged = true
				st.startedLogged = true
				hdr := o.formatStepHeader(idx, sum)
				if su.DurationSeconds > 0 {
					o.emit(fmt.Sprintf("%s ● %s (%.1fs)", hdr, label, su.DurationSeconds))
				} else {
					o.emit(fmt.Sprintf("%s ● %s", hdr, label))
				}
			}
			o.flushStepSnippet(idx)
		} else if (!st.startedLogged || typeChanged) && st.stepType != "" {
			st.startedLogged = true
			hdr := o.formatStepHeader(idx, sum)
			if su.DurationSeconds > 0 {
				o.emit(fmt.Sprintf("%s ● %s (%.1fs)", hdr, label, su.DurationSeconds))
			} else {
				o.emit(fmt.Sprintf("%s ● %s", hdr, label))
			}
		}

	case "result":
		if o.activeStep > 0 {
			o.flushStepSnippet(o.activeStep)
		}
		if ev.Result != nil && !o.anySnippet && strings.TrimSpace(ev.Result.Response) != "" {
			if snippet := TruncateSanitized(ev.Result.Response, maxSnippetRunes); snippet != "" {
				o.anySnippet = true
				o.emit(fmt.Sprintf("[W%d] › %s", o.waveNum, snippet))
			}
		}
	}
}

func osc7501StateForGoal(g *store.Goal, runErr error) string {
	if g == nil {
		if runErr != nil {
			return "error"
		}
		return "done"
	}
	switch g.Status {
	case store.StatusComplete:
		return "done"
	case store.StatusBlocked, store.StatusPaused, store.StatusUsageLimited, store.StatusBudgetLimited, store.StatusCanceled:
		return "blocked"
	case store.StatusFailed:
		return "error"
	default:
		if runErr != nil {
			return "error"
		}
		return "blocked"
	}
}
