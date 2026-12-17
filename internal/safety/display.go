package safety

import (
	"bytes"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	defaultCapture = 1 << 20
	overlap        = 4 << 10
	redacted       = "[REDACTED]"
	truncated      = "[REDACTED_TRUNCATED]"
)

// TruncateUTF8 returns a valid UTF-8 prefix within a byte budget.
func TruncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) > maxBytes {
		s = s[:maxBytes]
	}
	return strings.ToValidUTF8(s, "")
}

// terminal is a streaming decoder: control strings, including unterminated OSC
// payloads, are discarded without accumulating their contents.
type terminal struct {
	state byte
	carry [utf8.UTFMax]byte
	n     int
}

func (t *terminal) clean(p []byte) []byte {
	if t.n > 0 {
		p = append(t.carry[:t.n:t.n], p...)
		t.n = 0
	}
	out := make([]byte, 0, len(p))
	for len(p) > 0 {
		if !utf8.FullRune(p) {
			t.n = copy(t.carry[:], p)
			break
		}
		r, size := utf8.DecodeRune(p)
		if r == utf8.RuneError && size == 1 {
			r = rune(p[0]) // Recognize raw 8-bit C1 introducers, too.
			if r >= 0xa0 {
				p = p[1:]
				continue
			}
		}
		p = p[size:]
		switch t.state {
		case 's', '\\': // OSC/DCS/SOS/PM/APC, terminated by BEL or ST.
			switch {
			case r == '\a' || r == 0x9c || t.state == '\\' && r == '\\':
				t.state = 0
			case r == 0x1b:
				t.state = '\\'
			default:
				t.state = 's'
			}
			continue
		case '[':
			if r >= 0x40 && r <= 0x7e {
				t.state = 0
			}
			continue
		case 'e':
			switch r {
			case '[':
				t.state = '['
			case ']', 'P', 'X', '^', '_':
				t.state = 's'
			default:
				t.state = 0
			}
			continue
		}
		switch {
		case r == 0x1b:
			t.state = 'e'
		case r == 0x9b:
			t.state = '['
		case r == 0x9d || r == 0x90 || r == 0x98 || r == 0x9e || r == 0x9f:
			t.state = 's'
		case r < 0x20 && r != '\n' && r != '\t', r >= 0x7f && r <= 0x9f,
			r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f, r == 0x061c:
		default:
			out = utf8.AppendRune(out, r)
		}
	}
	return out
}

// Find the first opener, not the whole value. A value can span arbitrarily
// many windows. No byte of it is ever committed to the public capture.
const (
	pemBegin   = `-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY-----`
	header     = `(?i:\b(?:(?:proxy-)?authorization|(?:set-)?cookie|x-api-key|x-auth-token)[ \t]*:[ \t]*)`
	assignment = `(?i:["']?\b(?:[a-z0-9_.-]*(?:token|passwd|password|pwd|secret|(?:api|private|access)[_-]?key|authorization|auth|cookie|credentials?|session|csrf|jwt|database_url)[a-z0-9_-]*|key|sid)["']?[ \t]*[:=][ \t]*|\b(?:bearer|basic)[ \t]+)`
	knownToken = `(?:\bsk-[a-zA-Z0-9_-]{4,}|(?:sk|rk|pk)_(?:test|live)_[a-zA-Z0-9]+|whsec_[a-zA-Z0-9]+|gh[pousr]_[a-zA-Z0-9_]+|github_pat_[a-zA-Z0-9_]+|(?:AKIA|ASIA)[A-Z0-9]{8,}|AIza[0-9A-Za-z_-]{6,}|xox[baprs]-[A-Za-z0-9-]+|eyJ[A-Za-z0-9_-]{3,}\.)`
)

var opener = regexp.MustCompile(`(` + pemBegin + `)|(` + header + `)|(` + assignment + `)|(` + knownToken + `)|://`)

type redactor struct {
	line        []byte
	mode        byte // 'p' PEM, 'h' header, 'v' awaiting value, 'w' word, or quote
	end         string
	escaped     bool
	secretBytes int
	limit       int
	clipped     bool
}

func (r *redactor) marker(emit func(string), unclosed bool) {
	if unclosed || r.secretBytes > r.limit {
		emit(truncated)
		r.clipped = true
	} else {
		emit(redacted)
	}
	r.mode, r.end, r.secretBytes, r.escaped = 0, "", 0, false
}

// consumeSecret discards secret bytes, returning the first unconsumed offset.
func (r *redactor) consumeSecret(s string, emit func(string)) int {
	switch r.mode {
	case 'p':
		if i := strings.Index(s, r.end); i >= 0 {
			i += len(r.end)
			r.secretBytes += i
			r.marker(emit, false)
			return i
		}
		// A PEM terminator split between windows must remain recognizable.
		n := len(s)
		if !strings.HasSuffix(s, "\n") {
			n = max(0, n-len(r.end)+1)
		}
		r.secretBytes += n
		return n
	case '"', '\'':
		for i := 0; i < len(s); i++ {
			if r.escaped {
				r.escaped = false
			} else if s[i] == '\\' {
				r.escaped = true
			} else if s[i] == r.mode {
				quote := r.mode
				r.secretBytes += i
				r.marker(emit, s[:i] == truncated)
				emit(string(quote))
				return i + 1
			}
		}
	case 'h', 'w':
		delim := "\r\n"
		if r.mode == 'w' {
			delim += " \t\"',;&|()]}"
		}
		if i := strings.IndexAny(s, delim); i >= 0 {
			r.secretBytes += i
			r.marker(emit, false)
			return i
		}
	}
	r.secretBytes += len(s)
	return len(s)
}

func (r *redactor) scan(s string, keep int, emit func(string)) string {
	for len(s) > keep {
		if r.mode == 'v' {
			s = strings.TrimLeft(s, " \t\r\n")
			if len(s) <= keep {
				break
			}
			switch s[0] {
			case '"', '\'':
				r.mode = s[0]
				emit(s[:1])
				s = s[1:]
			default:
				r.mode = 'w'
				switch {
				case strings.HasPrefix(s, "-----BEGIN "):
					r.mode = 0 // Let the PEM parser take precedence.
				case strings.HasPrefix(s, redacted):
					s = s[len(redacted):] // Consume the marker's own closing bracket.
				case strings.HasPrefix(s, truncated):
					s = s[len(truncated):]
					r.secretBytes = r.limit + 1
				}
			}
			continue
		}
		if r.mode != 0 {
			n := r.consumeSecret(s, emit)
			if n == 0 && r.mode != 0 {
				break
			}
			s = s[n:]
			continue
		}
		m := opener.FindStringSubmatchIndex(s)
		if m == nil || m[0] >= len(s)-keep {
			n := len(s) - keep
			for n > 0 && n < len(s) && !utf8.RuneStart(s[n]) {
				n--
			}
			emit(s[:n])
			return s[n:]
		}
		emit(s[:m[0]])
		prefix := s[m[0]:m[1]]
		s = s[m[1]:]
		switch {
		case m[2] >= 0:
			r.mode = 'p'
			r.end = strings.Replace(prefix, "BEGIN", "END", 1)
		case m[4] >= 0:
			emit(prefix)
			r.mode = 'h'
			if len(s) > 0 && (s[0] == '"' || s[0] == '\'') {
				r.mode = 'v' // Quoted header values can span lines.
			}
		case m[6] >= 0:
			emit(prefix)
			r.mode = 'v'
			// A quote around the whole KEY=value argument also protects
			// spaces and newlines. A JSON key has its own closing quote.
			if (prefix[0] == '"' || prefix[0] == '\'') && !strings.Contains(prefix[1:], prefix[:1]) {
				r.mode = prefix[0]
			}
		case m[8] >= 0:
			r.mode = 'w'
			r.secretBytes = len(prefix)
		default: // URL userinfo, bounded by the end of the authority.
			emit(prefix)
			end := strings.IndexAny(s, "/?# \t\r\n\"'")
			if end < 0 {
				end = len(s)
			}
			if i := strings.LastIndexByte(s[:end], '@'); i >= 0 {
				emit(redacted)
				s = s[i:]
			} else if end == len(s) && keep > 0 {
				// Unbounded authority: don't release possible credentials.
				r.mode = 'w'
				r.secretBytes = r.limit + 1
			}
		}
	}
	return s
}

func (r *redactor) write(p []byte, emit func(string)) {
	for len(p) > 0 {
		n := min(len(p), 2*overlap-len(r.line))
		if i := bytes.IndexByte(p[:n], '\n'); i >= 0 {
			n = i + 1
		}
		r.line = append(r.line, p[:n]...)
		p = p[n:]
		keep := overlap
		if r.line[len(r.line)-1] == '\n' {
			keep = 0
		} else if len(r.line) < 2*overlap {
			continue
		}
		rest := r.scan(string(r.line), keep, emit)
		r.line = append(r.line[:0], rest...)
	}
}

func (r *redactor) finish(emit func(string)) {
	r.scan(string(r.line), 0, emit)
	if r.mode != 0 {
		r.marker(emit, r.mode != 'h' && r.mode != 'w')
	}
}

// RedactSecrets masks credential-shaped text without interpreting terminal controls.
func RedactSecrets(s string) string {
	var b strings.Builder
	r := redactor{limit: defaultCapture}
	emit := func(text string) { b.WriteString(text) }
	r.write([]byte(s), emit)
	r.finish(emit)
	return b.String()
}

// SanitizeText strips control sequences and bidi overrides before recognizing
// secrets, so a control sequence cannot break up a sensitive key name.
func SanitizeText(s string) string {
	var t terminal
	return RedactSecrets(string(t.clean([]byte(s))))
}

// SanitizingBuffer is a bounded, concurrent io.Writer. Only sanitized bytes
// enter capture. The scanner retains at most two windows of undecided input.
type SanitizingBuffer struct {
	mu      sync.Mutex
	term    terminal
	r       redactor
	capture bytes.Buffer
}

func NewSanitizingBuffer(maxCaptureBytes int) *SanitizingBuffer {
	if maxCaptureBytes <= 0 {
		maxCaptureBytes = defaultCapture
	}
	return &SanitizingBuffer{r: redactor{limit: maxCaptureBytes}}
}

func (b *SanitizingBuffer) emit(s string) {
	b.capture.WriteString(s)
	if excess := b.capture.Len() - b.r.limit; excess > 0 {
		b.capture.Next(excess)
		for b.capture.Len() > 0 && !utf8.RuneStart(b.capture.Bytes()[0]) {
			b.capture.Next(1)
		}
		b.r.clipped = true
	}
}

func (b *SanitizingBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	for len(p) > 0 {
		chunk := min(len(p), 2*overlap)
		b.r.write(b.term.clean(p[:chunk]), b.emit)
		p = p[chunk:]
	}
	return n, nil
}

// Snapshot rather than finalizing in place: inspecting partial output cannot
// reset an open secret and accidentally expose the next write.
func (b *SanitizingBuffer) snapshot() (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := SanitizingBuffer{r: b.r}
	out.capture.Write(b.capture.Bytes())
	out.r.finish(out.emit)
	return out.capture.String(), out.r.clipped
}

func (b *SanitizingBuffer) String() string {
	s, _ := b.snapshot()
	return s
}

func (b *SanitizingBuffer) Truncated() bool {
	_, clipped := b.snapshot()
	return clipped
}
