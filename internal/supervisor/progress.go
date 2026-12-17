package supervisor

import (
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"agy-persistent/internal/safety"
	"agy-persistent/internal/store"
)

const (
	maxCommandRunes      = 100
	maxErrorTailRunes    = 140
	maxSearchQueryRunes  = 60
	maxDisplayPathRunes  = 90
	maxGenericArgRunes   = 80
	maxAssistantRunes    = 300
	maxAssistantLines    = 3
	maxBufferedStepLen   = 4096
	maxBufferedOutputLen = 16384

	ansiReset  = "\x1b[0m"
	ansiDim    = "\x1b[2m"
	ansiCyan   = "\x1b[36m"
	ansiGreen  = "\x1b[32m"
	ansiRed    = "\x1b[31m"
	ansiDimRed = "\x1b[2;31m"

	redactedPlaceholder = "[REDACTED]"
)

const (
	// Shared sensitive-key fragments for assignment and CLI flag redaction.
	// "sid" requires a word-segment boundary so benign keys like inside=, outside=, or sidebar= are untouched.
	sensitiveKeyEqPart         = `(?:[A-Za-z0-9_-]*(?:token|password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|authorization|auth|cookie|credentials?|session|sessid|csrf|jwt)[A-Za-z0-9_-]*|(?:[A-Za-z0-9_.-]*[_.-])?sid(?:[_-][A-Za-z0-9_-]*)?)`
	sensitiveKeyColonQuoted    = `(?:[A-Za-z0-9_-]*(?:token|password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|authorization|auth|cookie|credentials?|session|sessid|csrf|jwt)|(?:[A-Za-z0-9_.-]*[_.-])?sid)`
	sensitiveKeyColonPlainPart = `(?:[A-Za-z0-9_-]*(?:token|password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth|cookie|credentials?|session|sessid|csrf|jwt)|(?:[A-Za-z0-9_.-]*[_.-])?sid)`
)

var (
	commandExitCodeRE = regexp.MustCompile(`(?i)(?:(?:command\s+)?exited\s+with\s+(?:exit\s+)?(?:code|status)|exit\s+(?:code|status)\s*[:=]?)\s*(-?\d+)`)

	// Quoted sensitive HTTP header flags: -H "Authorization: ..." / --header='Cookie: a=1; session=...'
	redactHeaderDoubleQuoteRE = regexp.MustCompile(`(?i)((?:^|[\s(,;\[])(?:-H|--header)(?:\s+|=)")((?:proxy-)?authorization|x-api-key|api-key|x-auth-token|x-access-token|x-session-token|cookie|set-cookie)(\s*:\s*)([^"]+)(")`)
	redactHeaderSingleQuoteRE = regexp.MustCompile(`(?i)((?:^|[\s(,;\[])(?:-H|--header)(?:\s+|=)')((?:proxy-)?authorization|x-api-key|api-key|x-auth-token|x-access-token|x-session-token|cookie|set-cookie)(\s*:\s*)([^']+)(')`)

	// Cookie / Set-Cookie headers: mask the entire header value (including all ';'-delimited pairs
	// and attributes) up to the enclosing quote or end-of-line.
	redactCookieHeaderDQRE    = regexp.MustCompile(`(?im)("(?:set-cookie|cookie)\s*:\s*)([^"\r\n]+)("|$)`)
	redactCookieHeaderSQRE    = regexp.MustCompile(`(?im)('(?:set-cookie|cookie)\s*:\s*)([^'\r\n]+)('|$)`)
	redactCookieHeaderPlainRE = regexp.MustCompile(`(?i)((?:^|[\s(,;\[])(?:set-cookie|cookie)\s*:\s*)([^\r\n]+)`)

	// Standalone sensitive HTTP headers (e.g. Authorization: Bearer ..., Authorization: Basic ..., X-API-Key: ...).
	redactAuthHeaderRE = regexp.MustCompile(`(?i)(\b(?:proxy-)?authorization\s*[:=]\s*(?:(?:bearer|basic|token|digest|apikey|oauth|bot)\s+)?)([^\s"',;)]+)`)
	redactKeyHeaderRE  = regexp.MustCompile(`(?i)(\b(?:x-api-key|api-key|x-auth-token|x-access-token|x-session-token)\s*:\s*)([^\s"',;)]+)`)

	// Standalone "Bearer <tok>" and "Basic <tok>" tokens.
	redactBearerBasicRE = regexp.MustCompile(`(?i)(\b(?:bearer|basic)\s+)([^\s"',;)]+)`)

	// URL userinfo credentials: scheme://user:pass@host or scheme://token@host.
	redactURLCredsRE = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)([^\s/@]+)(@)`)

	// Long CLI flags taking a space-separated secret value (--token ..., --password ..., --api-key ...).
	redactCLIFlagDQRE    = regexp.MustCompile(`(?i)((?:^|[\s(,;\[])--(?:[A-Za-z0-9_-]*(?:token|password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth|cookie|session|sessid|csrf|jwt)|(?:[A-Za-z0-9_-]*[_-])?sid)\s+")([^"]+)(")`)
	redactCLIFlagSQRE    = regexp.MustCompile(`(?i)((?:^|[\s(,;\[])--(?:[A-Za-z0-9_-]*(?:token|password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth|cookie|session|sessid|csrf|jwt)|(?:[A-Za-z0-9_-]*[_-])?sid)\s+')([^']+)(')`)
	redactCLIFlagPlainRE = regexp.MustCompile(`(?i)((?:^|[\s(,;\[])--(?:[A-Za-z0-9_-]*(?:token|password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth|cookie|session|sessid|csrf|jwt)|(?:[A-Za-z0-9_-]*[_-])?sid)\s+)(\[REDACTED\]|[^\s"';|&()\]]+)`)

	// curl-style user:pass flags (-u user:pass, --user user:pass); requires ':' so benign flags like `git push -u origin main` stay intact.
	redactUserPassFlagRE = regexp.MustCompile(`(?i)((?:^|[\s(,;\[])(?:-u|--user|--proxy-user)(?:\s+|=))(?:"[^":\s]+:[^"]*"|'[^':\s]+:[^']*'|[^\s"':;|&=]+:[^\s"';|&()]+)`)

	// Whole-quoted KEY=value arguments (e.g. docker run -e 'API_KEY=sampleCanary' / -e "TOKEN=doubleCanary").
	redactWholeQuotedAssignDQRE = regexp.MustCompile(`(?i)((?:^|[\s(,;\[?&{=]|-[A-Za-z])"(?:--)?` + sensitiveKeyEqPart + `\s*=\s*)([^"\r\n]+)(")`)
	redactWholeQuotedAssignSQRE = regexp.MustCompile(`(?i)((?:^|[\s(,;\[?&{=]|-[A-Za-z])'(?:--)?` + sensitiveKeyEqPart + `\s*=\s*)([^'\r\n]+)(')`)

	// Key=value / JSON "key": "value" / query-param assignments for sensitive keys.
	// '=' assignments allow sensitive keywords anywhere in the identifier (e.g. API_KEY_PROD=...,
	// SECRET_VAL=...); ':' assignments require the key to end with a sensitive suffix so file:line
	// references like auth_test.go:42 are never altered.
	redactKeyAssignDQRE    = regexp.MustCompile(`(?i)((?:^|[\s(,;\[?&{=])["']?(?:--)?(?:` + sensitiveKeyEqPart + `["']?\s*=\s*|` + sensitiveKeyColonQuoted + `["']?\s*:\s*)")([^"]+)(")`)
	redactKeyAssignSQRE    = regexp.MustCompile(`(?i)((?:^|[\s(,;\[?&{=])["']?(?:--)?(?:` + sensitiveKeyEqPart + `["']?\s*=\s*|` + sensitiveKeyColonQuoted + `["']?\s*:\s*)')([^']+)(')`)
	redactKeyAssignPlainRE = regexp.MustCompile(`(?i)((?:^|[\s"'(\[,;?&{=])(?:--)?(?:` + sensitiveKeyEqPart + `\s*=\s*|` + sensitiveKeyColonPlainPart + `\s*:\s*))(\[REDACTED\]|[^\s"',;&|()}\]]+)`)

	// Standalone high-signal secret token formats (GitHub, Google AIza, sk-, AWS, Slack, JWT).
	redactKnownTokensRE = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{6,}|github_pat_[A-Za-z0-9_]{6,}|AIza[0-9A-Za-z_-]{8,}|sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{6,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,})\b`)
)

// RedactSensitiveText replaces credentials, tokens, passwords, secret assignments, auth headers,
// and URL userinfo with [REDACTED] before progress lines or error tails are rendered.
func RedactSensitiveText(s string) string {
	if s == "" {
		return ""
	}
	out := s
	out = redactHeaderDoubleQuoteRE.ReplaceAllString(out, `${1}${2}${3}`+redactedPlaceholder+`${5}`)
	out = redactHeaderSingleQuoteRE.ReplaceAllString(out, `${1}${2}${3}`+redactedPlaceholder+`${5}`)
	out = redactCookieHeaderDQRE.ReplaceAllString(out, `${1}`+redactedPlaceholder+`${3}`)
	out = redactCookieHeaderSQRE.ReplaceAllString(out, `${1}`+redactedPlaceholder+`${3}`)
	out = redactCookieHeaderPlainRE.ReplaceAllString(out, `${1}`+redactedPlaceholder)
	out = redactAuthHeaderRE.ReplaceAllString(out, `${1}`+redactedPlaceholder)
	out = redactKeyHeaderRE.ReplaceAllString(out, `${1}`+redactedPlaceholder)
	out = redactBearerBasicRE.ReplaceAllString(out, `${1}`+redactedPlaceholder)
	out = redactURLCredsRE.ReplaceAllString(out, `${1}`+redactedPlaceholder+`${3}`)
	out = redactCLIFlagDQRE.ReplaceAllString(out, `${1}`+redactedPlaceholder+`${3}`)
	out = redactCLIFlagSQRE.ReplaceAllString(out, `${1}`+redactedPlaceholder+`${3}`)
	out = redactCLIFlagPlainRE.ReplaceAllString(out, `${1}`+redactedPlaceholder)
	out = redactUserPassFlagRE.ReplaceAllString(out, `${1}`+redactedPlaceholder)
	out = redactWholeQuotedAssignDQRE.ReplaceAllString(out, `${1}`+redactedPlaceholder+`${3}`)
	out = redactWholeQuotedAssignSQRE.ReplaceAllString(out, `${1}`+redactedPlaceholder+`${3}`)
	out = redactKeyAssignDQRE.ReplaceAllString(out, `${1}`+redactedPlaceholder+`${3}`)
	out = redactKeyAssignSQRE.ReplaceAllString(out, `${1}`+redactedPlaceholder+`${3}`)
	out = redactKeyAssignPlainRE.ReplaceAllString(out, `${1}`+redactedPlaceholder)
	out = redactKnownTokensRE.ReplaceAllString(out, redactedPlaceholder)
	return out
}

// SanitizeTerminalText strips ANSI/OSC/CSI/DCS/APC/PM/SOS escape sequences and all ASCII C0
// (\x00-\x1f), DEL (\x7f), and C1 (\x80-\x9f) control characters so untrusted model output,
// tool names, or error strings can never inject terminal escape sequences.
func SanitizeTerminalText(s string) string {
	if s == "" {
		return ""
	}
	stripped := safety.SanitizeText(strings.ReplaceAll(stripEscapeSequences(s), "\r", "\n"))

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

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}

// TruncateSanitized sanitizes terminal text and truncates cleanly to maxRunes (adding "..." when clipped).
func TruncateSanitized(s string, maxRunes int) string {
	return truncateRunes(SanitizeTerminalText(s), maxRunes)
}

func truncateSanitizedRedacted(s string, maxRunes int) string {
	return truncateRunes(RedactSensitiveText(SanitizeTerminalText(s)), maxRunes)
}

// formatSanitizedMultiline preserves up to maxLines crisp non-empty lines capped at maxTotalRunes,
// passing every line through SanitizeTerminalText so zero escape/control bytes can ever leak.
func formatSanitizedMultiline(raw string, maxLines, maxTotalRunes int) []string {
	if raw == "" || maxLines <= 0 || maxTotalRunes <= 0 {
		return nil
	}
	// Strip escape sequences BEFORE splitting on newlines so multiline OSC/DCS payloads cannot sneak through.
	normalized := strings.ReplaceAll(stripEscapeSequences(raw), "\r\n", "\n")
	normalized = safety.SanitizeText(strings.ReplaceAll(normalized, "\r", "\n"))
	rawLines := strings.Split(normalized, "\n")

	var out []string
	usedRunes := 0
	truncated := false
	for _, rl := range rawLines {
		clean := SanitizeTerminalText(rl)
		if clean == "" {
			continue
		}
		if len(out) >= maxLines {
			truncated = true
			break
		}
		rem := maxTotalRunes - usedRunes
		if rem <= 0 {
			truncated = true
			break
		}
		rc := utf8.RuneCountInString(clean)
		if rc > rem {
			out = append(out, TruncateSanitized(clean, rem))
			usedRunes = maxTotalRunes
			truncated = false // already ends with "..."
			break
		}
		out = append(out, clean)
		usedRunes += rc
	}
	if truncated && len(out) > 0 {
		last := out[len(out)-1]
		if !strings.HasSuffix(last, "...") {
			lastRunes := []rune(last)
			if usedRunes+3 <= maxTotalRunes {
				out[len(out)-1] = last + "..."
			} else if len(lastRunes) > 3 {
				out[len(out)-1] = string(lastRunes[:len(lastRunes)-3]) + "..."
			}
		}
	}
	return out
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

func isErrorStepState(state string) bool {
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "ERROR", "FAILED":
		return true
	default:
		return false
	}
}

type stepProgressState struct {
	stepType  string
	toolName  string
	params    map[string]any
	output    string
	duration  float64
	usage     store.TokenUsage
	rendered  bool
	textBuf   strings.Builder
	lastState string
}

// waveProgressObserver translates real-time stream-json events into crisp, non-duplicate,
// sanitized terminal progress output (with tasteful ANSI styling ONLY when isTTY == true).
type waveProgressObserver struct {
	waveNum    int
	cwd        string
	isTTY      bool
	emit       func(line string)
	steps      map[int]*stepProgressState
	anySnippet bool
}

func newWaveProgressObserver(waveNum int, cwd string, isTTY bool, emit func(line string)) *waveProgressObserver {
	// Keep observer path handling strictly lexical (zero filesystem syscalls / zero blocking open).
	cleanCwd := ""
	if trimmed := strings.TrimSpace(cwd); trimmed != "" {
		cleanCwd = filepath.Clean(trimmed)
	}
	return &waveProgressObserver{
		waveNum: waveNum,
		cwd:     cleanCwd,
		isTTY:   isTTY,
		emit:    emit,
		steps:   make(map[int]*stepProgressState),
	}
}

func (o *waveProgressObserver) style(code, s string) string {
	if !o.isTTY || s == "" {
		return s
	}
	return code + s + ansiReset
}

func (o *waveProgressObserver) formatDuration(sec float64) string {
	if sec <= 0 {
		return ""
	}
	return o.style(ansiDim, fmt.Sprintf("(%.1fs)", sec))
}

// formatDisplayPath computes a compact display path strictly lexically using filepath.Clean,
// filepath.Rel, and filepath.Base with ZERO filesystem I/O (never calling os.Open, os.Stat,
// filepath.EvalSymlinks, or store.NormalizeWorkspacePath inside the stream callback).
func isPosixAbsPath(p string) bool {
	return strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//")
}

func (o *waveProgressObserver) formatDisplayPath(rawPath string) string {
	p := RedactSensitiveText(strings.TrimSpace(safety.SanitizeText(rawPath)))
	if p == "" {
		return ""
	}
	cleanP := filepath.Clean(p)
	if o.cwd != "" && filepath.IsAbs(o.cwd) && filepath.IsAbs(cleanP) {
		if rel, err := filepath.Rel(o.cwd, cleanP); err == nil && rel != "" && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			if rel == "." {
				return "."
			}
			return TruncateSanitized(filepath.ToSlash(rel), maxDisplayPathRunes)
		}
	}
	if filepath.IsAbs(cleanP) {
		base := filepath.Base(cleanP)
		if base != "" && base != "." && base != string(filepath.Separator) {
			return TruncateSanitized(base, maxDisplayPathRunes)
		}
	}
	// On Windows, filepath.IsAbs("/tmp/...") is false and filepath.Clean turns "/" into "\";
	// also support POSIX-rooted paths lexically via forward-slash normalization.
	slashP := filepath.ToSlash(p)
	if isPosixAbsPath(slashP) {
		posixP := path.Clean(slashP)
		slashCwd := filepath.ToSlash(o.cwd)
		if isPosixAbsPath(slashCwd) {
			posixCwd := path.Clean(slashCwd)
			if posixP == posixCwd {
				return "."
			}
			prefix := posixCwd + "/"
			if posixCwd == "/" {
				prefix = "/"
			}
			if strings.HasPrefix(posixP, prefix) {
				return TruncateSanitized(strings.TrimPrefix(posixP, prefix), maxDisplayPathRunes)
			}
		}
		base := path.Base(posixP)
		if base != "" && base != "." && base != "/" {
			return TruncateSanitized(base, maxDisplayPathRunes)
		}
	}
	return TruncateSanitized(filepath.ToSlash(cleanP), maxDisplayPathRunes)
}

func paramString(params map[string]any, keys ...string) string {
	if len(params) == 0 {
		return ""
	}
	for _, k := range keys {
		if v, ok := params[k]; ok && v != nil {
			switch tv := v.(type) {
			case string:
				if strings.TrimSpace(tv) != "" {
					return tv
				}
			case float64:
				return strconv.FormatInt(int64(tv), 10)
			case int:
				return strconv.Itoa(tv)
			case int64:
				return strconv.FormatInt(tv, 10)
			case bool:
				return strconv.FormatBool(tv)
			}
		}
	}
	return ""
}

func paramInt(params map[string]any, keys ...string) (int, bool) {
	if len(params) == 0 {
		return 0, false
	}
	for _, k := range keys {
		if v, ok := params[k]; ok && v != nil {
			switch tv := v.(type) {
			case float64:
				return int(tv), true
			case int:
				return tv, true
			case int64:
				return int(tv), true
			case string:
				if n, err := strconv.Atoi(strings.TrimSpace(tv)); err == nil {
					return n, true
				}
			}
		}
	}
	return 0, false
}

// compactSafeToolArg extracts ONLY explicitly allowlisted non-secret structural keys for
// unknown tools (never arbitrary scalar values like password, token, api_key, secret, or
// lone unknown arguments). Returns "" when no safe structural key is present so only the
// tool name is rendered.
func (o *waveProgressObserver) compactSafeToolArg(params map[string]any) string {
	if len(params) == 0 {
		return ""
	}
	pathKeys := []string{
		"path", "Path", "file", "File", "file_path", "TargetFile", "AbsolutePath",
		"dir", "Dir", "DirectoryPath", "SearchPath", "SearchDirectory", "target", "Target",
	}
	for _, k := range pathKeys {
		if s := paramString(params, k); s != "" {
			return o.formatDisplayPath(RedactSensitiveText(s))
		}
	}
	safeStructKeys := []string{"goal_id", "pattern", "Pattern"}
	for _, k := range safeStructKeys {
		if s := paramString(params, k); s != "" {
			return truncateSanitizedRedacted(s, maxGenericArgRunes)
		}
	}
	return ""
}

func parseCommandExitCode(output string) (int, bool) {
	if output == "" {
		return 0, false
	}
	m := commandExitCodeRE.FindStringSubmatch(output)
	if len(m) < 2 {
		return 0, false
	}
	code, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false
	}
	return code, true
}

func extractErrorTail(output string) string {
	if strings.TrimSpace(output) == "" {
		return ""
	}
	normalized := strings.ReplaceAll(stripEscapeSequences(output), "\r\n", "\n")
	normalized = safety.SanitizeText(strings.ReplaceAll(normalized, "\r", "\n"))
	lines := strings.Split(normalized, "\n")

	var meaningful []string
	for _, l := range lines {
		clean := SanitizeTerminalText(l)
		if clean == "" {
			continue
		}
		lower := strings.ToLower(clean)
		if lower == "command output:" || lower == "output:" || lower == "stderr:" || lower == "stdout:" {
			continue
		}
		if strings.HasPrefix(lower, "command exited with code ") && strings.HasSuffix(lower, ".") {
			continue
		}
		meaningful = append(meaningful, RedactSensitiveText(clean))
	}
	if len(meaningful) == 0 {
		return ""
	}
	// Take the last meaningful line (or last 2 short lines if very brief) for maximum diagnostic signal.
	tail := meaningful[len(meaningful)-1]
	if len(meaningful) >= 2 && utf8.RuneCountInString(tail) < 60 {
		combined := meaningful[len(meaningful)-2] + " | " + tail
		if utf8.RuneCountInString(combined) <= maxErrorTailRunes {
			tail = combined
		}
	}
	return truncateRunes(tail, maxErrorTailRunes)
}

func (o *waveProgressObserver) renderToolStep(st *stepProgressState) {
	toolName := SanitizeTerminalText(st.toolName)
	if toolName == "" {
		toolName = SanitizeTerminalText(st.stepType)
	}
	if toolName == "" {
		toolName = "tool"
	}

	durStr := o.formatDuration(st.duration)
	stateFailed := isErrorStepState(st.lastState)
	bullet := o.style(ansiDim, "●")

	switch toolName {
	case "run_command":
		cmd := truncateSanitizedRedacted(paramString(st.params, "CommandLine", "command", "cmd", "Command"), maxCommandRunes)
		exitCode, hasExit := parseCommandExitCode(st.output)
		failed := stateFailed || (hasExit && exitCode != 0)
		if !hasExit && !failed && strings.HasPrefix(strings.ToLower(strings.TrimSpace(st.output)), "error:") {
			failed = true
		}

		var parts []string
		parts = append(parts, bullet+" "+o.style(ansiCyan, "run"))
		arrowPrefix := " → "
		if cmd != "" {
			parts[0] = parts[0] + "  " + cmd
			arrowPrefix = "  → "
		}
		if hasExit {
			if exitCode == 0 {
				parts = append(parts, arrowPrefix+o.style(ansiGreen, "✓")+" exit 0")
			} else {
				parts = append(parts, arrowPrefix+o.style(ansiRed, fmt.Sprintf("✗ exit %d", exitCode)))
			}
		} else if failed {
			parts = append(parts, arrowPrefix+o.style(ansiRed, "✗ failed"))
		}
		if durStr != "" {
			parts = append(parts, " "+durStr)
		}
		o.emit(strings.Join(parts, ""))

		if failed {
			if tail := extractErrorTail(st.output); tail != "" {
				o.emit(o.style(ansiDimRed, "  ↳ "+tail))
			}
		}

	case "view_file", "read_file":
		target := o.formatDisplayPath(paramString(st.params, "AbsolutePath", "Path", "path", "file_path", "TargetFile"))
		startLine, hasStart := paramInt(st.params, "StartLine", "start_line")
		endLine, hasEnd := paramInt(st.params, "EndLine", "end_line")
		if target != "" && hasStart && startLine > 0 {
			if hasEnd && endLine >= startLine {
				target = fmt.Sprintf("%s:%d-%d", target, startLine, endLine)
			} else {
				target = fmt.Sprintf("%s:%d", target, startLine)
			}
		}
		line := bullet + " " + o.style(ansiCyan, "read")
		if target != "" {
			line += " " + target
		}
		if durStr != "" {
			line += " " + durStr
		}
		o.emit(line)
		if stateFailed {
			if tail := extractErrorTail(st.output); tail != "" {
				o.emit(o.style(ansiDimRed, "  ↳ "+tail))
			}
		}

	case "replace_file_content", "multi_replace_file_content", "write_to_file", "write_file", "edit_file", "sed_file":
		target := o.formatDisplayPath(paramString(st.params, "TargetFile", "Path", "path", "AbsolutePath", "file_path"))
		line := bullet + " " + o.style(ansiCyan, "edit")
		if target != "" {
			line += " " + target
		}
		if durStr != "" {
			line += " " + durStr
		}
		o.emit(line)
		if stateFailed {
			if tail := extractErrorTail(st.output); tail != "" {
				o.emit(o.style(ansiDimRed, "  ↳ "+tail))
			}
		}

	case "grep_search", "find_by_name", "list_dir":
		query := truncateSanitizedRedacted(paramString(st.params, "Query", "Pattern", "query", "pattern"), maxSearchQueryRunes)
		searchPath := o.formatDisplayPath(paramString(st.params, "SearchPath", "SearchDirectory", "DirectoryPath", "Path", "path", "dir"))
		line := bullet + " " + o.style(ansiCyan, "search")
		switch {
		case query != "" && searchPath != "":
			line += " " + query + " in " + searchPath
		case query != "":
			line += " " + query
		case searchPath != "":
			line += " " + searchPath
		}
		if durStr != "" {
			line += " " + durStr
		}
		o.emit(line)
		if stateFailed {
			if tail := extractErrorTail(st.output); tail != "" {
				o.emit(o.style(ansiDimRed, "  ↳ "+tail))
			}
		}

	default:
		arg := o.compactSafeToolArg(st.params)
		line := bullet + " " + o.style(ansiCyan, TruncateSanitized(toolName, 48))
		if arg != "" {
			line += " " + arg
		}
		if stateFailed {
			line += " → " + o.style(ansiRed, "✗ failed")
		}
		if durStr != "" {
			line += " " + durStr
		}
		o.emit(line)
		if stateFailed {
			if tail := extractErrorTail(st.output); tail != "" {
				o.emit(o.style(ansiDimRed, "  ↳ "+tail))
			}
		}
	}
}

func (o *waveProgressObserver) renderAssistantStep(stepIdx int, st *stepProgressState, sum StreamSummary) {
	lines := formatSanitizedMultiline(st.textBuf.String(), maxAssistantLines, maxAssistantRunes)
	hasStepUsage := hasUsage(st.usage)
	if len(lines) == 0 && !hasStepUsage {
		return
	}
	if len(lines) > 0 {
		o.anySnippet = true
		for i, l := range lines {
			if i == 0 {
				o.emit("› " + l)
			} else {
				o.emit("  " + l)
			}
		}
	}

	if hasStepUsage || hasUsage(sum.Usage) {
		usage := sum.Usage
		effTok := sum.EffectiveTokens
		if !hasUsage(usage) {
			usage = st.usage
			effTok = EffectiveTokenCount(st.usage)
		}
		cachePct := store.CacheHitPct(usage.InputTokens, usage.CacheReadTokens)
		tokStr := formatCompactTokens(effTok)
		meta := fmt.Sprintf("  ↳ W%d · step %d · %.1f%% cache · %s tok", o.waveNum, stepIdx, cachePct, tokStr)
		if st.duration > 0 {
			meta += fmt.Sprintf(" · %.1fs", st.duration)
		}
		o.emit(o.style(ansiDim, meta))
	}
}

func isNoisyInternalStep(stepType string, st *stepProgressState) bool {
	switch strings.ToLower(strings.TrimSpace(stepType)) {
	case "user_input", "system_message":
		return st.duration <= 0 && !isErrorStepState(st.lastState)
	default:
		return false
	}
}

func isAssistantStepType(stepType string) bool {
	switch strings.ToLower(strings.TrimSpace(stepType)) {
	case "agent_response", "assistant":
		return true
	default:
		return false
	}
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
		st, ok := o.steps[idx]
		if !ok {
			st = &stepProgressState{}
			o.steps[idx] = st
		}
		if cleanType := SanitizeTerminalText(su.StepType); cleanType != "" {
			st.stepType = cleanType
		}
		if su.ToolName != "" {
			st.toolName = su.ToolName
		}
		if su.ToolInfo != nil {
			if su.ToolInfo.Name != "" && st.toolName == "" {
				st.toolName = su.ToolInfo.Name
			}
			if len(su.ToolInfo.Parameters) > 0 {
				if st.params == nil {
					st.params = make(map[string]any, len(su.ToolInfo.Parameters))
				}
				for k, v := range su.ToolInfo.Parameters {
					st.params[k] = v
				}
			}
			if su.ToolInfo.Output != "" {
				// Never lose the opener of a multiline secret by slicing the raw tail.
				buf := safety.NewSanitizingBuffer(maxBufferedOutputLen)
				_, _ = buf.Write([]byte(su.ToolInfo.Output))
				st.output = buf.String()
			}
		}
		if su.DurationSeconds > st.duration {
			st.duration = su.DurationSeconds
		}
		if hasUsage(su.Usage) {
			st.usage = mergeUsage(st.usage, su.Usage)
		}
		if su.TextDelta != "" && st.textBuf.Len() < maxBufferedStepLen {
			rem := maxBufferedStepLen - st.textBuf.Len()
			if len(su.TextDelta) > rem {
				st.textBuf.WriteString(su.TextDelta[:rem])
			} else {
				st.textBuf.WriteString(su.TextDelta)
			}
		}
		st.lastState = su.State

		// Render each step cleanly ONCE on terminal state (DONE/ERROR/FAILED/etc.) — no ACTIVE+DONE duplicates!
		if !isTerminalStepState(su.State) || st.rendered {
			return
		}
		st.rendered = true

		if isNoisyInternalStep(st.stepType, st) {
			return
		}
		if isAssistantStepType(st.stepType) {
			o.renderAssistantStep(idx, st, sum)
			return
		}
		if strings.EqualFold(st.stepType, "tool") || st.toolName != "" || st.stepType != "" {
			o.renderToolStep(st)
		}

	case "result":
		// Flush any unrendered assistant text steps that never emitted a DONE state.
		var idxs []int
		for idx, st := range o.steps {
			if !st.rendered && isAssistantStepType(st.stepType) && st.textBuf.Len() > 0 {
				idxs = append(idxs, idx)
			}
		}
		sort.Ints(idxs)
		for _, idx := range idxs {
			st := o.steps[idx]
			st.rendered = true
			o.renderAssistantStep(idx, st, sum)
		}

		if ev.Result != nil && !o.anySnippet && strings.TrimSpace(ev.Result.Response) != "" {
			lines := formatSanitizedMultiline(ev.Result.Response, maxAssistantLines, maxAssistantRunes)
			if len(lines) > 0 {
				o.anySnippet = true
				for i, l := range lines {
					if i == 0 {
						o.emit("› " + l)
					} else {
						o.emit("  " + l)
					}
				}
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
