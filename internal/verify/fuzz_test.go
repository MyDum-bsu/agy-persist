package verify

import (
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"agy-persistent/internal/safety"
)

func FuzzValidateDeliverables(f *testing.F) {
	for _, seed := range []string{"ok.txt", "nested/path", "../outside", `C:\escape`, `a\..\b`, "\x00", "  ", "/abs", "🧰"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, path string) {
		if ValidateDeliverables([]string{path}) != nil {
			return
		}
		if !filepath.IsLocal(path) || !utf8.ValidString(path) || strings.TrimSpace(path) != path || strings.ContainsRune(path, 0) || filepath.Clean(path) == "." {
			t.Fatalf("accepted unsafe path %q", path)
		}
		for _, part := range strings.Split(strings.ReplaceAll(path, `\`, "/"), "/") {
			if part == ".." {
				t.Fatalf("accepted parent traversal %q", path)
			}
		}
	})
}

func FuzzNormalizeErrorTail(f *testing.F) {
	f.Add("\x1b[34mfailed 2026-12-17T01:00:00Z 0xabcdef\x1b[0m\n")
	f.Add("\x1b]7501;hidden\a\xff\u202e")
	f.Add("Bearer canary\nTOKEN=\"canary")
	f.Fuzz(func(t *testing.T, text string) {
		got := NormalizeErrorTail(text)
		if !utf8.ValidString(got) || strings.ContainsAny(got, "\x1b\x00\u202e\u2066") || got != NormalizeErrorTail(text) {
			t.Fatalf("invalid or unstable error tail: %q", got)
		}
	})
}

func FuzzSanitizeText(f *testing.F) {
	f.Add("\x9d7501;hidden\x07\x00\u2066\x1b[1mtest")
	f.Add("-----BEGIN PRIVATE KEY-----\nprivate\n-----END PRIVATE KEY-----")
	f.Fuzz(func(t *testing.T, text string) {
		got := safety.SanitizeText(text)
		if !utf8.ValidString(got) {
			t.Fatalf("invalid UTF-8: %q", got)
		}
		for _, r := range got {
			if r < 32 && r != '\n' && r != '\t' || r >= 0x7f && r <= 0x9f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200e || r == 0x200f {
				t.Fatalf("unexpected control character %U", r)
			}
		}
	})
}

func FuzzSanitizingBuffer(f *testing.F) {
	f.Add("API_KEY=\"foo\nsecret\"\nafter", uint8(5), uint16(64))
	f.Add("\x1b]7501;secret\x1b\\ok🧰", uint8(1), uint16(3))
	f.Add("\x9b31m\xff", uint8(1), uint16(1))
	f.Fuzz(func(t *testing.T, text string, stride uint8, budget uint16) {
		limit, step := int(budget)+1, int(stride)+1
		b, single := safety.NewSanitizingBuffer(limit), safety.NewSanitizingBuffer(limit)
		_, _ = single.Write([]byte(text))
		for i := 0; i < len(text); i += step {
			chunk := []byte(text[i:min(i+step, len(text))])
			if n, err := b.Write(chunk); n != len(chunk) || err != nil {
				t.Fatalf("write: %d, %v", n, err)
			}
		}
		got := b.String()
		if !utf8.ValidString(got) || len(got) > limit || got != single.String() || b.Truncated() != single.Truncated() {
			t.Fatalf("chunk boundary changed sanitized output: %q vs %q", got, single.String())
		}
	})
}
