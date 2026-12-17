package safety

import (
	"io"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSanitizeTextControls(t *testing.T) {
	in := "🛰\tA\x00\r\x7f\x1b[31mB\x1b[0m\n" +
		"\x1b]7501;bad\a\x1b]7501;bad\x1b\\\x1bPbad\x1b\\" +
		"\u009b33m\u009dhidden\u009c\x9dhidden\x9c\x80\u0081" +
		"\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f" +
		"AP\x1b[1mI_K\u202eEY=canary\x1b]unterminated"
	want := "🛰\tAB\nAPI_KEY=[REDACTED]"
	if got := SanitizeText(in); got != want {
		t.Fatalf("controls: %q, want %q", got, want)
	}
	b := NewSanitizingBuffer(0)
	for _, c := range []byte(in) {
		_, _ = b.Write([]byte{c})
	}
	if got := b.String(); got != want {
		t.Fatalf("split controls: %q", got)
	}
}

func TestRedactSecrets(t *testing.T) {
	for _, in := range []string{
		"sk-" + "canary123", "sk-ant-" + "canary123", "sk_live_" + "canary123", "rk_test_" + "canary123",
		"ghp_" + "canary123", "gho_" + "canary123", "github_pat_" + "canary123", "AKIA" + "CANARY0123456789",
		"AIza" + "canary987", "xoxb-" + "111-canary", "eyJ0ZXN0.eyJjYW5hcnk.canary", "Bearer canary",
		"https://user:canary@host/path", "Authorization: Basic canary", "cookie: a=b; tok=canary; HttpOnly",
		"X-API-Key: canary", `{"password": "canary"}`, "export SERVICE_API_KEY=canary", "DATABASE_URL=canary",
		"oauth_token='value\ncanary'", "\"private_key\": \"a\\\"\ncanary\"", "\"secret\":\n  \"canary\"",
		"-----BEGIN RSA PRIVATE KEY-----\ncanary\n-----END RSA PRIVATE KEY-----",
		"-e 'API_KEY=two words\ncanary'", "X-API-Key: \"first\ncanary\"", "--header 'Cookie: a=1; user=canary'",
		"PRIVATE_KEY=-----BEGIN PRIVATE KEY-----\ncanary\n-----END PRIVATE KEY-----",
	} {
		got := RedactSecrets(in)
		if strings.Contains(strings.ToLower(got), "canary") || !strings.Contains(got, redacted) {
			t.Errorf("secret not masked: %q => %q", in, got)
		}
		if again := RedactSecrets(got); again != got {
			t.Errorf("redaction not idempotent: %q => %q", got, again)
		}
		for _, n := range []int{1, 3, 7} {
			b := NewSanitizingBuffer(1024)
			for i := 0; i < len(in); i += n {
				_, _ = io.WriteString(b, in[i:min(i+n, len(in))])
			}
			if b.String() != got || b.Truncated() {
				t.Fatalf("stream split %d: %q, want %q", n, b.String(), got)
			}
		}
	}
	for _, text := range []string{"go test ./...", "https://host.test/project", "auth_test.go:42: expected 401", "nested\n\ttext 🪢"} {
		if got := SanitizeText(text); got != text {
			t.Errorf("benign text changed: %q => %q", text, got)
		}
	}
}

func TestStreamingLongSecretBeforeCapture(t *testing.T) {
	for _, test := range []struct{ open, close string }{
		{`API_KEY="`, `"`}, {`"token": '`, `'`}, {"-----BEGIN OPENSSH PRIVATE KEY-----", "-----END OPENSSH PRIVATE KEY-----"},
	} {
		b := NewSanitizingBuffer(0)
		prefix := strings.Repeat(".", 2*overlap-5) + " "
		_, _ = io.WriteString(b, prefix+test.open+"first-canary\n")
		if got := b.String(); !strings.Contains(got, truncated) || strings.Contains(got, "canary") {
			t.Fatal("snapshot exposed an unclosed secret")
		}
		chunk := strings.Repeat("x", overlap-9) + "canary\n"
		for i := 0; i < 270; i++ {
			_, _ = io.WriteString(b, chunk)
		}
		_, _ = io.WriteString(b, "last-canary"+test.close[:1])
		_, _ = io.WriteString(b, test.close[1:]+"\nafter")
		got := b.String()
		if strings.Contains(got, "canary") || !strings.HasPrefix(got, prefix) || !strings.HasSuffix(got, "\nafter") || !strings.Contains(got, truncated) || !b.Truncated() || len(got) > defaultCapture {
			t.Fatalf("lost streaming boundary for %q: length=%d, tail=%q", test.open, len(got), got[max(0, len(got)-80):])
		}
	}
}

func TestStreamingSingleLineAndCaptureLimits(t *testing.T) {
	for _, open := range []string{`SECRET="`, "-----BEGIN PRIVATE KEY-----"} {
		b := NewSanitizingBuffer(64)
		_, _ = io.WriteString(b, "before "+open+strings.Repeat("a", defaultCapture+1)+"canary")
		if got := b.String(); !strings.Contains(got, truncated) || strings.Contains(got, "canary") || !strings.Contains(got, "before") || !b.Truncated() {
			t.Fatalf("long line: %q", got)
		}
	}
	b := NewSanitizingBuffer(7)
	_, _ = io.WriteString(b, "abc🛰🛰")
	if got := b.String(); got != "🛰" || !b.Truncated() {
		t.Fatalf("split rune in tail: %q", got)
	}
	for i := overlap - 8; i <= overlap+8; i++ {
		b := NewSanitizingBuffer(40)
		_, _ = io.WriteString(b, strings.Repeat("z", i)+" API_KEY="+strings.Repeat("canary", 3000)+" after")
		if got := b.String(); strings.Contains(got, "canary") || !strings.HasSuffix(got, " after") || !strings.Contains(got, truncated) || len(got) > 40 {
			t.Fatalf("window %d leaked or dropped tail: %q", i, got)
		}
	}
}

func TestStreamingOpenersAcrossOverlap(t *testing.T) {
	for _, secret := range []string{
		"sk-ant-" + "canary987", "github_pat_" + "canary987", "Bearer canary", "Authorization: Basic canary",
		"https://user:canary@host", "API_\x1b[32mKEY=\"one\ncanary\"", "\"password\":\"canary\"",
	} {
		for _, split := range []int{overlap - 3, 2*overlap - 3} {
			b := NewSanitizingBuffer(4 * overlap)
			_, _ = io.WriteString(b, strings.Repeat("a", split)+" "+secret+" "+strings.Repeat("z", overlap+1))
			got := b.String()
			if strings.Contains(got, "canary") || !strings.Contains(got, redacted) || b.Truncated() {
				t.Fatalf("opener at %d was not sanitized: %q", split, secret)
			}
		}
	}
}

func FuzzTruncateUTF8(f *testing.F) {
	f.Add("hey 🧰 мир", 6)
	f.Add("🌲", 0)
	f.Add("\xe2\xffx", 3)
	f.Fuzz(func(t *testing.T, s string, limit int) {
		got := TruncateUTF8(s, limit)
		if len(got) > max(0, limit) || !utf8.ValidString(got) || utf8.ValidString(s) && !strings.HasPrefix(s, got) {
			t.Fatalf("TruncateUTF8(%q, %d) = %q", s, limit, got)
		}
	})
}
