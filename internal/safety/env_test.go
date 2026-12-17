package safety

import (
	"slices"
	"strings"
	"testing"
)

func TestVerifierEnvStripsControlAndProviderSecrets(t *testing.T) {
	keep := []string{"Path=/bin", "HOME=/home", "USER=build", "USERPROFILE=C:\\user", "APPDATA=A", "LOCALAPPDATA=B",
		"TEMP=T", "TMP=T", "TMPDIR=T", "SystemRoot=C:\\Windows", "ComSpec=cmd", "=C:=C:\\work", "GOPATH=g", "GOMODCACHE=m",
		"GOCACHE=c", "GOROOT=r", "GOFLAGS=-v", "CGO_ENABLED=0", "CC=cc", "CXX=c++", "LANG=C", "LC_ALL=C", "TERM=t",
		"TZ=UTC", "PWD=/", "SHELL=sh", "BUILD_FLAGS=a=b", "NOT_AGY_PERSISTENT_DB=ok", "NOT_AGY_PERSIST_DB=ok"}
	secrets := []string{
		"AGY_PERSISTENT_GOAL_ID", "AGY_PERSISTENT_TOKEN", "AGY_PERSISTENT_GEN", "AGY_PERSISTENT_WAVE", "AGY_PERSISTENT_DB",
		"AGY_PERSISTENT_SPILL_RAW", "AGY_PERSISTENT_STATE_DIR", "aGy_pERsistEnt_future",
		"AGY_PERSIST_GOAL_ID", "AGY_PERSIST_TOKEN", "AGY_PERSIST_GEN", "AGY_PERSIST_WAVE", "AGY_PERSIST_DB",
		"AGY_PERSIST_SPILL_RAW", "AGY_PERSIST_STATE_DIR", "aGy_pERsist_future",
		"OPENAI_BASE_URL", "ANTHROPIC_CUSTOM", "GEMINI_ID", "GOOGLE_API_KEY",
		"GOOGLE_APPLICATION_CREDENTIALS", "VERTEX_PROJECT", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_ACCESS_KEY_ID",
		"AZURE_CLIENT_SECRET_VERSION", "GH_TOKEN", "GITHUB_TOKEN", "NPM_TOKEN", "PYPI_API_TOKEN", "SLACK_BOT_TOKEN_EXTRA",
		"TELEGRAM_TOKEN", "DATABASE_URL", "custom_API_KEY", "X_SECRET", "X_SECRET_KEY", "X_ACCESS_TOKEN", "X_AUTH_TOKEN",
		"X_PRIVATE_KEY", "X_PASSWORD", "X_BEARER_TOKEN"}
	base := slices.Clone(keep)
	for _, key := range secrets {
		base = append(base, key+"=canary", strings.ToLower(key)+"=canary")
	}
	if got := SanitizeVerifierEnv(base, nil); !slices.Equal(got, keep) {
		t.Fatalf("verifier environment leaked control/provider secrets or lost build variables: %q", got)
	}
	got := SanitizeVerifierEnv([]string{"AGY_PERSISTENT_DB=hidden", "AGY_PERSIST_DB=hidden", "GitHub_Token=ok", "GH_TOKEN=hidden"},
		[]string{"agy_persistent_db", "agy_persist_db", "github_token"})
	if !slices.Equal(got, []string{"GitHub_Token=ok"}) {
		t.Fatalf("allowlist must be exact and never authorize control capabilities: %q", got)
	}
}
