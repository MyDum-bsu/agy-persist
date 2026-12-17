// Package safety defines the capability and display boundaries for verifiers.
package safety

import "strings"

// SanitizeVerifierEnv preserves the host build environment, but never forwards
// supervisor control variables. extraAllowed names individual credentials, not
// prefixes; it cannot grant access to the supervisor's capabilities.
func SanitizeVerifierEnv(baseEnv, extraAllowed []string) []string {
	allowed := make(map[string]bool, len(extraAllowed))
	for _, key := range extraAllowed {
		allowed[strings.ToUpper(key)] = true
	}
	out := make([]string, 0, len(baseEnv))
	for _, entry := range baseEnv {
		name, _, ok := strings.Cut(entry, "=")
		if !ok || strings.IndexByte(entry, 0) >= 0 {
			continue
		}
		key := strings.ToUpper(name)
		if strings.HasPrefix(key, "AGY_PERSIST_") {
			continue
		}
		if !allowed[key] && credentialName(key) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func credentialName(key string) bool {
	switch key {
	case "GOOGLE_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS", "AWS_SESSION_TOKEN", "AWS_ACCESS_KEY_ID",
		"GH_TOKEN", "GITHUB_TOKEN", "NPM_TOKEN", "PYPI_API_TOKEN", "DATABASE_URL", "API_KEY", "SECRET",
		"SECRET_KEY", "ACCESS_TOKEN", "AUTH_TOKEN", "PRIVATE_KEY", "PASSWORD", "BEARER_TOKEN":
		return true
	}
	for _, prefix := range []string{"OPENAI_", "ANTHROPIC_", "GEMINI_", "VERTEX_", "AWS_SECRET_"} {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	if strings.HasPrefix(key, "AZURE_") && strings.Contains(key, "_SECRET") ||
		(strings.HasPrefix(key, "SLACK_") || strings.HasPrefix(key, "TELEGRAM_")) && strings.Contains(key, "TOKEN") {
		return true
	}
	for _, suffix := range []string{"_API_KEY", "_SECRET", "_SECRET_KEY", "_ACCESS_TOKEN", "_AUTH_TOKEN", "_PRIVATE_KEY", "_PASSWORD", "_BEARER_TOKEN"} {
		if strings.HasSuffix(key, suffix) {
			return true
		}
	}
	return false
}
