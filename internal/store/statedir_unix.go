//go:build unix

package store

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ResolveStateDir resolves a trusted absolute persistent state directory from
// XDG_STATE_HOME or HOME. It rejects relative paths and NEVER falls back to cwd.
func ResolveStateDir() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		if !filepath.IsAbs(xdg) {
			return "", fmt.Errorf("%w: XDG_STATE_HOME must be an absolute path (%q)", ErrInvalidPath, xdg)
		}
		return filepath.Join(filepath.Clean(xdg), "agy-persist"), nil
	}
	home, err := os.UserHomeDir()
	home = strings.TrimSpace(home)
	if err != nil || home == "" || !filepath.IsAbs(home) {
		return "", fmt.Errorf("%w: cannot resolve trusted absolute state directory (set absolute HOME or XDG_STATE_HOME)", ErrInvalidPath)
	}
	return filepath.Join(filepath.Clean(home), ".local", "state", "agy-persist"), nil
}

// resolveLockDir resolves an absolute private locks directory (and optional stateDir parent).
// Rejects relative XDG_STATE_HOME, HOME, or AGY_PERSIST_DB and fails closed if none are set.
func resolveLockDir() (lockDir string, stateDir string, err error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		if !filepath.IsAbs(xdg) {
			return "", "", fmt.Errorf("%w: XDG_STATE_HOME must be an absolute path (%q)", ErrInvalidPath, xdg)
		}
		sd := filepath.Join(filepath.Clean(xdg), "agy-persist")
		return filepath.Join(sd, "locks"), sd, nil
	}
	if home, hErr := os.UserHomeDir(); hErr == nil && strings.TrimSpace(home) != "" {
		home = strings.TrimSpace(home)
		if !filepath.IsAbs(home) {
			return "", "", fmt.Errorf("%w: HOME must be an absolute path (%q)", ErrInvalidPath, home)
		}
		sd := filepath.Join(filepath.Clean(home), ".local", "state", "agy-persist")
		return filepath.Join(sd, "locks"), sd, nil
	}
	if envDB := strings.TrimSpace(os.Getenv("AGY_PERSIST_DB")); envDB != "" {
		if !filepath.IsAbs(envDB) {
			return "", "", fmt.Errorf("%w: AGY_PERSIST_DB must be an absolute path (%q)", ErrInvalidPath, envDB)
		}
		return filepath.Join(filepath.Dir(filepath.Clean(envDB)), "locks"), "", nil
	}
	return "", "", fmt.Errorf("%w: cannot resolve trusted absolute locks directory (set absolute HOME, XDG_STATE_HOME, or AGY_PERSIST_DB)", ErrInvalidPath)
}
