//go:build windows

package store

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ResolveStateDir resolves a trusted absolute persistent state directory on Windows:
// XDG_STATE_HOME (if explicitly set), else %LOCALAPPDATA%\agy-persist, falling back to
// os.UserCacheDir() or os.UserHomeDir(). Rejects relative paths and NEVER falls back to cwd.
func ResolveStateDir() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		if !filepath.IsAbs(xdg) {
			return "", fmt.Errorf("%w: XDG_STATE_HOME must be an absolute path (%q)", ErrInvalidPath, xdg)
		}
		return filepath.Join(filepath.Clean(xdg), "agy-persist"), nil
	}
	if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
		if !filepath.IsAbs(localAppData) {
			return "", fmt.Errorf("%w: LOCALAPPDATA must be an absolute path (%q)", ErrInvalidPath, localAppData)
		}
		return filepath.Join(filepath.Clean(localAppData), "agy-persist"), nil
	}
	if cacheDir, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cacheDir) != "" {
		cacheDir = strings.TrimSpace(cacheDir)
		if !filepath.IsAbs(cacheDir) {
			return "", fmt.Errorf("%w: user cache dir must be an absolute path (%q)", ErrInvalidPath, cacheDir)
		}
		return filepath.Join(filepath.Clean(cacheDir), "agy-persist"), nil
	}
	home, err := os.UserHomeDir()
	home = strings.TrimSpace(home)
	if err != nil || home == "" || !filepath.IsAbs(home) {
		return "", fmt.Errorf("%w: cannot resolve trusted absolute state directory (set absolute LOCALAPPDATA, XDG_STATE_HOME, or USERPROFILE)", ErrInvalidPath)
	}
	return filepath.Join(filepath.Clean(home), ".local", "state", "agy-persist"), nil
}

// resolveLockDir resolves an absolute private locks directory (and optional stateDir parent) on Windows.
func resolveLockDir() (lockDir string, stateDir string, err error) {
	if sd, sErr := ResolveStateDir(); sErr == nil {
		return filepath.Join(sd, "locks"), sd, nil
	} else {
		// If XDG_STATE_HOME or LOCALAPPDATA was explicitly set to a relative path, fail closed immediately.
		if strings.TrimSpace(os.Getenv("XDG_STATE_HOME")) != "" || strings.TrimSpace(os.Getenv("LOCALAPPDATA")) != "" {
			return "", "", sErr
		}
	}
	if envDB := strings.TrimSpace(os.Getenv("AGY_PERSIST_DB")); envDB != "" {
		if !filepath.IsAbs(envDB) {
			return "", "", fmt.Errorf("%w: AGY_PERSIST_DB must be an absolute path (%q)", ErrInvalidPath, envDB)
		}
		return filepath.Join(filepath.Dir(filepath.Clean(envDB)), "locks"), "", nil
	}
	return "", "", fmt.Errorf("%w: cannot resolve trusted absolute locks directory (set absolute LOCALAPPDATA, XDG_STATE_HOME, USERPROFILE, or AGY_PERSIST_DB)", ErrInvalidPath)
}
