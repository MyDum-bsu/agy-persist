//go:build windows

package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// validateWindowsStateDirCandidate ensures a resolved Windows state directory cannot be redirected
// into a UNC network share or a shared/non-private directory (failing closed if owner/ACL checks fail).
func validateWindowsStateDirCandidate(candidate string) (string, error) {
	clean := filepath.Clean(candidate)
	if !filepath.IsAbs(clean) || hasDotDotSegment(clean) {
		return "", fmt.Errorf("%w: state directory must be a clean absolute path (%q)", ErrInvalidPath, candidate)
	}
	if strings.HasPrefix(clean, `\\`) {
		return "", fmt.Errorf("%w: state directory must not be a UNC/network share (%q)", ErrInvalidPath, clean)
	}

	// If candidate already exists, it MUST itself pass strict private directory ACL/owner checks.
	if _, err := os.Lstat(clean); err == nil {
		if err := ValidatePrivateDir(clean, true); err != nil {
			return "", fmt.Errorf("state directory %s failed privacy ACL check: %w", clean, err)
		}
		return clean, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%w: stat state directory %s: %w", ErrStorageIO, clean, err)
	}

	// Candidate does not exist yet: walk up to its deepest existing ancestor and reject any
	// shared/non-private parent (e.g., C:\Users\Public, C:\ProgramData, C:\Temp, C:\).
	cur := filepath.Dir(clean)
	for {
		if _, err := os.Lstat(cur); err == nil {
			if err := ValidatePrivateDir(cur, true); err != nil {
				return "", fmt.Errorf("state directory parent %s failed privacy ACL check: %w", cur, err)
			}
			return clean, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w: stat state directory parent %s: %w", ErrStorageIO, cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("%w: no valid private ancestor found for state directory %s", ErrInvalidPath, clean)
		}
		cur = parent
	}
}

// ResolveStateDir resolves a trusted absolute persistent state directory on Windows:
// XDG_STATE_HOME (if explicitly set), else %LOCALAPPDATA%\agy-persist, falling back to
// os.UserCacheDir() or os.UserHomeDir(). Rejects relative paths, UNC shares, and any
// shared/non-private directories whose Win32 owner/DACL check fails (fail closed).
func ResolveStateDir() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" {
		if !filepath.IsAbs(xdg) {
			return "", fmt.Errorf("%w: XDG_STATE_HOME must be an absolute path (%q)", ErrInvalidPath, xdg)
		}
		return validateWindowsStateDirCandidate(filepath.Join(filepath.Clean(xdg), "agy-persist"))
	}
	if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
		if !filepath.IsAbs(localAppData) {
			return "", fmt.Errorf("%w: LOCALAPPDATA must be an absolute path (%q)", ErrInvalidPath, localAppData)
		}
		return validateWindowsStateDirCandidate(filepath.Join(filepath.Clean(localAppData), "agy-persist"))
	}
	if cacheDir, err := os.UserCacheDir(); err == nil && strings.TrimSpace(cacheDir) != "" {
		cacheDir = strings.TrimSpace(cacheDir)
		if !filepath.IsAbs(cacheDir) {
			return "", fmt.Errorf("%w: user cache dir must be an absolute path (%q)", ErrInvalidPath, cacheDir)
		}
		return validateWindowsStateDirCandidate(filepath.Join(filepath.Clean(cacheDir), "agy-persist"))
	}
	home, err := os.UserHomeDir()
	home = strings.TrimSpace(home)
	if err != nil || home == "" || !filepath.IsAbs(home) {
		return "", fmt.Errorf("%w: cannot resolve trusted absolute state directory (set absolute LOCALAPPDATA, XDG_STATE_HOME, or USERPROFILE)", ErrInvalidPath)
	}
	return validateWindowsStateDirCandidate(filepath.Join(filepath.Clean(home), ".local", "state", "agy-persist"))
}

// resolveLockDir resolves an absolute private locks directory (and optional stateDir parent) on Windows.
func resolveLockDir() (lockDir string, stateDir string, err error) {
	if sd, sErr := ResolveStateDir(); sErr == nil {
		return filepath.Join(sd, "locks"), sd, nil
	} else {
		// Fail closed if any configured state env failed path or ACL privacy validation.
		if strings.TrimSpace(os.Getenv("XDG_STATE_HOME")) != "" ||
			strings.TrimSpace(os.Getenv("LOCALAPPDATA")) != "" ||
			errors.Is(sErr, ErrInvalidPath) {
			return "", "", sErr
		}
	}
	if envDB := strings.TrimSpace(os.Getenv("AGY_PERSIST_DB")); envDB != "" {
		if !filepath.IsAbs(envDB) {
			return "", "", fmt.Errorf("%w: AGY_PERSIST_DB must be an absolute path (%q)", ErrInvalidPath, envDB)
		}
		cand := filepath.Join(filepath.Dir(filepath.Clean(envDB)), "locks")
		validCand, vErr := validateWindowsStateDirCandidate(cand)
		if vErr != nil {
			return "", "", vErr
		}
		return validCand, "", nil
	}
	return "", "", fmt.Errorf("%w: cannot resolve trusted absolute locks directory (set absolute LOCALAPPDATA, XDG_STATE_HOME, USERPROFILE, or AGY_PERSIST_DB)", ErrInvalidPath)
}
