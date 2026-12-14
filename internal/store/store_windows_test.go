//go:build windows

package store

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/windows"
)

func grantEveryoneReadWriteForTest(t *testing.T, dir string) {
	t.Helper()
	worldSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(WinWorldSid): %v", err)
	}
	userSID, err := currentUserSID()
	if err != nil {
		t.Fatalf("currentUserSID: %v", err)
	}
	var pinner runtime.Pinner
	pinner.Pin(worldSID)
	pinner.Pin(userSID)
	defer pinner.Unpin()

	dacl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(userSID),
			},
		},
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(worldSID),
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("ACLFromEntries: %v", err)
	}
	if err := windows.SetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		t.Fatalf("SetNamedSecurityInfo(Everyone): %v", err)
	}
}

func TestWindowsPrivateACLAndSharedStateDirRejection(t *testing.T) {
	base := t.TempDir()
	privDir := filepath.Join(base, "private-state")
	if err := CreateMissingDirs0700(privDir); err != nil {
		t.Fatalf("CreateMissingDirs0700: %v", err)
	}
	if err := ValidatePrivateDir(privDir, true); err != nil {
		t.Fatalf("expected private DACL dir to pass ValidatePrivateDir, got %v", err)
	}

	privFile := filepath.Join(privDir, "secret.json")
	f, err := openNoFollow(privFile, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("openNoFollow: %v", err)
	}
	if err := chmodFile0600(f); err != nil {
		_ = f.Close()
		t.Fatalf("chmodFile0600: %v", err)
	}
	_ = f.Close()
	info, err := os.Lstat(privFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkFileOwnerAndMode(privFile, "test file", info); err != nil {
		t.Fatalf("expected private DACL file to pass checkFileOwnerAndMode, got %v", err)
	}

	// Shared directory granting Everyone access MUST fail closed in BOTH ValidatePrivateDir AND ResolveStateDir!
	sharedDir := filepath.Join(base, "shared-world")
	if err := os.MkdirAll(sharedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	grantEveryoneReadWriteForTest(t, sharedDir)

	if err := ValidatePrivateDir(sharedDir, true); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ValidatePrivateDir to reject Everyone-accessible dir with ErrInvalidPath, got %v", err)
	}
	t.Setenv("XDG_STATE_HOME", sharedDir)
	if _, err := ResolveStateDir(); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ResolveStateDir to reject shared XDG_STATE_HOME with ErrInvalidPath, got %v", err)
	}
}
