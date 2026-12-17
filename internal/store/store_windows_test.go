//go:build windows

package store

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"agy-persistent/internal/verify"
	"golang.org/x/sys/windows"
)

func TestTerminateVerifyProcessNamedWindowsJob(t *testing.T) {
	if os.Getenv("AGY_TEST_JOB_CHILD") == "1" {
		time.Sleep(30 * time.Second)
		return
	}
	job, err := verify.NewProcessJob()
	if err != nil {
		t.Fatal(err)
	}
	defer job.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestTerminateVerifyProcessNamedWindowsJob$")
	cmd.Env = append(os.Environ(), "AGY_TEST_JOB_CHILD=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	if err := job.AssignPID(cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}
	snap := ProcessSnapshot{VerifyPID: cmd.Process.Pid, JobName: job.JobName()}
	if err := TerminateVerifyProcess(context.Background(), snap); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("job child was not terminated")
	}
	if err := job.Close(); err != nil {
		t.Fatal(err)
	}
	if err := TerminateVerifyProcess(context.Background(), snap); err != nil {
		t.Fatalf("closed Job should be gone: %v", err)
	}
}

func grantExtraSIDForTest(t *testing.T, target string, extraSID *windows.SID, mask windows.ACCESS_MASK, isDir bool) {
	t.Helper()
	userSID, err := currentUserSID()
	if err != nil {
		t.Fatalf("currentUserSID: %v", err)
	}
	var pinner runtime.Pinner
	pinner.Pin(extraSID)
	pinner.Pin(userSID)
	defer pinner.Unpin()

	inheritance := uint32(windows.NO_INHERITANCE)
	if isDir {
		inheritance = uint32(windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	}

	dacl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(userSID),
			},
		},
		{
			AccessPermissions: mask,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(extraSID),
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("ACLFromEntries: %v", err)
	}
	if err := windows.SetNamedSecurityInfo(
		target,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		t.Fatalf("SetNamedSecurityInfo(%s): %v", extraSID.String(), err)
	}
}

func assertProtectedDACL(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		t.Fatalf("GetNamedSecurityInfo(%s): %v", path, err)
	}
	ctrl, _, err := sd.Control()
	if err != nil {
		t.Fatalf("sd.Control(%s): %v", path, err)
	}
	if ctrl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("expected SE_DACL_PROTECTED on %s, got control=0x%x", path, ctrl)
	}
}

func TestWindowsPrivateACLAndSharedStateDirRejection(t *testing.T) {
	base := t.TempDir()
	privDir := filepath.Join(base, "private-state")
	if err := CreateMissingDirs0700(privDir); err != nil {
		t.Fatalf("CreateMissingDirs0700: %v", err)
	}
	assertProtectedDACL(t, privDir)
	if err := ValidatePrivateDir(privDir, true); err != nil {
		t.Fatalf("expected private DACL dir to pass ValidatePrivateDir, got %v", err)
	}

	// Creation-time protected DACL via OpenPrivateFile MUST NOT need a post-open chmodFile0600 call!
	privFile := filepath.Join(privDir, "secret.json")
	f, err := OpenPrivateFile(privFile, os.O_CREATE|os.O_EXCL|os.O_RDWR)
	if err != nil {
		t.Fatalf("OpenPrivateFile: %v", err)
	}
	if _, err := f.WriteString(`{"token":"secret"}`); err != nil {
		_ = f.Close()
		t.Fatalf("write private file: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close private file: %v", err)
	}
	assertProtectedDACL(t, privFile)
	if err := ValidatePrivateFile(privFile, "test file"); err != nil {
		t.Fatalf("expected creation-time protected DACL file to pass ValidatePrivateFile, got %v", err)
	}

	// First-run Open(dbPath) + SaveArmedSession + AcquireWorkspaceLock MUST succeed cleanly on Windows!
	workDir := filepath.Join(base, "workspace")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_STATE_HOME", privDir)
	stateDir, err := ResolveStateDir()
	if err != nil {
		t.Fatalf("ResolveStateDir: %v", err)
	}
	dbPath := filepath.Join(stateDir, "ledger.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("first-run Open(%s) failed on Windows: %v", dbPath, err)
	}
	assertProtectedDACL(t, dbPath)
	if err := st.Close(); err != nil {
		t.Fatalf("st.Close: %v", err)
	}
	armedPath, err := SaveArmedSession(stateDir, ArmedSession{
		GoalID:         "g-win-1",
		RunToken:       "tok-win-secret",
		RunGen:         1,
		Wave:           1,
		DBPath:         dbPath,
		ConversationID: "conv-win-1",
		Cwd:            workDir,
		Mode:           ModeInSession,
	})
	if err != nil {
		t.Fatalf("first-run SaveArmedSession failed on Windows: %v", err)
	}
	assertProtectedDACL(t, armedPath)
	lock, err := AcquireWorkspaceLock(workDir)
	if err != nil {
		t.Fatalf("first-run AcquireWorkspaceLock failed on Windows: %v", err)
	}
	assertProtectedDACL(t, lock.Path())
	if err := lock.Release(); err != nil {
		t.Fatalf("lock.Release: %v", err)
	}

	// Explicit read grant to ANOTHER ordinary user SID MUST fail closed under strict trusted-SID allowlist!
	otherUserSID, err := windows.StringToSid("S-1-5-21-3623811015-3361044348-30300820-1005")
	if err != nil {
		t.Fatalf("StringToSid(otherUser): %v", err)
	}
	grantExtraSIDForTest(t, privFile, otherUserSID, windows.GENERIC_READ, false)
	if err := ValidatePrivateFile(privFile, "test file"); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ValidatePrivateFile to reject explicit read grant to another ordinary user SID with ErrInvalidPath, got %v", err)
	}

	// ApplyPrivateFileACL on an ordinary os.OpenFile handle (lacking WRITE_DAC) MUST also succeed!
	plainFile := filepath.Join(privDir, "plain.log")
	pf, err := os.OpenFile(plainFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("os.OpenFile: %v", err)
	}
	if err := ApplyPrivateFileACL(pf); err != nil {
		_ = pf.Close()
		t.Fatalf("ApplyPrivateFileACL on ordinary os.OpenFile handle failed: %v", err)
	}
	_ = pf.Close()
	assertProtectedDACL(t, plainFile)

	// Shared directory granting Everyone access MUST fail closed in BOTH ValidatePrivateDir AND ResolveStateDir!
	worldSID, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatalf("CreateWellKnownSid(WinWorldSid): %v", err)
	}
	sharedDir := filepath.Join(base, "shared-world")
	if err := os.MkdirAll(sharedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	grantExtraSIDForTest(t, sharedDir, worldSID, windows.GENERIC_ALL, true)

	if err := ValidatePrivateDir(sharedDir, true); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ValidatePrivateDir to reject Everyone-accessible dir with ErrInvalidPath, got %v", err)
	}
	t.Setenv("XDG_STATE_HOME", sharedDir)
	if _, err := ResolveStateDir(); !errors.Is(err, ErrInvalidPath) {
		t.Fatalf("expected ResolveStateDir to reject shared XDG_STATE_HOME with ErrInvalidPath, got %v", err)
	}
}
