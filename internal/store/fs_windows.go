//go:build windows

package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var errSymlinkNotAllowed = errors.New("symlink not allowed")

func openNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	if linfo, lerr := os.Lstat(path); lerr == nil {
		if linfo.Mode()&os.ModeSymlink != 0 {
			return nil, &os.PathError{Op: "open", Path: path, Err: errSymlinkNotAllowed}
		}
	}
	f, err := os.OpenFile(path, flag, perm)
	if err != nil {
		return nil, err
	}
	finfo, serr := f.Stat()
	linfo, lerr := os.Lstat(path)
	if serr != nil || lerr != nil || linfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(linfo, finfo) {
		_ = f.Close()
		return nil, &os.PathError{Op: "open", Path: path, Err: errSymlinkNotAllowed}
	}
	return f, nil
}

func isSymlinkError(err error) bool {
	return errors.Is(err, errSymlinkNotAllowed) || errors.Is(err, windows.ERROR_CANT_RESOLVE_FILENAME)
}

func isNotDirError(err error) bool {
	return errors.Is(err, windows.ERROR_DIRECTORY)
}

func currentUserSID() (*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("query current process token user: %w", err)
	}
	if tu == nil || tu.User.Sid == nil {
		return nil, errors.New("current process token user SID is nil")
	}
	return tu.User.Sid.Copy()
}

// buildPrivateWindowsDACL constructs a restricted DACL granting access ONLY to the current user
// and Local SYSTEM (no Everyone, Users, or Authenticated Users ACEs).
func buildPrivateWindowsDACL(isDir bool) (*windows.ACL, error) {
	userSID, err := currentUserSID()
	if err != nil {
		return nil, err
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, fmt.Errorf("create SYSTEM SID: %w", err)
	}

	var pinner runtime.Pinner
	pinner.Pin(userSID)
	pinner.Pin(systemSID)
	defer pinner.Unpin()

	inheritance := uint32(windows.NO_INHERITANCE)
	if isDir {
		inheritance = uint32(windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	}

	entries := []windows.EXPLICIT_ACCESS{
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
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       inheritance,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(systemSID),
			},
		},
	}
	dacl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return nil, fmt.Errorf("build private DACL: %w", err)
	}
	return dacl, nil
}

func chmodDir0700(path string) error {
	dacl, err := buildPrivateWindowsDACL(true)
	if err != nil {
		return err
	}
	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("set private DACL on directory %s: %w", path, err)
	}
	return nil
}

func chmodFile0600(f *os.File) error {
	dacl, err := buildPrivateWindowsDACL(false)
	if err != nil {
		return err
	}
	if err := windows.SetSecurityInfo(
		windows.Handle(f.Fd()),
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("set private DACL on file %s: %w", f.Name(), err)
	}
	return nil
}

// ApplyPrivateFileACL enforces a restricted protected DACL (current user + SYSTEM only) on f.
func ApplyPrivateFileACL(f *os.File) error {
	return chmodFile0600(f)
}

func isForbiddenWindowsACEPrincipal(sid *windows.SID) bool {
	if sid == nil || !sid.IsValid() {
		return true
	}
	if sid.IsWellKnown(windows.WinWorldSid) ||
		sid.IsWellKnown(windows.WinAnonymousSid) ||
		sid.IsWellKnown(windows.WinBuiltinUsersSid) ||
		sid.IsWellKnown(windows.WinBuiltinGuestsSid) ||
		sid.IsWellKnown(windows.WinAuthenticatedUserSid) {
		return true
	}
	return isForbiddenWindowsBroadSID(sid.String())
}

// verifyWindowsOwnerAndDACL verifies path is owned by the current process user AND has a non-null
// DACL containing no ALLOW ACE granting forbidden access to Everyone (S-1-1-0), Users (S-1-5-32-545),
// or Authenticated Users (S-1-5-11). Fails closed on any security query or ACL inspection error.
func verifyWindowsOwnerAndDACL(path, label string, strictPrivate bool) error {
	sd, err := windows.GetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil || sd == nil {
		return fmt.Errorf("%w: query security descriptor for %s %s: %v", ErrInvalidPath, label, path, err)
	}

	ownerSID, _, err := sd.Owner()
	if err != nil || ownerSID == nil {
		return fmt.Errorf("%w: query owner SID for %s %s: %v", ErrInvalidPath, label, path, err)
	}
	curSID, err := currentUserSID()
	if err != nil {
		return fmt.Errorf("%w: query current user SID while validating %s %s: %v", ErrInvalidPath, label, path, err)
	}
	if !ownerSID.Equals(curSID) {
		return fmt.Errorf("%w: %s %s is owned by %s (expected current user %s)", ErrInvalidPath, label, path, ownerSID.String(), curSID.String())
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("%w: query DACL for %s %s: %v", ErrInvalidPath, label, path, err)
	}
	if dacl == nil {
		// In Win32, a NULL DACL grants unrestricted access to Everyone.
		return fmt.Errorf("%w: %s %s has a NULL (world-accessible) DACL", ErrInvalidPath, label, path)
	}

	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
			return fmt.Errorf("%w: inspect ACE %d of %s %s: %v", ErrInvalidPath, i, label, path, err)
		}
		if isUnsupportedWindowsAllowACEType(ace.Header.AceType) {
			return fmt.Errorf("%w: %s %s contains unverifiable allow ACE type %d", ErrInvalidPath, label, path, ace.Header.AceType)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if isForbiddenWindowsACEPrincipal(sid) && isForbiddenWindowsAccessMask(uint32(ace.Mask), strictPrivate) {
			return fmt.Errorf("%w: %s %s grants unsafe access (mask=0x%x) to %s", ErrInvalidPath, label, path, uint32(ace.Mask), sid.String())
		}
	}
	return nil
}

func checkDirOwnerAndMode(dir string, info os.FileInfo, strictPrivate bool) error {
	_ = info
	return verifyWindowsOwnerAndDACL(dir, "directory", strictPrivate)
}

func checkFileOwnerAndMode(path, label string, info os.FileInfo) error {
	_ = info
	return verifyWindowsOwnerAndDACL(path, label, true)
}

func tightenSidecarMode0600(path string) {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return
	}
	// Only tighten sidecars owned by the current user; never open/close an active SQLite file handle.
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return
	}
	ownerSID, _, err := sd.Owner()
	if err != nil || ownerSID == nil {
		return
	}
	curSID, err := currentUserSID()
	if err != nil || !ownerSID.Equals(curSID) {
		return
	}
	dacl, err := buildPrivateWindowsDACL(false)
	if err != nil {
		return
	}
	_ = windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
}

func canonicalizeExistingPath(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	return filepath.Clean(resolved), nil
}

func isPathCaseInsensitive(path string) bool {
	_ = path
	return true
}

func workspaceIdentityKey(normPath string) (string, bool) {
	ptr, err := windows.UTF16PtrFromString(normPath)
	if err != nil {
		return "", false
	}
	h, err := windows.CreateFile(
		ptr,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)

	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &fi); err != nil {
		return "", false
	}
	return fmt.Sprintf("win-volidx:%x:%x:%x", fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow), true
}

func sameFileIdentity(a, b os.FileInfo) bool {
	return os.SameFile(a, b)
}

func statChangedPlatform(a, b os.FileInfo) bool {
	if !os.SameFile(a, b) {
		return true
	}
	sa, oka := a.Sys().(*syscall.Win32FileAttributeData)
	sb, okb := b.Sys().(*syscall.Win32FileAttributeData)
	if oka && okb {
		if sa.CreationTime != sb.CreationTime ||
			sa.LastWriteTime != sb.LastWriteTime ||
			sa.FileSizeHigh != sb.FileSizeHigh ||
			sa.FileSizeLow != sb.FileSizeLow ||
			sa.FileAttributes != sb.FileAttributes {
			return true
		}
	}
	return false
}
