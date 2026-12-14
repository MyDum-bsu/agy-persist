//go:build windows

package store

import (
	"crypto/rand"
	"encoding/hex"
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

type winTokenOwner struct {
	Owner *windows.SID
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

// currentTokenOwnerSID queries TokenOwner on the current process access token. Under elevated
// Windows Administrator tokens, Windows assigns TokenOwner (typically BUILTIN\Administrators,
// S-1-5-32-544) to newly created directories and SQLite WAL/SHM sidecars; under non-elevated
// user tokens, TokenOwner equals TokenUser.
func currentTokenOwnerSID() (*windows.SID, error) {
	tok := windows.GetCurrentProcessToken()
	var needed uint32
	err := windows.GetTokenInformation(tok, windows.TokenOwner, nil, 0, &needed)
	if err != nil && err != windows.ERROR_INSUFFICIENT_BUFFER {
		return nil, fmt.Errorf("query current process token owner size: %w", err)
	}
	if needed < uint32(unsafe.Sizeof(winTokenOwner{})) {
		return nil, fmt.Errorf("current process token owner buffer size %d too small", needed)
	}
	buf := make([]byte, needed)
	if err := windows.GetTokenInformation(tok, windows.TokenOwner, &buf[0], needed, &needed); err != nil {
		return nil, fmt.Errorf("query current process token owner: %w", err)
	}
	to := (*winTokenOwner)(unsafe.Pointer(&buf[0]))
	if to == nil || to.Owner == nil || !to.Owner.IsValid() {
		return nil, errors.New("current process token owner SID is nil or invalid")
	}
	return to.Owner.Copy()
}

func isAcceptedWindowsOwner(ownerSID, curSID, tokOwnerSID *windows.SID) bool {
	if ownerSID == nil || curSID == nil {
		return false
	}
	if ownerSID.Equals(curSID) {
		return true
	}
	if tokOwnerSID != nil && ownerSID.Equals(tokOwnerSID) {
		return true
	}
	tokOwnerStr := ""
	if tokOwnerSID != nil {
		tokOwnerStr = tokOwnerSID.String()
	}
	return isAcceptedWindowsOwnerSID(ownerSID.String(), curSID.String(), tokOwnerStr)
}

// buildPrivateWindowsDACL constructs a restricted DACL granting GENERIC_ALL ONLY to the current
// process user SID and Local SYSTEM (S-1-5-18).
func buildPrivateWindowsDACL(isDir bool) (*windows.ACL, *windows.SID, error) {
	userSID, err := currentUserSID()
	if err != nil {
		return nil, nil, err
	}
	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, nil, fmt.Errorf("create SYSTEM SID: %w", err)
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
		return nil, nil, fmt.Errorf("build private DACL: %w", err)
	}
	return dacl, userSID, nil
}

// withPrivateWindowsSecurityAttributes constructs a creation-time SECURITY_ATTRIBUTES containing
// a protected DACL (SE_DACL_PROTECTED) granting GENERIC_ALL ONLY to the current user and Local
// SYSTEM (blocking all inherited ACEs from parent directories) and owner set to the current user.
func withPrivateWindowsSecurityAttributes(isDir bool, fn func(sa *windows.SecurityAttributes) error) error {
	dacl, userSID, err := buildPrivateWindowsDACL(isDir)
	if err != nil {
		return err
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return fmt.Errorf("initialize security descriptor: %w", err)
	}

	var pinner runtime.Pinner
	pinner.Pin(dacl)
	pinner.Pin(userSID)
	pinner.Pin(sd)
	defer pinner.Unpin()

	if err := sd.SetOwner(userSID, false); err != nil {
		return fmt.Errorf("set security descriptor owner: %w", err)
	}
	if err := sd.SetDACL(dacl, true, false); err != nil {
		return fmt.Errorf("set security descriptor DACL: %w", err)
	}
	if err := sd.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return fmt.Errorf("set SE_DACL_PROTECTED on security descriptor: %w", err)
	}

	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
		InheritHandle:      0,
	}
	err = fn(sa)
	runtime.KeepAlive(sa)
	return err
}

func mkdirPrivate0700(path string) error {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return &os.PathError{Op: "mkdir", Path: path, Err: err}
	}
	return withPrivateWindowsSecurityAttributes(true, func(sa *windows.SecurityAttributes) error {
		if err := windows.CreateDirectory(ptr, sa); err != nil {
			return &os.PathError{Op: "mkdir", Path: path, Err: err}
		}
		return nil
	})
}

func mkdirTempPrivate(prefix string) (string, error) {
	base := os.TempDir()
	for attempt := 0; attempt < 32; attempt++ {
		var rnd [8]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", fmt.Errorf("generate private temp dir name: %w", err)
		}
		candidate := filepath.Join(base, prefix+hex.EncodeToString(rnd[:]))
		if err := mkdirPrivate0700(candidate); err != nil {
			if os.IsExist(err) {
				continue
			}
			return "", err
		}
		return candidate, nil
	}
	return "", errors.New("failed to allocate unique private temp directory")
}

// openNoFollow opens or creates a regular non-symlink file via windows.CreateFile with
// FILE_FLAG_OPEN_REPARSE_POINT. When creating a file (O_CREATE), it supplies creation-time
// SECURITY_ATTRIBUTES with a protected DACL (SE_DACL_PROTECTED, current user + SYSTEM only) so
// the file is born private before any bytes are written and without requiring post-open WRITE_DAC.
func openNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	_ = perm
	if path == "" {
		return nil, &os.PathError{Op: "open", Path: path, Err: syscall.ENOENT}
	}
	if linfo, lerr := os.Lstat(path); lerr == nil {
		if linfo.Mode()&os.ModeSymlink != 0 {
			return nil, &os.PathError{Op: "open", Path: path, Err: errSymlinkNotAllowed}
		}
	}

	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}

	accessFlags := flag & (os.O_RDONLY | os.O_WRONLY | os.O_RDWR)
	var access uint32
	switch accessFlags {
	case os.O_RDONLY:
		access = windows.GENERIC_READ
	case os.O_WRONLY:
		access = windows.GENERIC_WRITE
	case os.O_RDWR:
		access = windows.GENERIC_READ | windows.GENERIC_WRITE
	}
	if flag&os.O_CREATE != 0 {
		access |= windows.GENERIC_WRITE
	}
	if flag&os.O_APPEND != 0 {
		if flag&os.O_TRUNC == 0 {
			access &^= windows.GENERIC_WRITE
		}
		access |= windows.FILE_APPEND_DATA | windows.FILE_WRITE_ATTRIBUTES | windows.FILE_WRITE_EA | windows.STANDARD_RIGHTS_WRITE | windows.SYNCHRONIZE
	}

	var createmode uint32
	switch {
	case flag&(os.O_CREATE|os.O_EXCL) == (os.O_CREATE | os.O_EXCL):
		createmode = windows.CREATE_NEW
	case flag&(os.O_CREATE|os.O_TRUNC) == (os.O_CREATE | os.O_TRUNC):
		createmode = windows.CREATE_ALWAYS
	case flag&os.O_CREATE != 0:
		createmode = windows.OPEN_ALWAYS
	case flag&os.O_TRUNC != 0:
		createmode = windows.TRUNCATE_EXISTING
	default:
		createmode = windows.OPEN_EXISTING
	}

	sharemode := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
	attrs := uint32(windows.FILE_ATTRIBUTE_NORMAL | windows.FILE_FLAG_OPEN_REPARSE_POINT)
	if flag&os.O_SYNC != 0 {
		attrs |= windows.FILE_FLAG_WRITE_THROUGH
	}

	var h windows.Handle
	create := func(sa *windows.SecurityAttributes) error {
		var cErr error
		h, cErr = windows.CreateFile(ptr, access, sharemode, sa, createmode, attrs, 0)
		return cErr
	}

	if flag&os.O_CREATE != 0 {
		err = withPrivateWindowsSecurityAttributes(false, create)
	} else {
		err = create(nil)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}

	var fi windows.ByHandleFileInformation
	if infoErr := windows.GetFileInformationByHandle(h, &fi); infoErr != nil {
		_ = windows.CloseHandle(h)
		return nil, &os.PathError{Op: "open", Path: path, Err: infoErr}
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return nil, &os.PathError{Op: "open", Path: path, Err: errSymlinkNotAllowed}
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return nil, &os.PathError{Op: "open", Path: path, Err: syscall.EISDIR}
	}

	f := os.NewFile(uintptr(h), path)
	if f == nil {
		_ = windows.CloseHandle(h)
		return nil, &os.PathError{Op: "open", Path: path, Err: errors.New("os.NewFile returned nil")}
	}
	finfo, serr := f.Stat()
	linfo, lerr := os.Lstat(path)
	if serr != nil || lerr != nil || linfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(linfo, finfo) {
		_ = f.Close()
		return nil, &os.PathError{Op: "open", Path: path, Err: errSymlinkNotAllowed}
	}
	return f, nil
}

// OpenPrivateFile opens or creates a private non-symlink file. When O_CREATE is set, it applies
// a creation-time protected DACL (SE_DACL_PROTECTED, current user + SYSTEM only) atomically so
// the file is born private before a single byte is written.
func OpenPrivateFile(path string, flag int) (*os.File, error) {
	return openNoFollow(path, flag, 0o600)
}

func isSymlinkError(err error) bool {
	return errors.Is(err, errSymlinkNotAllowed) || errors.Is(err, windows.ERROR_CANT_RESOLVE_FILENAME)
}

func isNotDirError(err error) bool {
	return errors.Is(err, windows.ERROR_DIRECTORY)
}

func chmodDir0700(path string) error {
	dacl, _, err := buildPrivateWindowsDACL(true)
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

// chmodFile0600 enforces a protected private DACL on f. If f's handle lacks WRITE_DAC (e.g., an
// ordinary Go os.OpenFile handle), it opens a verified-identity WRITE_DAC handle with
// FILE_FLAG_OPEN_REPARSE_POINT so it never fails with ERROR_ACCESS_DENIED or follows symlinks.
func chmodFile0600(f *os.File) error {
	if f == nil {
		return errors.New("nil file handle")
	}
	var origInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &origInfo); err != nil {
		return fmt.Errorf("query file identity for %s: %w", f.Name(), err)
	}
	if origInfo.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return fmt.Errorf("%w: %s must be a regular non-symlink file", ErrInvalidPath, f.Name())
	}

	dacl, _, err := buildPrivateWindowsDACL(false)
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
	); err == nil {
		return nil
	} else if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("set private DACL on file %s: %w", f.Name(), err)
	}

	ptr, err := windows.UTF16PtrFromString(f.Name())
	if err != nil {
		return fmt.Errorf("encode file path %s: %w", f.Name(), err)
	}
	wh, err := windows.CreateFile(
		ptr,
		windows.WRITE_DAC|windows.READ_CONTROL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return fmt.Errorf("open WRITE_DAC handle for %s: %w", f.Name(), err)
	}
	defer windows.CloseHandle(wh)

	var writeInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(wh, &writeInfo); err != nil {
		return fmt.Errorf("verify WRITE_DAC handle identity for %s: %w", f.Name(), err)
	}
	if writeInfo.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 ||
		writeInfo.VolumeSerialNumber != origInfo.VolumeSerialNumber ||
		writeInfo.FileIndexHigh != origInfo.FileIndexHigh ||
		writeInfo.FileIndexLow != origInfo.FileIndexLow {
		return fmt.Errorf("%w: file %s changed before DACL update", ErrInvalidPath, f.Name())
	}
	if err := windows.SetSecurityInfo(
		wh,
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

func isTrustedWindowsACEPrincipal(sid, curUserSID *windows.SID) bool {
	if sid == nil || !sid.IsValid() || curUserSID == nil || !curUserSID.IsValid() {
		return false
	}
	if sid.Equals(curUserSID) ||
		sid.IsWellKnown(windows.WinLocalSystemSid) ||
		sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return true
	}
	return isTrustedWindowsSID(sid.String(), curUserSID.String())
}

// verifyWindowsOwnerAndDACL verifies path is owned by the current process user AND has a non-null
// DACL enforcing a strict trusted-SID allowlist ({currentUserSID, SYSTEM, Built-in Administrators}).
// Under strictPrivate=true, ANY allow ACE granting non-zero access to any other user or group
// principal (including another ordinary account) is rejected. Fails closed on any query or ACE error.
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
	tokOwnerSID, err := currentTokenOwnerSID()
	if err != nil {
		return fmt.Errorf("%w: query current token owner SID while validating %s %s: %v", ErrInvalidPath, label, path, err)
	}
	if !isAcceptedWindowsOwner(ownerSID, curSID, tokOwnerSID) {
		return fmt.Errorf("%w: %s %s is owned by %s (expected current user %s or token owner %s)", ErrInvalidPath, label, path, ownerSID.String(), curSID.String(), tokOwnerSID.String())
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("%w: query DACL for %s %s: %v", ErrInvalidPath, label, path, err)
	}
	if dacl == nil {
		// In Win32, a NULL DACL grants unrestricted access to Everyone.
		return fmt.Errorf("%w: %s %s has a NULL (world-accessible) DACL", ErrInvalidPath, label, path)
	}

	curSIDStr := curSID.String()
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
			return fmt.Errorf("%w: inspect ACE %d of %s %s: %v", ErrInvalidPath, i, label, path, err)
		}
		if isDeniedWindowsACEType(ace.Header.AceType) {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("%w: %s %s contains unverifiable/unsupported DACL ACE type %d", ErrInvalidPath, label, path, ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid == nil || !sid.IsValid() {
			return fmt.Errorf("%w: %s %s contains allow ACE %d with invalid SID", ErrInvalidPath, label, path, i)
		}
		if isTrustedWindowsACEPrincipal(sid, curSID) {
			continue
		}
		entry := windowsACEEntry{
			AceType: ace.Header.AceType,
			Mask:    uint32(ace.Mask),
			SID:     sid.String(),
		}
		if err := evaluateWindowsACE(entry, curSIDStr, strictPrivate); err != nil {
			return fmt.Errorf("%s %s: %w", label, path, err)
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
	if err != nil {
		return
	}
	tokOwnerSID, err := currentTokenOwnerSID()
	if err != nil || !isAcceptedWindowsOwner(ownerSID, curSID, tokOwnerSID) {
		return
	}
	dacl, _, err := buildPrivateWindowsDACL(false)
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
