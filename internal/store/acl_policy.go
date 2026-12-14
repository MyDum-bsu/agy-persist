package store

import (
	"fmt"
	"strings"
)

// Windows well-known SIDs and ACE/access-mask constants for private state DACL enforcement.
const (
	// Strictly trusted well-known SIDs permitted alongside the current process user SID.
	winSIDLocalSystem   = "S-1-5-18"
	winSIDBuiltinAdmins = "S-1-5-32-544"

	// Win32 ACE types.
	winACEAccessAllowed               uint8 = 0
	winACEAccessDenied                uint8 = 1
	winACEAccessAllowedCompound       uint8 = 4
	winACEAccessAllowedObject         uint8 = 5
	winACEAccessDeniedObject          uint8 = 6
	winACEAccessAllowedCallback       uint8 = 9
	winACEAccessDeniedCallback        uint8 = 10
	winACEAccessAllowedCallbackObject uint8 = 11
	winACEAccessDeniedCallbackObject  uint8 = 12

	// Win32 access mask bits representing write/modify/delete/ACL mutation on files & directories.
	winWriteOrModifyMask uint32 = 0x00000002 | // FILE_WRITE_DATA / FILE_ADD_FILE
		0x00000004 | // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
		0x00000010 | // FILE_WRITE_EA
		0x00000040 | // FILE_DELETE_CHILD
		0x00000100 | // FILE_WRITE_ATTRIBUTES
		0x00010000 | // DELETE
		0x00040000 | // WRITE_DAC
		0x00080000 | // WRITE_OWNER
		0x02000000 | // MAXIMUM_ALLOWED
		0x40000000 | // GENERIC_WRITE
		0x10000000 // GENERIC_ALL
)

// windowsACEEntry is a platform-independent representation of a single DACL ACE for policy
// evaluation and cross-platform unit testing.
type windowsACEEntry struct {
	AceType uint8
	Mask    uint32
	SID     string
}

// isAcceptedWindowsOwnerSID returns true ONLY when ownerSID matches either the current process
// token user SID (TokenUser) or the current process default owner SID (TokenOwner). On elevated
// Windows processes (including Administrators), Windows assigns TokenOwner (S-1-5-32-544) to
// newly created files/directories such as TempDir or SQLite WAL sidecars; for standard
// non-elevated users TokenOwner equals TokenUser, so Administrators-owned files remain rejected.
func isAcceptedWindowsOwnerSID(ownerSIDStr, currentUserSIDStr, tokenOwnerSIDStr string) bool {
	owner := strings.TrimSpace(ownerSIDStr)
	cur := strings.TrimSpace(currentUserSIDStr)
	if owner == "" || cur == "" {
		return false
	}
	if strings.EqualFold(owner, cur) {
		return true
	}
	tokOwner := strings.TrimSpace(tokenOwnerSIDStr)
	return tokOwner != "" && strings.EqualFold(owner, tokOwner)
}

// isTrustedWindowsSID returns true ONLY for the strict allowlist of principals allowed to hold
// access on private Windows state: current process user SID, Local SYSTEM (S-1-5-18), and
// Built-in Administrators (S-1-5-32-544). Any other user or group SID is untrusted.
func isTrustedWindowsSID(sidStr, currentUserSIDStr string) bool {
	sid := strings.TrimSpace(sidStr)
	cur := strings.TrimSpace(currentUserSIDStr)
	if sid == "" || cur == "" {
		return false
	}
	if strings.EqualFold(sid, cur) {
		return true
	}
	switch strings.ToUpper(sid) {
	case winSIDLocalSystem, winSIDBuiltinAdmins:
		return true
	default:
		return false
	}
}

func isDeniedWindowsACEType(aceType uint8) bool {
	switch aceType {
	case winACEAccessDenied, winACEAccessDeniedObject, winACEAccessDeniedCallback, winACEAccessDeniedCallbackObject:
		return true
	default:
		return false
	}
}

func isUnsupportedWindowsAllowACEType(aceType uint8) bool {
	switch aceType {
	case winACEAccessAllowedCompound, winACEAccessAllowedObject, winACEAccessAllowedCallback, winACEAccessAllowedCallbackObject:
		return true
	default:
		return false
	}
}

func isForbiddenWindowsAccessMask(mask uint32, strictPrivate bool) bool {
	if mask == 0 {
		return false
	}
	if strictPrivate {
		return true
	}
	return (mask & winWriteOrModifyMask) != 0
}

// evaluateWindowsACE validates a single DACL ACE against the strict trusted-SID allowlist policy.
// Under strictPrivate=true, ANY allow ACE granting non-zero access to a principal outside
// {currentUserSID, S-1-5-18, S-1-5-32-544} is rejected. Under strictPrivate=false (non-strict
// custom parent directory), untrusted principals may not hold any write/modify/delete/ACL rights.
// Unknown or unverifiable ACE types fail closed.
func evaluateWindowsACE(ace windowsACEEntry, currentUserSIDStr string, strictPrivate bool) error {
	if isDeniedWindowsACEType(ace.AceType) {
		return nil
	}
	if ace.AceType != winACEAccessAllowed {
		return fmt.Errorf("%w: contains unverifiable/unsupported DACL ACE type %d", ErrInvalidPath, ace.AceType)
	}
	if strings.TrimSpace(ace.SID) == "" {
		return fmt.Errorf("%w: contains allow ACE with invalid or empty SID", ErrInvalidPath)
	}
	if isTrustedWindowsSID(ace.SID, currentUserSIDStr) {
		return nil
	}
	if isForbiddenWindowsAccessMask(ace.Mask, strictPrivate) {
		return fmt.Errorf("%w: grants unsafe access (mask=0x%x) to untrusted principal %s", ErrInvalidPath, ace.Mask, ace.SID)
	}
	return nil
}

// evaluateWindowsDACL validates all ACEs in a non-null DACL against the trusted-SID allowlist.
func evaluateWindowsDACL(aces []windowsACEEntry, currentUserSIDStr string, strictPrivate bool) error {
	if strings.TrimSpace(currentUserSIDStr) == "" {
		return fmt.Errorf("%w: current user SID is empty", ErrInvalidPath)
	}
	for i, ace := range aces {
		if err := evaluateWindowsACE(ace, currentUserSIDStr, strictPrivate); err != nil {
			return fmt.Errorf("ACE %d: %w", i, err)
		}
	}
	return nil
}
