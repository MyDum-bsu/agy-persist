package store

// Windows well-known broad principal SIDs that MUST NEVER have access to private state dirs/files.
const (
	winSIDEveryone           = "S-1-1-0"
	winSIDAnonymousLogon     = "S-1-5-7"
	winSIDAuthenticatedUsers = "S-1-5-11"
	winSIDBuiltinUsers       = "S-1-5-32-545"
	winSIDBuiltinGuests      = "S-1-5-32-546"

	// Win32 ACE types that can grant access.
	winACEAccessAllowed               uint8 = 0
	winACEAccessAllowedObject         uint8 = 5
	winACEAccessAllowedCallback       uint8 = 9
	winACEAccessAllowedCallbackObject uint8 = 11

	// Win32 access mask bits representing write/modify/delete/ACL mutation on files & directories.
	winWriteOrModifyMask uint32 = 0x00000002 | // FILE_WRITE_DATA / FILE_ADD_FILE
		0x00000004 | // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
		0x00000010 | // FILE_WRITE_EA
		0x00000040 | // FILE_DELETE_CHILD
		0x00000100 | // FILE_WRITE_ATTRIBUTES
		0x00010000 | // DELETE
		0x00040000 | // WRITE_DAC
		0x00080000 | // WRITE_OWNER
		0x40000000 | // GENERIC_WRITE
		0x10000000 // GENERIC_ALL
)

func isForbiddenWindowsBroadSID(sidStr string) bool {
	switch sidStr {
	case winSIDEveryone, winSIDAnonymousLogon, winSIDAuthenticatedUsers, winSIDBuiltinUsers, winSIDBuiltinGuests:
		return true
	default:
		return false
	}
}

func isUnsupportedWindowsAllowACEType(aceType uint8) bool {
	switch aceType {
	case winACEAccessAllowedObject, winACEAccessAllowedCallback, winACEAccessAllowedCallbackObject:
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
