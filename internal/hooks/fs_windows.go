//go:build windows

package hooks

import (
	"os"

	"agy-persistent/internal/store"
)

func openExclusivePrivateFile(path string) (*os.File, error) {
	return store.OpenPrivateFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY)
}
