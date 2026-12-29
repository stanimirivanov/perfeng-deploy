// Package preflight owns the installer read-only retained-session operation.
package preflight

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

var ErrSession = errors.New("Operations: select your existing private session directory with mode 0700")
var ErrAcquisition = errors.New("Operations: restore the original private acquisition directory")

// OpenSession pins the operator's private directory before reading any records.
// The caller owns the returned root and must close it.
func OpenSession(path string) (*os.Root, error) {
	// CLI grammar rejects parent components before normalization.
	path = filepath.Clean(path)
	before, err := os.Lstat(path)
	if err != nil || !privateDirectory(before) {
		return nil, ErrSession
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, ErrSession
	}
	after, err := root.Stat(".")
	if err != nil || !privateDirectory(after) || !os.SameFile(before, after) {
		root.Close()
		return nil, ErrSession
	}
	info, err := root.Lstat("anonymous")
	if (err == nil && info.Mode()&os.ModeSymlink != 0) || (err != nil && !errors.Is(err, fs.ErrNotExist)) {
		root.Close()
		return nil, ErrAcquisition
	}
	return root, nil
}

func privateDirectory(info fs.FileInfo) bool {
	return info.IsDir() && info.Mode().Perm() == 0700 && info.Sys().(*syscall.Stat_t).Uid == uint32(os.Getuid())
}
