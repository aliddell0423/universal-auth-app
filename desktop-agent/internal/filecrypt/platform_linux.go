//go:build linux

package filecrypt

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

const openReadFlag = os.O_RDONLY | syscall.O_NONBLOCK

func renameNoReplace(src, dst string) error {
	err := unix.Renameat2(unix.AT_FDCWD, src, unix.AT_FDCWD, dst, unix.RENAME_NOREPLACE)
	if err == nil {
		return nil
	}
	if errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EOPNOTSUPP) {
		return errNoReplaceRenameUnsupported
	}
	return &os.LinkError{Op: "rename", Old: src, New: dst, Err: err}
}

func renameReplace(src, dst string) error {
	return os.Rename(src, dst)
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	d.Sync()
	d.Close()
}
