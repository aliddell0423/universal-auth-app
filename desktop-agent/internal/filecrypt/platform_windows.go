//go:build windows

package filecrypt

import (
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

const openReadFlag = os.O_RDONLY

func extendedPath(p string) string {
	if strings.HasPrefix(p, `\\?\`) || len(p) < 240 {
		return p
	}
	if strings.HasPrefix(p, `\\`) {
		return `\\?\UNC\` + p[2:]
	}
	return `\\?\` + p
}

func renameNoReplace(src, dst string) error {
	p0, err := syscall.UTF16PtrFromString(extendedPath(src))
	if err != nil {
		return err
	}
	p1, err := syscall.UTF16PtrFromString(extendedPath(dst))
	if err != nil {
		return err
	}
	if err := syscall.MoveFile(p0, p1); err != nil {
		return &os.LinkError{Op: "rename", Old: src, New: dst, Err: err}
	}
	return nil
}

func renameReplace(src, dst string) error {
	from, err := syscall.UTF16PtrFromString(extendedPath(src))
	if err != nil {
		return err
	}
	to, err := syscall.UTF16PtrFromString(extendedPath(dst))
	if err != nil {
		return err
	}
	if err := windows.MoveFileEx(from, to, windows.MOVEFILE_REPLACE_EXISTING); err != nil {
		return &os.LinkError{Op: "rename", Old: src, New: dst, Err: err}
	}
	return nil
}

func syncDir(string) {}
