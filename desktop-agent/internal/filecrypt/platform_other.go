//go:build !linux && !windows

package filecrypt

import "os"

const openReadFlag = os.O_RDONLY

func renameNoReplace(string, string) error {
	return errNoReplaceRenameUnsupported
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
