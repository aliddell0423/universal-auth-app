//go:build !linux && !windows

package filecrypt

import "os"

const openReadFlag = os.O_RDONLY

func renameNoReplace(string, string) error {
	return errNoReplaceRenameUnsupported
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	d.Sync()
	d.Close()
}
