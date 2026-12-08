package filecrypt

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

func existsErr(err error, dst string) error {
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%w: %s", ErrDestinationExists, dst)
	}
	return err
}

func publishNoReplace(src, dst string, isDir bool) error {
	err := renameNoReplace(src, dst)
	if err == nil {
		return nil
	}
	if !errors.Is(err, errNoReplaceRenameUnsupported) {
		return existsErr(err, dst)
	}
	if !isDir {
		if err := os.Link(src, dst); err != nil {
			return existsErr(err, dst)
		}
		os.Remove(src)
		return nil
	}
	return publishDirFallback(src, dst)
}

func publishDirFallback(src, dst string) error {
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	if err := os.Mkdir(dst, 0o700); err != nil {
		return existsErr(err, dst)
	}
	var moved []string
	for _, e := range entries {
		from := filepath.Join(src, e.Name())
		to := filepath.Join(dst, e.Name())
		if _, err := os.Lstat(to); err == nil {
			err = fmt.Errorf("%w: %s", ErrDestinationExists, to)
			rollbackDir(src, dst, moved)
			return err
		}
		if err := os.Rename(from, to); err != nil {
			rollbackDir(src, dst, moved)
			return err
		}
		moved = append(moved, e.Name())
	}
	return nil
}

func removeStaging(stage, payload string) {
	os.Remove(payload)
	os.Remove(stage)
}

func rollbackDir(src, dst string, moved []string) {
	for _, name := range moved {
		os.Rename(filepath.Join(dst, name), filepath.Join(src, name))
	}
	os.Remove(dst)
}
