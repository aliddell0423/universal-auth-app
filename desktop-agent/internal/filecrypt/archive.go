package filecrypt

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func archiveTime(t time.Time) time.Time {
	if t.Before(time.Unix(0, 0)) {
		return time.Unix(0, 0).UTC()
	}
	return t.UTC().Truncate(time.Second)
}

func fileMode(m fs.FileMode) int64 {
	if m&0o100 != 0 {
		return 0o755
	}
	return 0o644
}

func writeArchive(ctx context.Context, tw *tar.Writer, srcAbs string, info fs.FileInfo, lim limits) error {
	set := newPathSet(lim)
	rootName := filepath.Base(srcAbs)
	if info.Mode().IsRegular() {
		f, err := openRegularFile(srcAbs)
		if err != nil {
			return err
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		if !os.SameFile(info, fi) {
			return fmt.Errorf("%w: %s", ErrSourceChanged, srcAbs)
		}
		return writeFileEntry(tw, set, rootName, f, fi)
	}
	root, err := os.OpenRoot(srcAbs)
	if err != nil {
		return err
	}
	defer root.Close()
	return writeDirEntry(ctx, tw, set, root, ".", rootName, info)
}

func writeFileEntry(tw *tar.Writer, set *pathSet, name string, f *os.File, fi fs.FileInfo) error {
	size := fi.Size()
	if err := set.add(name, false, size); err != nil {
		return err
	}
	hdr := &tar.Header{
		Typeflag: tar.TypeReg,
		Name:     name,
		Size:     size,
		Mode:     fileMode(fi.Mode()),
		ModTime:  archiveTime(fi.ModTime()),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	n, err := io.CopyN(tw, f, size)
	if err != nil {
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%w: %s shrank (%d of %d bytes)", ErrSourceChanged, name, n, size)
		}
		return err
	}
	var extra [1]byte
	if m, _ := f.Read(extra[:]); m > 0 {
		return fmt.Errorf("%w: %s grew", ErrSourceChanged, name)
	}
	return nil
}

func writeDirEntry(ctx context.Context, tw *tar.Writer, set *pathSet, root *os.Root, rel, name string, expected fs.FileInfo) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d, err := root.Open(rel)
	if err != nil {
		return err
	}
	di, err := d.Stat()
	if err != nil {
		d.Close()
		return err
	}
	if !di.IsDir() || !os.SameFile(di, expected) {
		d.Close()
		return fmt.Errorf("%w: %s", ErrSourceChanged, name)
	}
	entries, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return err
	}
	if err := set.add(name, true, 0); err != nil {
		return err
	}
	hdr := &tar.Header{
		Typeflag: tar.TypeDir,
		Name:     name + "/",
		Mode:     0o755,
		ModTime:  archiveTime(di.ModTime()),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		childName := name + "/" + e.Name()
		if err := validateComponent(e.Name()); err != nil {
			return fmt.Errorf("%w (in %q)", err, childName)
		}
		childRel := filepath.Join(rel, e.Name())
		li, err := root.Lstat(childRel)
		if err != nil {
			return err
		}
		switch {
		case li.IsDir():
			if err := writeDirEntry(ctx, tw, set, root, childRel, childName, li); err != nil {
				return err
			}
		case li.Mode().IsRegular():
			if err := writeRootFile(tw, set, root, childRel, childName, li); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: %s (%s)", ErrUnsupportedFileType, childName, li.Mode().Type())
		}
	}
	return nil
}

func writeRootFile(tw *tar.Writer, set *pathSet, root *os.Root, rel, name string, li fs.FileInfo) error {
	f, err := root.OpenFile(rel, openReadFlag, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(fi, li) {
		return fmt.Errorf("%w: %s", ErrSourceChanged, name)
	}
	return writeFileEntry(tw, set, name, f, fi)
}

type dirTime struct {
	name string
	mod  time.Time
}

func checkHeader(hdr *tar.Header) (string, bool, error) {
	if hdr.Linkname != "" {
		return "", false, unsafePath(hdr.Name, "link entries are not allowed")
	}
	for k := range hdr.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return "", false, unsafePath(hdr.Name, "sparse entries are not allowed")
		}
	}
	switch hdr.Typeflag {
	case tar.TypeReg:
		if strings.HasSuffix(hdr.Name, "/") {
			return "", false, unsafePath(hdr.Name, "file entry with trailing slash")
		}
		return hdr.Name, false, nil
	case tar.TypeDir:
		name := strings.TrimSuffix(hdr.Name, "/")
		return name, true, nil
	case tar.TypeSymlink, tar.TypeLink:
		return "", false, unsafePath(hdr.Name, "link entries are not allowed")
	default:
		return "", false, fmt.Errorf("%w: %q has type %q", ErrUnsupportedFileType, hdr.Name, hdr.Typeflag)
	}
}

func extractArchive(ctx context.Context, tr *tar.Reader, root *os.Root, lim limits) error {
	set := newPathSet(lim)
	var dirs []dirTime
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidFormat, err)
		}
		name, isDir, err := checkHeader(hdr)
		if err != nil {
			return err
		}
		size := hdr.Size
		if isDir {
			size = 0
			if hdr.Size != 0 {
				return fmt.Errorf("%w: directory %q has data", ErrInvalidFormat, name)
			}
		}
		if err := set.add(name, isDir, size); err != nil {
			return err
		}
		local := filepath.FromSlash(name)
		if isDir {
			if err := root.Mkdir(local, 0o700); err != nil {
				return err
			}
			dirs = append(dirs, dirTime{local, hdr.ModTime})
			continue
		}
		if err := extractFile(tr, root, local, hdr); err != nil {
			return err
		}
	}
	if set.entries == 0 {
		return fmt.Errorf("%w: empty archive", ErrInvalidFormat)
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if !dirs[i].mod.IsZero() {
			root.Chtimes(dirs[i].name, dirs[i].mod, dirs[i].mod)
		}
	}
	return nil
}

func extractFile(tr *tar.Reader, root *os.Root, local string, hdr *tar.Header) error {
	perm := fs.FileMode(0o600)
	if hdr.Mode&0o100 != 0 {
		perm = 0o700
	}
	f, err := root.OpenFile(local, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	n, err := io.CopyN(f, tr, hdr.Size)
	if err == nil && n != hdr.Size {
		err = fmt.Errorf("%w: short file %q", ErrInvalidFormat, path.Clean(hdr.Name))
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("%w: %w", ErrInvalidFormat, err)
		}
		return err
	}
	if !hdr.ModTime.IsZero() {
		root.Chtimes(local, hdr.ModTime, hdr.ModTime)
	}
	return nil
}
