package filecrypt

import (
	"archive/tar"
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
)

// HashFile returns the lowercase SHA-256 hex digest of the encrypted archive file.
func HashFile(path string) (string, error) {
	f, err := openRegularFile(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// InspectRoot decrypts enough of the archive to report the top-level name and
// whether that entry is a directory.
func InspectRoot(ctx context.Context, source string, key []byte) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	if len(key) != KeySize {
		return "", false, ErrInvalidKey
	}
	in, err := openRegularFile(source)
	if err != nil {
		return "", false, err
	}
	defer in.Close()
	br := bufio.NewReaderSize(in, 4*ChunkSize)
	header, _, salt, err := readHeader(br)
	if err != nil {
		return "", false, err
	}
	aead, err := newAEAD(key, salt, header)
	if err != nil {
		return "", false, err
	}
	dr := newDecReader(ctx, br, aead, header)
	tr := tar.NewReader(dr)
	hdr, err := tr.Next()
	if err != nil {
		if dr.err != nil {
			return "", false, dr.err
		}
		return "", false, fmt.Errorf("%w: %w", ErrInvalidFormat, err)
	}
	name, isDir, err := checkHeader(hdr)
	if err != nil {
		return "", false, err
	}
	return name, isDir, nil
}

// RootDir returns the extracted top-level directory inside a decrypt destination.
func RootDir(destination, rootName string) string {
	return destination + string(os.PathSeparator) + rootName
}
