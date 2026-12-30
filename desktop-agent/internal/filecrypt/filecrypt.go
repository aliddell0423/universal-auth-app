package filecrypt

import (
	"archive/tar"
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"unicode"
	"unicode/utf8"
)

const (
	KeySize          = 32
	MaxKeyIDLength   = 256
	MaxEntries       = 100000
	MaxExpandedBytes = int64(64) << 30
	MaxPathLength    = 4096
	MaxPathDepth     = 128
	MaxNameLength    = 255
	ChunkSize        = 64 << 10
)

var (
	ErrInvalidKey                 = errors.New("filecrypt: key must be 32 bytes")
	ErrInvalidKeyID               = errors.New("filecrypt: invalid key id")
	ErrInvalidFormat              = errors.New("filecrypt: invalid archive format")
	ErrAuthentication             = errors.New("filecrypt: archive authentication failed")
	ErrDestinationExists          = errors.New("filecrypt: destination already exists")
	ErrDestinationInsideSource    = errors.New("filecrypt: destination is inside source")
	ErrUnsupportedFileType        = errors.New("filecrypt: unsupported file type")
	ErrUnsafePath                 = errors.New("filecrypt: unsafe archive path")
	ErrLimitExceeded              = errors.New("filecrypt: archive limit exceeded")
	ErrSourceChanged              = errors.New("filecrypt: source changed during encryption")
	errNoReplaceRenameUnsupported = errors.New("filecrypt: no-replace rename unsupported")
)

const (
	formatVersion   = 1
	saltSize        = 32
	fixedHeaderSize = 12
	kdfInfo         = "universal-auth-app filecrypt v1\x00"
)

var magic = [8]byte{'U', 'A', 'F', 'C', 'R', 'Y', 'P', 'T'}

type limits struct {
	maxEntries    int
	maxBytes      int64
	maxPathLength int
	maxDepth      int
}

var defaultLimits = limits{
	maxEntries:    MaxEntries,
	maxBytes:      MaxExpandedBytes,
	maxPathLength: MaxPathLength,
	maxDepth:      MaxPathDepth,
}

func Encrypt(ctx context.Context, source, destination, keyID string, key []byte) error {
	return encrypt(ctx, source, destination, keyID, key, defaultLimits, false)
}

// EncryptReplace writes a new archive over an existing destination file.
// Save-back of a mounted folder uses this so the opened archive is replaced.
func EncryptReplace(ctx context.Context, source, destination, keyID string, key []byte) error {
	return encrypt(ctx, source, destination, keyID, key, defaultLimits, true)
}

func Decrypt(ctx context.Context, source, destination string, key []byte) error {
	return decrypt(ctx, source, destination, key, defaultLimits)
}

func ReadKeyID(source string) (string, error) {
	f, err := openRegularFile(source)
	if err != nil {
		return "", err
	}
	defer f.Close()
	_, keyID, _, err := readHeader(bufio.NewReader(f))
	return keyID, err
}

func validateKeyID(keyID string) error {
	if len(keyID) == 0 || len(keyID) > MaxKeyIDLength || !utf8.ValidString(keyID) {
		return ErrInvalidKeyID
	}
	for _, r := range keyID {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return ErrInvalidKeyID
		}
	}
	return nil
}

func buildHeader(keyID string, salt []byte) []byte {
	h := make([]byte, 0, fixedHeaderSize+len(keyID)+len(salt))
	h = append(h, magic[:]...)
	h = append(h, formatVersion, 0)
	h = binary.BigEndian.AppendUint16(h, uint16(len(keyID)))
	h = append(h, keyID...)
	h = append(h, salt...)
	return h
}

func readHeader(r io.Reader) ([]byte, string, []byte, error) {
	fixed := make([]byte, fixedHeaderSize)
	if _, err := io.ReadFull(r, fixed); err != nil {
		return nil, "", nil, fmt.Errorf("%w: short header", ErrInvalidFormat)
	}
	if [8]byte(fixed[:8]) != magic {
		return nil, "", nil, fmt.Errorf("%w: bad magic", ErrInvalidFormat)
	}
	if fixed[8] != formatVersion {
		return nil, "", nil, fmt.Errorf("%w: unsupported version %d", ErrInvalidFormat, fixed[8])
	}
	if fixed[9] != 0 {
		return nil, "", nil, fmt.Errorf("%w: unsupported flags", ErrInvalidFormat)
	}
	n := int(binary.BigEndian.Uint16(fixed[10:12]))
	if n == 0 || n > MaxKeyIDLength {
		return nil, "", nil, fmt.Errorf("%w: key id length", ErrInvalidFormat)
	}
	rest := make([]byte, n+saltSize)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, "", nil, fmt.Errorf("%w: short header", ErrInvalidFormat)
	}
	keyID := string(rest[:n])
	if err := validateKeyID(keyID); err != nil {
		return nil, "", nil, fmt.Errorf("%w: %w", ErrInvalidFormat, err)
	}
	header := append(fixed, rest...)
	return header, keyID, rest[n:], nil
}

func newAEAD(key, salt, header []byte) (cipher.AEAD, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKey
	}
	sub, err := hkdf.Key(sha256.New, key, salt, kdfInfo+string(header), KeySize)
	if err != nil {
		return nil, err
	}
	defer clear(sub)
	block, err := aes.NewCipher(sub)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func absPath(p string) (string, error) {
	if p == "" {
		return "", fmt.Errorf("filecrypt: empty path")
	}
	return filepath.Abs(p)
}

func ensureAbsent(p string) error {
	_, err := os.Lstat(p)
	if err == nil {
		return fmt.Errorf("%w: %s", ErrDestinationExists, p)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func ensureParentDir(p string) (string, error) {
	parent := filepath.Dir(p)
	info, err := os.Stat(parent)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("filecrypt: destination parent is not a directory: %s", parent)
	}
	return parent, nil
}

func isWithin(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !hasDotDotPrefix(rel)
}

func hasDotDotPrefix(rel string) bool {
	return len(rel) >= 3 && rel[:2] == ".." && os.IsPathSeparator(rel[2])
}

func checkNotInside(srcAbs, dstAbs, dstParent string) error {
	if isWithin(srcAbs, dstAbs) {
		return ErrDestinationInsideSource
	}
	realSrc, err := filepath.EvalSymlinks(srcAbs)
	if err != nil {
		return err
	}
	realParent, err := filepath.EvalSymlinks(dstParent)
	if err != nil {
		return err
	}
	if isWithin(realSrc, filepath.Join(realParent, filepath.Base(dstAbs))) {
		return ErrDestinationInsideSource
	}
	return nil
}

func openRegularFile(p string) (*os.File, error) {
	li, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !li.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedFileType, p)
	}
	f, err := os.OpenFile(p, openReadFlag, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !os.SameFile(li, fi) {
		f.Close()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %s", ErrSourceChanged, p)
	}
	return f, nil
}

func encrypt(ctx context.Context, source, destination, keyID string, key []byte, lim limits, replace bool) (retErr error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(key) != KeySize {
		return ErrInvalidKey
	}
	if err := validateKeyID(keyID); err != nil {
		return err
	}
	srcAbs, err := absPath(source)
	if err != nil {
		return err
	}
	dstAbs, err := absPath(destination)
	if err != nil {
		return err
	}
	info, err := os.Lstat(srcAbs)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() && !info.IsDir() {
		return fmt.Errorf("%w: %s", ErrUnsupportedFileType, srcAbs)
	}
	if err := validateComponent(filepath.Base(srcAbs)); err != nil {
		return err
	}
	if replace {
		infoDst, err := os.Lstat(dstAbs)
		if err != nil {
			return err
		}
		if !infoDst.Mode().IsRegular() {
			return fmt.Errorf("%w: %s", ErrUnsupportedFileType, dstAbs)
		}
	} else if err := ensureAbsent(dstAbs); err != nil {
		return err
	}
	dstParent, err := ensureParentDir(dstAbs)
	if err != nil {
		return err
	}
	if err := checkNotInside(srcAbs, dstAbs, dstParent); err != nil {
		return err
	}

	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	header := buildHeader(keyID, salt)
	aead, err := newAEAD(key, salt, header)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dstParent, ".filecrypt-*.partial")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	closed := false
	published := false
	defer func() {
		if !closed {
			tmp.Close()
		}
		if !published {
			os.Remove(tmpName)
		}
	}()

	bw := bufio.NewWriterSize(tmp, 4*ChunkSize)
	if _, err := bw.Write(header); err != nil {
		return err
	}
	ew := newEncWriter(ctx, bw, aead, header)
	tw := tar.NewWriter(ew)
	if err := writeArchive(ctx, tw, srcAbs, info, lim); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := ew.Close(); err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	closed = true
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if replace {
		if err := renameReplace(tmpName, dstAbs); err != nil {
			return err
		}
	} else if err := publishNoReplace(tmpName, dstAbs, false); err != nil {
		return err
	}
	published = true
	syncDir(dstParent)
	return nil
}

func decrypt(ctx context.Context, source, destination string, key []byte, lim limits) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(key) != KeySize {
		return ErrInvalidKey
	}
	srcAbs, err := absPath(source)
	if err != nil {
		return err
	}
	dstAbs, err := absPath(destination)
	if err != nil {
		return err
	}
	if err := ensureAbsent(dstAbs); err != nil {
		return err
	}
	dstParent, err := ensureParentDir(dstAbs)
	if err != nil {
		return err
	}
	in, err := openRegularFile(srcAbs)
	if err != nil {
		return err
	}
	defer in.Close()
	br := bufio.NewReaderSize(in, 4*ChunkSize)
	header, _, salt, err := readHeader(br)
	if err != nil {
		return err
	}
	aead, err := newAEAD(key, salt, header)
	if err != nil {
		return err
	}

	stage, err := os.MkdirTemp(dstParent, ".filecrypt-*.staging")
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			os.RemoveAll(stage)
		}
	}()
	payload := filepath.Join(stage, "payload")
	if err := os.Mkdir(payload, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(payload)
	if err != nil {
		return err
	}
	rootClosed := false
	defer func() {
		if !rootClosed {
			root.Close()
		}
	}()

	dr := newDecReader(ctx, br, aead, header)
	if err := extractArchive(ctx, tar.NewReader(dr), root, lim); err != nil {
		if dr.err != nil {
			return dr.err
		}
		return err
	}
	if err := drainTrailer(dr); err != nil {
		return err
	}
	rootClosed = true
	if err := root.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := publishNoReplace(payload, dstAbs, true); err != nil {
		return err
	}
	published = true
	removeStaging(stage, payload)
	syncDir(dstParent)
	return nil
}

func drainTrailer(dr *decReader) error {
	buf := make([]byte, 4096)
	total := 0
	for {
		n, err := dr.Read(buf)
		for _, b := range buf[:n] {
			if b != 0 {
				return fmt.Errorf("%w: data after archive end", ErrInvalidFormat)
			}
		}
		total += n
		if total > ChunkSize {
			return fmt.Errorf("%w: oversized archive trailer", ErrInvalidFormat)
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
