package filecrypt

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newKey(t *testing.T) []byte {
	t.Helper()
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func mustWrite(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func assertEntries(t *testing.T, dir string, want ...string) {
	t.Helper()
	sort.Strings(want)
	got := listDir(t, dir)
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("entries in %s = %q, want %q", dir, got, want)
	}
}

func snapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			out[rel] = "<dir>"
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out[rel] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func sameSnapshot(t *testing.T, a, b map[string]string) {
	t.Helper()
	if len(a) != len(b) {
		t.Fatalf("snapshot sizes differ: %d vs %d", len(a), len(b))
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			t.Fatalf("snapshot mismatch at %q", k)
		}
	}
}

func buildTree(t *testing.T, dir string) {
	t.Helper()
	mustWrite(t, filepath.Join(dir, "a.txt"), []byte("alpha"))
	mustWrite(t, filepath.Join(dir, "empty.bin"), nil)
	mustWrite(t, filepath.Join(dir, "sub", "big.bin"), randomBytes(t, 3*ChunkSize+12345))
	mustWrite(t, filepath.Join(dir, "sub", "deeper", "c.txt"), []byte("gamma"))
	mustWrite(t, filepath.Join(dir, "unicodé ñame.txt"), []byte("unicode"))
	if err := os.MkdirAll(filepath.Join(dir, "emptydir", "nested-empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub", "empty2"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestRoundTripFile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := newKey(t)
	src := filepath.Join(dir, "secret.pdf")
	content := randomBytes(t, 2*ChunkSize+7)
	mustWrite(t, src, content)
	enc := filepath.Join(dir, "secret.uaenc")
	if err := Encrypt(ctx, src, enc, "cred-123", key); err != nil {
		t.Fatal(err)
	}
	id, err := ReadKeyID(enc)
	if err != nil || id != "cred-123" {
		t.Fatalf("ReadKeyID = %q, %v", id, err)
	}
	out := filepath.Join(dir, "restored")
	if err := Decrypt(ctx, enc, out, key); err != nil {
		t.Fatal(err)
	}
	assertEntries(t, out, "secret.pdf")
	got, err := os.ReadFile(filepath.Join(out, "secret.pdf"))
	if err != nil || !bytes.Equal(got, content) {
		t.Fatalf("restored content mismatch: %v", err)
	}
	orig, err := os.ReadFile(src)
	if err != nil || !bytes.Equal(orig, content) {
		t.Fatal("source modified")
	}
	assertEntries(t, dir, "restored", "secret.pdf", "secret.uaenc")
}

func TestRoundTripEmptyFile(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := newKey(t)
	src := filepath.Join(dir, "empty")
	mustWrite(t, src, nil)
	enc := filepath.Join(dir, "e.enc")
	if err := Encrypt(ctx, src, enc, "k", key); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	if err := Decrypt(ctx, enc, out, key); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "empty"))
	if err != nil || len(got) != 0 {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestRoundTripDirectory(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := newKey(t)
	src := filepath.Join(dir, "docs")
	buildTree(t, src)
	before := snapshot(t, src)
	enc := filepath.Join(dir, "docs.enc")
	if err := Encrypt(ctx, src, enc, "vault-cred", key); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	if err := Decrypt(ctx, enc, out, key); err != nil {
		t.Fatal(err)
	}
	assertEntries(t, out, "docs")
	sameSnapshot(t, before, snapshot(t, filepath.Join(out, "docs")))
	sameSnapshot(t, before, snapshot(t, src))
	assertEntries(t, dir, "docs", "docs.enc", "out")
}

func TestRoundTripEmptyDirectory(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := newKey(t)
	src := filepath.Join(dir, "nothing")
	if err := os.Mkdir(src, 0o755); err != nil {
		t.Fatal(err)
	}
	enc := filepath.Join(dir, "n.enc")
	if err := Encrypt(ctx, src, enc, "k", key); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	if err := Decrypt(ctx, enc, out, key); err != nil {
		t.Fatal(err)
	}
	assertEntries(t, out, "nothing")
	assertEntries(t, filepath.Join(out, "nothing"))
}

func TestCiphertextIsRandomized(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := newKey(t)
	src := filepath.Join(dir, "f")
	mustWrite(t, src, []byte("same"))
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	if err := Encrypt(ctx, src, a, "k", key); err != nil {
		t.Fatal(err)
	}
	if err := Encrypt(ctx, src, b, "k", key); err != nil {
		t.Fatal(err)
	}
	da, _ := os.ReadFile(a)
	db, _ := os.ReadFile(b)
	if bytes.Equal(da, db) {
		t.Fatal("ciphertexts identical")
	}
	if bytes.Contains(da, []byte("same")) {
		t.Fatal("plaintext visible in archive")
	}
}

type fixture struct {
	dir string
	key []byte
	enc string
	raw []byte
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	dir := t.TempDir()
	key := newKey(t)
	src := filepath.Join(dir, "src")
	buildTree(t, src)
	enc := filepath.Join(dir, "src.enc")
	if err := Encrypt(context.Background(), src, enc, "cred", key); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(enc)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{dir: dir, key: key, enc: enc, raw: raw}
}

func (f fixture) decryptBytes(t *testing.T, data []byte, key []byte) error {
	t.Helper()
	work := t.TempDir()
	in := filepath.Join(work, "in.enc")
	if err := os.WriteFile(in, data, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(work, "out")
	err := Decrypt(context.Background(), in, out, key)
	if err != nil {
		assertEntries(t, work, "in.enc")
	}
	return err
}

func TestWrongKey(t *testing.T) {
	f := newFixture(t)
	err := f.decryptBytes(t, f.raw, newKey(t))
	if !errors.Is(err, ErrAuthentication) {
		t.Fatalf("err = %v", err)
	}
}

func TestInvalidKeyAndKeyID(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	src := filepath.Join(dir, "f")
	mustWrite(t, src, []byte("x"))
	if err := Encrypt(ctx, src, filepath.Join(dir, "o"), "k", make([]byte, 16)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short key: %v", err)
	}
	for _, id := range []string{"", strings.Repeat("a", MaxKeyIDLength+1), "a\nb", "\xff"} {
		if err := Encrypt(ctx, src, filepath.Join(dir, "o"), id, newKey(t)); !errors.Is(err, ErrInvalidKeyID) {
			t.Fatalf("keyID %q: %v", id, err)
		}
	}
	if err := Encrypt(ctx, src, filepath.Join(dir, "o"), strings.Repeat("a", MaxKeyIDLength), newKey(t)); err != nil {
		t.Fatalf("max keyID: %v", err)
	}
	if err := Decrypt(ctx, filepath.Join(dir, "o"), filepath.Join(dir, "x"), nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("decrypt nil key: %v", err)
	}
	assertEntries(t, dir, "f", "o")
}

func TestTamperDetected(t *testing.T) {
	f := newFixture(t)
	hdrLen := fixedHeaderSize + len("cred") + saltSize
	offsets := []int{0, 8, 9, 10, 11, 12, hdrLen - 1, hdrLen, hdrLen + 1, hdrLen + 5, hdrLen + 100, len(f.raw) / 2, len(f.raw) - 22, len(f.raw) - 17, len(f.raw) - 1}
	for _, off := range offsets {
		data := bytes.Clone(f.raw)
		data[off] ^= 0x01
		err := f.decryptBytes(t, data, f.key)
		if err == nil {
			t.Fatalf("tamper at %d accepted", off)
		}
		if !errors.Is(err, ErrAuthentication) && !errors.Is(err, ErrInvalidFormat) {
			t.Fatalf("tamper at %d: unexpected %v", off, err)
		}
	}
}

func TestTruncationDetected(t *testing.T) {
	f := newFixture(t)
	finalLen := recordHeaderSize + 16
	cuts := []int{0, 5, fixedHeaderSize, fixedHeaderSize + 10, len(f.raw) - finalLen, len(f.raw) - 1, len(f.raw) / 2}
	for i := 1; i < len(f.raw); i += 9973 {
		cuts = append(cuts, i)
	}
	for _, n := range cuts {
		err := f.decryptBytes(t, f.raw[:n], f.key)
		if err == nil {
			t.Fatalf("truncation to %d accepted", n)
		}
	}
	err := f.decryptBytes(t, f.raw[:len(f.raw)-finalLen], f.key)
	if !errors.Is(err, ErrAuthentication) {
		t.Fatalf("missing final record: %v", err)
	}
}

func TestTrailingDataRejected(t *testing.T) {
	f := newFixture(t)
	for _, extra := range [][]byte{{0}, []byte("garbage"), f.raw[len(f.raw)-21:]} {
		data := append(bytes.Clone(f.raw), extra...)
		if err := f.decryptBytes(t, data, f.key); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("trailing %d bytes: %v", len(extra), err)
		}
	}
}

func TestReorderedRecordsRejected(t *testing.T) {
	f := newFixture(t)
	hdrLen := fixedHeaderSize + len("cred") + saltSize
	recLen := recordHeaderSize + ChunkSize + 16
	if len(f.raw) < hdrLen+3*recLen {
		t.Fatal("fixture too small")
	}
	data := bytes.Clone(f.raw)
	r0 := bytes.Clone(data[hdrLen : hdrLen+recLen])
	copy(data[hdrLen:], data[hdrLen+recLen:hdrLen+2*recLen])
	copy(data[hdrLen+recLen:], r0)
	if err := f.decryptBytes(t, data, f.key); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("swapped records: %v", err)
	}
	dup := append(bytes.Clone(f.raw[:hdrLen+recLen]), f.raw[hdrLen:]...)
	if err := f.decryptBytes(t, dup, f.key); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("duplicated record: %v", err)
	}
	dropped := append(bytes.Clone(f.raw[:hdrLen]), f.raw[hdrLen+recLen:]...)
	if err := f.decryptBytes(t, dropped, f.key); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("dropped record: %v", err)
	}
}

func TestHeaderSwapRejected(t *testing.T) {
	f := newFixture(t)
	other := newFixture(t)
	hdrLen := fixedHeaderSize + len("cred") + saltSize
	spliced := append(bytes.Clone(other.raw[:hdrLen]), f.raw[hdrLen:]...)
	if err := f.decryptBytes(t, spliced, f.key); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("spliced header: %v", err)
	}
}

func TestReadKeyIDRejectsGarbage(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "g")
	mustWrite(t, p, []byte("not an archive at all, definitely not"))
	if _, err := ReadKeyID(p); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("err = %v", err)
	}
	if err := Decrypt(context.Background(), p, filepath.Join(dir, "o"), newKey(t)); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("decrypt garbage: %v", err)
	}
	assertEntries(t, dir, "g")
}

func TestNoOverwrite(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := newKey(t)
	src := filepath.Join(dir, "f.txt")
	mustWrite(t, src, []byte("data"))
	existing := filepath.Join(dir, "existing")
	mustWrite(t, existing, []byte("keep"))
	if err := Encrypt(ctx, src, existing, "k", key); !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("encrypt over file: %v", err)
	}
	if err := Encrypt(ctx, src, src, "k", key); !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("encrypt onto source: %v", err)
	}
	if got, _ := os.ReadFile(existing); string(got) != "keep" {
		t.Fatal("existing file modified")
	}
	enc := filepath.Join(dir, "f.enc")
	if err := Encrypt(ctx, src, enc, "k", key); err != nil {
		t.Fatal(err)
	}
	if err := Decrypt(ctx, enc, existing, key); !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("decrypt over file: %v", err)
	}
	emptyDir := filepath.Join(dir, "emptydir")
	if err := os.Mkdir(emptyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Decrypt(ctx, enc, emptyDir, key); !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("decrypt over empty dir: %v", err)
	}
	assertEntries(t, emptyDir)
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "dangling")
		if err := os.Symlink(filepath.Join(dir, "nowhere"), link); err != nil {
			t.Fatal(err)
		}
		if err := Decrypt(ctx, enc, link, key); !errors.Is(err, ErrDestinationExists) {
			t.Fatalf("decrypt over dangling symlink: %v", err)
		}
		if err := Encrypt(ctx, src, link, "k", key); !errors.Is(err, ErrDestinationExists) {
			t.Fatalf("encrypt over dangling symlink: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(dir, "nowhere")); !errors.Is(err, fs.ErrNotExist) {
			t.Fatal("symlink target created")
		}
	}
	if got, _ := os.ReadFile(existing); string(got) != "keep" {
		t.Fatal("existing file modified")
	}
}

func TestPublishNoReplace(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a")
	b := filepath.Join(dir, "b")
	if err := os.Mkdir(a, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(b, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := publishNoReplace(a, b, true); !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("dir over empty dir: %v", err)
	}
	fa := filepath.Join(dir, "fa")
	fb := filepath.Join(dir, "fb")
	mustWrite(t, fa, []byte("new"))
	mustWrite(t, fb, []byte("old"))
	if err := publishNoReplace(fa, fb, false); !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("file over file: %v", err)
	}
	if got, _ := os.ReadFile(fb); string(got) != "old" {
		t.Fatal("overwritten")
	}
	if err := publishDirFallback(a, b); !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("fallback over dir: %v", err)
	}
	mustWrite(t, filepath.Join(a, "x"), []byte("x"))
	c := filepath.Join(dir, "c")
	if err := publishDirFallback(a, c); err != nil {
		t.Fatal(err)
	}
	assertEntries(t, c, "x")
}

func TestStagingCleanupAfterFallback(t *testing.T) {
	dir := t.TempDir()
	parent := filepath.Join(dir, "parent")
	if err := os.Mkdir(parent, 0o755); err != nil {
		t.Fatal(err)
	}
	stage, err := os.MkdirTemp(parent, ".filecrypt-*.staging")
	if err != nil {
		t.Fatal(err)
	}
	payload := filepath.Join(stage, "payload")
	if err := os.Mkdir(payload, 0o700); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(payload, "r", "d", "x"), []byte("hello"))
	if err := os.Mkdir(filepath.Join(payload, "r", "empty"), 0o700); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(parent, "out")
	if err := publishDirFallback(payload, dst); err != nil {
		t.Fatal(err)
	}
	removeStaging(stage, payload)
	if _, err := os.Lstat(stage); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("staging left behind: %v", err)
	}
	assertEntries(t, parent, "out")
	got, err := os.ReadFile(filepath.Join(dst, "r", "d", "x"))
	if err != nil || string(got) != "hello" {
		t.Fatalf("moved data lost: %q %v", got, err)
	}
	if info, err := os.Stat(filepath.Join(dst, "r", "empty")); err != nil || !info.IsDir() {
		t.Fatalf("empty dir lost: %v", err)
	}
	if _, err := os.Lstat(payload); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("payload left behind: %v", err)
	}
}

func TestFallbackPartialCollisionRollback(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	dst := filepath.Join(dir, "dst")
	if err := os.MkdirAll(filepath.Join(src, "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(src, "a", "x"), []byte("new-x"))
	mustWrite(t, filepath.Join(src, "b"), []byte("new-b"))
	mustWrite(t, filepath.Join(dst, "b"), []byte("old-b"))
	err := publishDirFallback(src, dst)
	if !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("err = %v", err)
	}
	assertEntries(t, dst, "b")
	got, err := os.ReadFile(filepath.Join(dst, "b"))
	if err != nil || string(got) != "old-b" {
		t.Fatalf("overwritten during fallback: %q", got)
	}
	if _, err := os.Lstat(filepath.Join(dst, "a")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("partial move left data in dst")
	}
	assertEntries(t, src, "a", "b")
	got, err = os.ReadFile(filepath.Join(src, "a", "x"))
	if err != nil || string(got) != "new-x" {
		t.Fatalf("rolled-back data lost: %q", got)
	}
	got, err = os.ReadFile(filepath.Join(src, "b"))
	if err != nil || string(got) != "new-b" {
		t.Fatalf("colliding source file lost: %q", got)
	}
}

func TestDestinationInsideSource(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := newKey(t)
	src := filepath.Join(dir, "src")
	buildTree(t, src)
	before := snapshot(t, src)
	for _, dst := range []string{filepath.Join(src, "out.enc"), filepath.Join(src, "sub", "out.enc")} {
		if err := Encrypt(ctx, src, dst, "k", key); !errors.Is(err, ErrDestinationInsideSource) {
			t.Fatalf("%s: %v", dst, err)
		}
	}
	if runtime.GOOS != "windows" {
		alias := filepath.Join(dir, "alias")
		if err := os.Symlink(filepath.Join(src, "sub"), alias); err != nil {
			t.Fatal(err)
		}
		if err := Encrypt(ctx, src, filepath.Join(alias, "out.enc"), "k", key); !errors.Is(err, ErrDestinationInsideSource) {
			t.Fatalf("via symlink: %v", err)
		}
		os.Remove(alias)
	}
	sameSnapshot(t, before, snapshot(t, src))
	assertEntries(t, dir, "src")
}

func TestRejectsSymlinksAndSpecials(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privileges on Windows")
	}
	ctx := context.Background()
	key := newKey(t)

	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	buildTree(t, src)
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "sub", "link")); err != nil {
		t.Fatal(err)
	}
	if err := Encrypt(ctx, src, filepath.Join(dir, "o.enc"), "k", key); !errors.Is(err, ErrUnsupportedFileType) {
		t.Fatalf("nested symlink: %v", err)
	}
	assertEntries(t, dir, "src")

	dir2 := t.TempDir()
	real := filepath.Join(dir2, "real")
	mustWrite(t, real, []byte("x"))
	if err := os.Symlink(real, filepath.Join(dir2, "link")); err != nil {
		t.Fatal(err)
	}
	if err := Encrypt(ctx, filepath.Join(dir2, "link"), filepath.Join(dir2, "o.enc"), "k", key); !errors.Is(err, ErrUnsupportedFileType) {
		t.Fatalf("symlink source: %v", err)
	}
	assertEntries(t, dir2, "link", "real")

	dir3, err := os.MkdirTemp("", "fcsock")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir3)
	src3 := filepath.Join(dir3, "s")
	if err := os.Mkdir(src3, 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(src3, "sock"))
	if err != nil {
		t.Skip("unix sockets unavailable:", err)
	}
	defer l.Close()
	if err := Encrypt(ctx, src3, filepath.Join(dir3, "o.enc"), "k", key); !errors.Is(err, ErrUnsupportedFileType) {
		t.Fatalf("socket: %v", err)
	}
	assertEntries(t, dir3, "s")
}

func TestEncryptRejectsUnportableNames(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("names cannot be created on Windows")
	}
	ctx := context.Background()
	key := newKey(t)
	cases := [][]string{{"a\\b"}, {"CON"}, {"aux.txt"}, {"x:y"}, {"trail."}, {"Case", "case"}}
	for _, names := range cases {
		dir := t.TempDir()
		src := filepath.Join(dir, "src")
		for _, n := range names {
			mustWrite(t, filepath.Join(src, n), []byte("x"))
		}
		if err := Encrypt(ctx, src, filepath.Join(dir, "o.enc"), "k", key); !errors.Is(err, ErrUnsafePath) {
			t.Fatalf("%q: %v", names, err)
		}
		assertEntries(t, dir, "src")
	}
}

type rawEntry struct {
	hdr  tar.Header
	data []byte
}

func sealRaw(t *testing.T, dst, keyID string, key []byte, entries []rawEntry, trailer []byte) {
	t.Helper()
	f, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	salt := randomBytes(t, saltSize)
	header := buildHeader(keyID, salt)
	aead, err := newAEAD(key, salt, header)
	if err != nil {
		t.Fatal(err)
	}
	bw := bufio.NewWriter(f)
	bw.Write(header)
	ew := newEncWriter(context.Background(), bw, aead, header)
	tw := tar.NewWriter(ew)
	for _, e := range entries {
		h := e.hdr
		if h.Typeflag == tar.TypeReg && h.Size == 0 {
			h.Size = int64(len(e.data))
		}
		if h.Mode == 0 {
			h.Mode = 0o644
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if len(e.data) > 0 {
			if _, err := tw.Write(e.data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ew.Write(trailer); err != nil {
		t.Fatal(err)
	}
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}
	if err := bw.Flush(); err != nil {
		t.Fatal(err)
	}
}

func dirE(name string) rawEntry {
	return rawEntry{hdr: tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: 0o755}}
}

func fileE(name, data string) rawEntry {
	return rawEntry{hdr: tar.Header{Typeflag: tar.TypeReg, Name: name}, data: []byte(data)}
}

func TestMaliciousArchivesRejected(t *testing.T) {
	key := newKey(t)
	cases := map[string]struct {
		entries []rawEntry
		want    error
	}{
		"parent traversal":   {[]rawEntry{dirE("r/"), fileE("r/../evil", "x")}, ErrUnsafePath},
		"root traversal":     {[]rawEntry{fileE("../evil", "x")}, ErrUnsafePath},
		"absolute":           {[]rawEntry{fileE("/tmp/evil", "x")}, ErrUnsafePath},
		"dot root":           {[]rawEntry{dirE("./"), fileE("./x", "x")}, ErrUnsafePath},
		"dot component":      {[]rawEntry{dirE("r/"), fileE("r/./x", "x")}, ErrUnsafePath},
		"double slash":       {[]rawEntry{dirE("r/"), fileE("r//x", "x")}, ErrUnsafePath},
		"backslash":          {[]rawEntry{dirE("r/"), fileE(`r\..\..\evil`, "x")}, ErrUnsafePath},
		"drive letter":       {[]rawEntry{fileE("C:evil", "x")}, ErrUnsafePath},
		"drive absolute":     {[]rawEntry{fileE("C:/evil", "x")}, ErrUnsafePath},
		"unc":                {[]rawEntry{fileE("//server/share/x", "x")}, ErrUnsafePath},
		"ads":                {[]rawEntry{dirE("r/"), fileE("r/file.txt:stream", "x")}, ErrUnsafePath},
		"reserved":           {[]rawEntry{dirE("r/"), fileE("r/NUL", "x")}, ErrUnsafePath},
		"reserved ext":       {[]rawEntry{dirE("r/"), fileE("r/com1.log", "x")}, ErrUnsafePath},
		"reserved lower dir": {[]rawEntry{dirE("r/"), dirE("r/lpt9/")}, ErrUnsafePath},
		"trailing dot":       {[]rawEntry{dirE("r/"), fileE("r/x.", "x")}, ErrUnsafePath},
		"trailing space":     {[]rawEntry{dirE("r/"), fileE("r/x ", "x")}, ErrUnsafePath},
		"control char":       {[]rawEntry{dirE("r/"), fileE("r/a\x01b", "x")}, ErrUnsafePath},
		"case collision":     {[]rawEntry{dirE("r/"), fileE("r/Readme", "a"), fileE("r/README", "b")}, ErrUnsafePath},
		"case dir collision": {[]rawEntry{dirE("r/"), dirE("r/D/"), dirE("r/d/")}, ErrUnsafePath},
		"duplicate":          {[]rawEntry{dirE("r/"), fileE("r/x", "a"), fileE("r/x", "b")}, ErrUnsafePath},
		"duplicate dir":      {[]rawEntry{dirE("r/"), dirE("r/d/"), dirE("r/d/")}, ErrUnsafePath},
		"file then dir":      {[]rawEntry{dirE("r/"), fileE("r/x", "a"), dirE("r/x/")}, ErrUnsafePath},
		"file as parent":     {[]rawEntry{dirE("r/"), fileE("r/x", "a"), fileE("r/x/y", "b")}, ErrUnsafePath},
		"dir then file":      {[]rawEntry{dirE("r/"), dirE("r/x/"), fileE("r/x", "a")}, ErrUnsafePath},
		"missing parent":     {[]rawEntry{dirE("r/"), fileE("r/a/b", "x")}, ErrUnsafePath},
		"multiple roots":     {[]rawEntry{dirE("r/"), dirE("s/")}, ErrUnsafePath},
		"second root file":   {[]rawEntry{fileE("a", "x"), fileE("b", "y")}, ErrUnsafePath},
		"nested first":       {[]rawEntry{fileE("r/x", "x")}, ErrUnsafePath},
		"symlink":            {[]rawEntry{dirE("r/"), {hdr: tar.Header{Typeflag: tar.TypeSymlink, Name: "r/l", Linkname: "/etc/passwd"}}}, ErrUnsafePath},
		"hardlink":           {[]rawEntry{dirE("r/"), fileE("r/a", "x"), {hdr: tar.Header{Typeflag: tar.TypeLink, Name: "r/b", Linkname: "r/a"}}}, ErrUnsafePath},
		"fifo":               {[]rawEntry{dirE("r/"), {hdr: tar.Header{Typeflag: tar.TypeFifo, Name: "r/p"}}}, ErrUnsupportedFileType},
		"char device":        {[]rawEntry{dirE("r/"), {hdr: tar.Header{Typeflag: tar.TypeChar, Name: "r/c"}}}, ErrUnsupportedFileType},
		"empty archive":      {nil, ErrInvalidFormat},
		"empty name":         {[]rawEntry{fileE("", "x")}, ErrUnsafePath},
		"long component":     {[]rawEntry{fileE(strings.Repeat("a", MaxNameLength+1), "x")}, ErrUnsafePath},
		"forbidden char":     {[]rawEntry{dirE("r/"), fileE("r/a?b", "x")}, ErrUnsafePath},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			enc := filepath.Join(dir, "a.enc")
			sealRaw(t, enc, "k", key, tc.entries, nil)
			out := filepath.Join(dir, "out")
			err := Decrypt(context.Background(), enc, out, key)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			assertEntries(t, dir, "a.enc")
		})
	}
}

func TestCheckHeaderRejectsSparseAndLinks(t *testing.T) {
	for _, h := range []tar.Header{
		{Typeflag: tar.TypeReg, Name: "r/s", PAXRecords: map[string]string{"GNU.sparse.major": "1"}},
		{Typeflag: tar.TypeReg, Name: "r/s", Linkname: "x"},
		{Typeflag: tar.TypeReg, Name: "r/s/"},
		{Typeflag: tar.TypeGNUSparse, Name: "r/s"},
		{Typeflag: tar.TypeXGlobalHeader, Name: "g"},
	} {
		if _, _, err := checkHeader(&h); err == nil {
			t.Fatalf("accepted %+v", h)
		}
	}
}

func TestValidRawArchiveAccepted(t *testing.T) {
	key := newKey(t)
	dir := t.TempDir()
	enc := filepath.Join(dir, "a.enc")
	sealRaw(t, enc, "k", key, []rawEntry{dirE("r/"), dirE("r/d/"), fileE("r/d/x", "hello"), dirE("r/e/")}, nil)
	out := filepath.Join(dir, "out")
	if err := Decrypt(context.Background(), enc, out, key); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "r", "d", "x"))
	if err != nil || string(got) != "hello" {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestNonZeroTrailerRejected(t *testing.T) {
	key := newKey(t)
	dir := t.TempDir()
	enc := filepath.Join(dir, "a.enc")
	sealRaw(t, enc, "k", key, []rawEntry{fileE("f", "x")}, []byte("hidden"))
	if err := Decrypt(context.Background(), enc, filepath.Join(dir, "out"), key); !errors.Is(err, ErrInvalidFormat) {
		t.Fatalf("err = %v", err)
	}
	assertEntries(t, dir, "a.enc")
}

func TestLimits(t *testing.T) {
	ctx := context.Background()
	key := newKey(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	buildTree(t, src)
	enc := filepath.Join(dir, "src.enc")
	if err := Encrypt(ctx, src, enc, "k", key); err != nil {
		t.Fatal(err)
	}
	small := defaultLimits
	small.maxEntries = 3
	if err := decrypt(ctx, enc, filepath.Join(dir, "o1"), key, small); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("entries: %v", err)
	}
	small = defaultLimits
	small.maxBytes = ChunkSize
	if err := decrypt(ctx, enc, filepath.Join(dir, "o2"), key, small); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("bytes: %v", err)
	}
	small = defaultLimits
	small.maxDepth = 2
	if err := decrypt(ctx, enc, filepath.Join(dir, "o3"), key, small); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("depth: %v", err)
	}
	small = defaultLimits
	small.maxEntries = 2
	if err := encrypt(ctx, src, filepath.Join(dir, "o4"), "k", key, small, false); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("encrypt entries: %v", err)
	}
	assertEntries(t, dir, "src", "src.enc")
}

type countdownCtx struct {
	context.Context
	left atomic.Int64
}

func (c *countdownCtx) Err() error {
	if c.left.Add(-1) < 0 {
		return context.Canceled
	}
	return nil
}

func (c *countdownCtx) Done() <-chan struct{} { return nil }

func (c *countdownCtx) Deadline() (time.Time, bool) { return time.Time{}, false }

func newCountdown(n int64) *countdownCtx {
	c := &countdownCtx{Context: context.Background()}
	c.left.Store(n)
	return c
}

func TestCancellation(t *testing.T) {
	key := newKey(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	buildTree(t, src)
	mustWrite(t, filepath.Join(src, "huge.bin"), randomBytes(t, 20*ChunkSize))
	before := snapshot(t, src)

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Encrypt(cancelled, src, filepath.Join(dir, "o.enc"), "k", key); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-cancelled encrypt: %v", err)
	}
	for _, n := range []int64{2, 5, 12, 20} {
		if err := Encrypt(newCountdown(n), src, filepath.Join(dir, "o.enc"), "k", key); !errors.Is(err, context.Canceled) {
			t.Fatalf("encrypt cancel after %d: %v", n, err)
		}
		assertEntries(t, dir, "src")
	}

	enc := filepath.Join(dir, "src.enc")
	if err := Encrypt(context.Background(), src, enc, "k", key); err != nil {
		t.Fatal(err)
	}
	if err := Decrypt(cancelled, enc, filepath.Join(dir, "out"), key); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-cancelled decrypt: %v", err)
	}
	for _, n := range []int64{2, 5, 12, 20, 30} {
		if err := Decrypt(newCountdown(n), enc, filepath.Join(dir, "out"), key); !errors.Is(err, context.Canceled) {
			t.Fatalf("decrypt cancel after %d: %v", n, err)
		}
		assertEntries(t, dir, "src", "src.enc")
	}
	sameSnapshot(t, before, snapshot(t, src))
}

func TestStreamRoundTripSizes(t *testing.T) {
	key := newKey(t)
	for _, n := range []int{0, 1, ChunkSize - 1, ChunkSize, ChunkSize + 1, 2 * ChunkSize} {
		salt := randomBytes(t, saltSize)
		header := buildHeader("k", salt)
		aead, err := newAEAD(key, salt, header)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		ew := newEncWriter(context.Background(), &buf, aead, header)
		data := randomBytes(t, n)
		if _, err := ew.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := ew.Close(); err != nil {
			t.Fatal(err)
		}
		dr := newDecReader(context.Background(), bufio.NewReader(&buf), aead, header)
		got, err := io.ReadAll(dr)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("size %d: %v", n, err)
		}
	}
}
