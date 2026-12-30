package filecrypt

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestHashFileAndInspectRoot(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := newKey(t)
	src := filepath.Join(dir, "docs")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(src, "a.txt"), []byte("alpha"))
	enc := filepath.Join(dir, "docs.uaf")
	if err := Encrypt(ctx, src, enc, "cred-123", key); err != nil {
		t.Fatal(err)
	}
	hash, err := HashFile(enc)
	if err != nil || len(hash) != 64 {
		t.Fatalf("hash %q %v", hash, err)
	}
	name, isDir, err := InspectRoot(ctx, enc, key)
	if err != nil || name != "docs" || !isDir {
		t.Fatalf("inspect %q %v %v", name, isDir, err)
	}
}

func TestEncryptReplaceUpdatesArchive(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := newKey(t)
	src := filepath.Join(dir, "docs")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(src, "a.txt"), []byte("one"))
	enc := filepath.Join(dir, "docs.uaf")
	if err := Encrypt(ctx, src, enc, "cred-123", key); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(src, "a.txt"), []byte("two"))
	if err := EncryptReplace(ctx, src, enc, "cred-123", key); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	if err := Decrypt(ctx, enc, out, key); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "docs", "a.txt"))
	if err != nil || string(got) != "two" {
		t.Fatalf("replaced content %q %v", got, err)
	}
}
