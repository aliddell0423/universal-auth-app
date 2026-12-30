package archivemount

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/filecrypt"
)

func TestMountFolderWritableSaveReplace(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := make([]byte, filecrypt.KeySize)
	for i := range key {
		key[i] = byte(i + 1)
	}
	src := filepath.Join(dir, "docs")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "docs.uaf")
	if err := filecrypt.Encrypt(ctx, src, archive, "cred-123", key); err != nil {
		t.Fatal(err)
	}
	mountpoint := filepath.Join(dir, "opened")
	sess, err := MountFolder(ctx, archive, mountpoint, "cred-123", key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mountpoint, "b.txt"), []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sess.SaveAndUnmount(); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "check")
	if err := filecrypt.Decrypt(ctx, archive, out, key); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "docs", "b.txt"))
	if err != nil || string(got) != "two" {
		t.Fatalf("saved mount edit missing: %q %v", got, err)
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatal("plaintext original was removed")
	}
}

func TestUnmountSavesMountEdits(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := make([]byte, filecrypt.KeySize)
	for i := range key {
		key[i] = byte(i + 3)
	}
	src := filepath.Join(dir, "docs")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, "docs.uaf")
	if err := filecrypt.Encrypt(ctx, src, archive, "cred-123", key); err != nil {
		t.Fatal(err)
	}
	mountpoint := filepath.Join(dir, "opened")
	sess, err := MountFolder(ctx, archive, mountpoint, "cred-123", key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mountpoint, "c.txt"), []byte("three"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := sess.platform.unmount(); err != nil {
		t.Fatal(err)
	}
	sess.Wait()
	out := filepath.Join(dir, "check-unmount")
	if err := filecrypt.Decrypt(ctx, archive, out, key); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "docs", "c.txt"))
	if err != nil || string(got) != "three" {
		t.Fatalf("unmount did not save mount edits: %q %v", got, err)
	}
}
