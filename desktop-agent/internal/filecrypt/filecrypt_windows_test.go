//go:build windows

package filecrypt

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExtendedPath(t *testing.T) {
	short := `C:\Temp\file`
	if got := extendedPath(short); got != short {
		t.Fatalf("short path rewritten: %q", got)
	}
	long := `C:\` + strings.Repeat("a", 300)
	if got := extendedPath(long); !strings.HasPrefix(got, `\\?\`) {
		t.Fatalf("long path not extended: %q", got)
	}
	unc := `\\server\share\` + strings.Repeat("b", 300)
	if got := extendedPath(unc); !strings.HasPrefix(got, `\\?\UNC\server\`) {
		t.Fatalf("UNC not rewritten: %q", got)
	}
	already := `\\?\C:\` + strings.Repeat("c", 300)
	if got := extendedPath(already); got != already {
		t.Fatalf("already extended rewritten: %q", got)
	}
}

func TestRenameNoReplaceWindows(t *testing.T) {
	dir := t.TempDir()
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
	da := filepath.Join(dir, "da")
	db := filepath.Join(dir, "db")
	if err := os.Mkdir(da, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(db, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := renameNoReplace(da, db); err == nil {
		t.Fatal("dir over empty dir succeeded")
	}
	if err := renameNoReplace(fa, filepath.Join(dir, "moved")); err != nil {
		t.Fatalf("normal rename failed: %v", err)
	}
}

func TestCaseAliasDestinationInsideSource(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := newKey(t)
	src := filepath.Join(dir, "Source")
	buildTree(t, src)
	lower := filepath.Join(dir, "source")
	err := Encrypt(ctx, src, filepath.Join(lower, "out.enc"), "k", key)
	if !errors.Is(err, ErrDestinationInsideSource) {
		t.Fatalf("case-insensitive alias: %v", err)
	}
	enc := filepath.Join(dir, "s.enc")
	if err := Encrypt(ctx, src, enc, "k", key); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "RESTORED")
	if err := Decrypt(ctx, enc, out, key); err != nil {
		t.Fatal(err)
	}
	assertEntries(t, out, "Source")
}
