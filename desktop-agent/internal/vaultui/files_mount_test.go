package vaultui

import (
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/filecrypt"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vault"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vaultcrypto"
)

func TestFolderDecryptMountsAndSavesOnLock(t *testing.T) {
	s, f, a, source, _ := archiveTestServer(t)
	dir := filepath.Dir(source)
	folder := filepath.Join(dir, "docs")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "note.txt"), []byte("plain"), 0o600); err != nil {
		t.Fatal(err)
	}
	encrypted := filepath.Join(dir, "docs.uaf")
	w := do(s, http.MethodPost, "/api/files/encrypt", archiveBody(folder, encrypted), a.opts()...)
	if w.Code != 200 {
		t.Fatalf("encrypt: %d %s", w.Code, w.Body.String())
	}
	hash, err := filecrypt.HashFile(encrypted)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := f.LookupArchiveHash(t.Context(), hash); err != nil || id != "new444" {
		t.Fatalf("hash map %q %v", id, err)
	}
	mountpoint := filepath.Join(dir, "opened")
	w = do(s, http.MethodPost, "/api/files/decrypt", archiveBody(encrypted, mountpoint), a.opts()...)
	if w.Code != 200 {
		t.Fatalf("decrypt mount: %d %s", w.Code, w.Body.String())
	}
	if err := os.WriteFile(filepath.Join(mountpoint, "edited.txt"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	w = do(s, http.MethodPost, "/api/lock", `{}`, a.opts()...)
	if w.Code != 200 {
		t.Fatalf("lock: %d %s", w.Code, w.Body.String())
	}
	key, ok := archiveKey(f.secrets["new444"])
	if !ok {
		t.Fatal("missing key")
	}
	out := filepath.Join(dir, "check")
	if err := filecrypt.Decrypt(t.Context(), encrypted, out, key); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "docs", "edited.txt"))
	if err != nil || string(got) != "changed" {
		t.Fatalf("lock did not save mount edits: %q %v", got, err)
	}
	newHash, err := filecrypt.HashFile(encrypted)
	if err != nil || newHash == hash {
		t.Fatalf("hash was not updated after save: %q %q %v", hash, newHash, err)
	}
	if id, err := f.LookupArchiveHash(t.Context(), newHash); err != nil || id != "new444" {
		t.Fatalf("updated hash map %q %v", id, err)
	}
}

func TestIdleLockSavesMountEdits(t *testing.T) {
	s, f, clock := newTestServer(t)
	backend := &archiveBackend{fakeBackend: f}
	s.backend = backend
	a := login(t, s)
	dir := t.TempDir()
	folder := filepath.Join(dir, "docs")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "note.txt"), []byte("plain"), 0o600); err != nil {
		t.Fatal(err)
	}
	encrypted := filepath.Join(dir, "docs.uaf")
	w := do(s, http.MethodPost, "/api/files/encrypt", archiveBody(folder, encrypted), a.opts()...)
	if w.Code != 200 {
		t.Fatalf("encrypt: %d %s", w.Code, w.Body.String())
	}
	mountpoint := filepath.Join(dir, "opened")
	w = do(s, http.MethodPost, "/api/files/decrypt", archiveBody(encrypted, mountpoint), a.opts()...)
	if w.Code != 200 {
		t.Fatalf("decrypt mount: %d %s", w.Code, w.Body.String())
	}
	if err := os.WriteFile(filepath.Join(mountpoint, "idle.txt"), []byte("saved"), 0o600); err != nil {
		t.Fatal(err)
	}
	clock.Advance(16 * time.Minute)
	w = do(s, http.MethodGet, "/api/status", "", a.opts()...)
	if w.Code == 200 {
		t.Fatal("idle session stayed unlocked")
	}
	key, ok := archiveKey(backend.secrets["new444"])
	if !ok {
		t.Fatal("missing key")
	}
	out := filepath.Join(dir, "check-idle")
	if err := filecrypt.Decrypt(t.Context(), encrypted, out, key); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "docs", "idle.txt"))
	if err != nil || string(got) != "saved" {
		t.Fatalf("idle lock did not save mount edits: %q %v", got, err)
	}
}

func TestHeaderOnlyArchiveStillDecrypts(t *testing.T) {
	s, f, a, source, encrypted := archiveTestServer(t)
	key := make([]byte, 32)
	for i := range key {
		key[i] = 7
	}
	f.secrets["legacy1"] = map[string]string{
		"encryption_key": base64.StdEncoding.EncodeToString(key),
		"format":         archiveFormat,
	}
	f.entries = append(f.entries, vault.CredentialMeta{
		CredentialID: "legacy1", Kind: vaultcrypto.KindSecret, Resource: "file-archive/00112233445566778899aabbccddeeff",
	})
	if err := filecrypt.Encrypt(t.Context(), source, encrypted, "legacy1", key); err != nil {
		t.Fatal(err)
	}
	destination := filepath.Join(filepath.Dir(source), "legacy-out")
	w := do(s, http.MethodPost, "/api/files/decrypt", archiveBody(encrypted, destination), a.opts()...)
	if w.Code != 200 {
		t.Fatalf("header-only decrypt: %d %s", w.Code, w.Body.String())
	}
}
