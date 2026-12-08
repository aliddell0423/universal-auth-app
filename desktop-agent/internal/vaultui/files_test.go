package vaultui

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/filecrypt"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vault"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vaultcrypto"
)

type archiveBackend struct {
	*fakeBackend
	mismatch    bool
	afterCreate func()
}

func (f *archiveBackend) Create(ctx context.Context, kind, resource, account string, fields map[string]string) (*vaultcrypto.Package, error) {
	pkg, err := f.fakeBackend.Create(ctx, kind, resource, account, fields)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.secrets[pkg.CredentialID] = maps.Clone(fields)
	if f.mismatch {
		f.secrets[pkg.CredentialID]["encryption_key"] = strings.Repeat("A", 43) + "="
	}
	f.entries = append(f.entries, vault.CredentialMeta{CredentialID: pkg.CredentialID, Kind: kind, Resource: resource, Account: account})
	f.mu.Unlock()
	if f.afterCreate != nil {
		f.afterCreate()
	}
	return pkg, nil
}

func archiveBody(source, destination string) string {
	b, _ := json.Marshal(map[string]string{"source": source, "destination": destination, "label": "Synthetic archive"})
	return string(b)
}

func archiveTestServer(t *testing.T) (*Server, *archiveBackend, authed, string, string) {
	t.Helper()
	s, f, _ := newTestServer(t)
	backend := &archiveBackend{fakeBackend: f}
	s.backend = backend
	dir := t.TempDir()
	source := filepath.Join(dir, "input.txt")
	if err := os.WriteFile(source, []byte("synthetic archive payload"), 0600); err != nil {
		t.Fatal(err)
	}
	return s, backend, login(t, s), source, filepath.Join(dir, "encrypted.ua")
}

func TestFileRoutesRoundTrip(t *testing.T) {
	s, f, a, source, encrypted := archiveTestServer(t)
	status := do(s, http.MethodGet, "/api/status", "", a.opts()...)
	if !strings.Contains(status.Body.String(), `"fileEncryption":true`) {
		t.Fatal(status.Body.String())
	}
	w := do(s, http.MethodPost, "/api/files/encrypt", archiveBody(source, encrypted), a.opts()...)
	if w.Code != 200 || w.Body.String() != "{\"keyId\":\"new444\"}\n" {
		t.Fatalf("encrypt: %d %s", w.Code, w.Body.String())
	}
	id, err := filecrypt.ReadKeyID(encrypted)
	if err != nil || id != "new444" {
		t.Fatalf("header ID: %q %v", id, err)
	}
	if f.releases != 1 {
		t.Fatalf("encryption release count: %d", f.releases)
	}
	destination := filepath.Join(filepath.Dir(source), "restored")
	w = do(s, http.MethodPost, "/api/files/decrypt", archiveBody(encrypted, destination), a.opts()...)
	if w.Code != 200 {
		t.Fatalf("decrypt: %d %s", w.Code, w.Body.String())
	}
	restored := filepath.Join(destination, filepath.Base(source))
	payload, err := os.ReadFile(restored)
	if err != nil {
		payload, err = os.ReadFile(destination)
	}
	if err != nil || string(payload) != "synthetic archive payload" {
		t.Fatalf("restored payload %q: %v", payload, err)
	}
	if f.releases != 2 {
		t.Fatalf("decryption did not freshly release: %d", f.releases)
	}
}

func TestFileEncryptionPreservesKeyOnFailure(t *testing.T) {
	for _, mode := range []string{"denied", "release_error", "mismatch", "encrypt_error"} {
		t.Run(mode, func(t *testing.T) {
			s, f, a, source, destination := archiveTestServer(t)
			switch mode {
			case "denied":
				f.releaseErr = errors.New("denied")
			case "release_error":
				f.releaseErr = errors.New("sensitive backend details")
			case "mismatch":
				f.mismatch = true
			case "encrypt_error":
				f.afterCreate = func() {
					if err := os.Remove(source); err != nil {
						t.Fatal(err)
					}
				}
			}
			w := do(s, http.MethodPost, "/api/files/encrypt", archiveBody(source, destination), a.opts()...)
			if w.Code == 200 || !strings.Contains(w.Body.String(), "new444") {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
			if len(f.deleted) != 0 || len(f.created) != 1 || f.releases != 1 {
				t.Fatal("key deleted, not saved, or not release gated")
			}
			if strings.Contains(w.Body.String(), source) || strings.Contains(w.Body.String(), f.created[0]["encryption_key"]) || strings.Contains(w.Body.String(), "sensitive backend") {
				t.Fatal("sensitive response")
			}
			if _, err := os.Lstat(destination); !os.IsNotExist(err) {
				t.Fatalf("unexpected output: %v", err)
			}
		})
	}
}

func TestFileRoutesRejectUnsafeRequests(t *testing.T) {
	for _, route := range []string{"encrypt", "decrypt"} {
		t.Run(route, func(t *testing.T) {
			s, f, a, source, destination := archiveTestServer(t)
			endpoint := "/api/files/" + route
			body := archiveBody(source, destination)
			if w := do(s, http.MethodPost, endpoint, body); w.Code != 401 {
				t.Fatalf("unauthenticated: %d", w.Code)
			}
			if w := do(s, http.MethodPost, endpoint, body, a.opts(withoutHeader(csrfHeader))...); w.Code != 403 {
				t.Fatalf("CSRF: %d", w.Code)
			}
			if w := do(s, http.MethodPost, endpoint, archiveBody("relative", destination), a.opts()...); w.Code != 400 {
				t.Fatalf("relative: %d", w.Code)
			}
			if err := os.WriteFile(destination, []byte("preserve"), 0600); err != nil {
				t.Fatal(err)
			}
			if w := do(s, http.MethodPost, endpoint, body, a.opts()...); w.Code != 400 {
				t.Fatalf("overwrite: %d", w.Code)
			}
			content, _ := os.ReadFile(destination)
			if string(content) != "preserve" || len(f.created) != 0 || f.releases != 0 {
				t.Fatal("unsafe request touched backend or destination")
			}
		})
	}
}

func TestFileRoutesRejectSymlinks(t *testing.T) {
	s, f, a, source, destination := archiveTestServer(t)
	link := filepath.Join(filepath.Dir(source), "link")
	if err := os.Symlink(source, link); err != nil {
		t.Skip(err)
	}
	w := do(s, http.MethodPost, "/api/files/encrypt", archiveBody(link, destination), a.opts()...)
	if w.Code != 400 || len(f.created) != 0 {
		t.Fatalf("symlink source accepted: %d", w.Code)
	}
	dirLink := filepath.Join(filepath.Dir(source), "dirlink")
	if err := os.Symlink(filepath.Dir(source), dirLink); err != nil {
		t.Fatal(err)
	}
	w = do(s, http.MethodPost, "/api/files/encrypt", archiveBody(source, filepath.Join(dirLink, "output")), a.opts()...)
	if w.Code != 400 || len(f.created) != 0 {
		t.Fatalf("symlink destination ancestor accepted: %d", w.Code)
	}
}

func TestFileDecryptionRejectsInvalidKeyAndDeniedRelease(t *testing.T) {
	for _, mode := range []string{"denied", "release_error", "wrong_kind", "wrong_resource", "wrong_format", "bad_key", "corrupt_archive"} {
		t.Run(mode, func(t *testing.T) {
			s, f, a, source, encrypted := archiveTestServer(t)
			w := do(s, http.MethodPost, "/api/files/encrypt", archiveBody(source, encrypted), a.opts()...)
			if w.Code != 200 {
				t.Fatalf("encrypt: %d %s", w.Code, w.Body.String())
			}
			want := 400
			switch mode {
			case "denied":
				f.releaseErr = errors.New("denied")
				want = 403
			case "release_error":
				f.releaseErr = errors.New("sensitive backend details")
				want = 502
			case "wrong_kind":
				f.entries[len(f.entries)-1].Kind = vaultcrypto.KindLogin
			case "wrong_resource":
				f.entries[len(f.entries)-1].Resource = "other/resource"
			case "wrong_format":
				f.secrets["new444"]["format"] = "unknown"
			case "bad_key":
				f.secrets["new444"]["encryption_key"] = "invalid"
			case "corrupt_archive":
				data, err := os.ReadFile(encrypted)
				if err != nil {
					t.Fatal(err)
				}
				data[len(data)-1] ^= 1
				if err := os.WriteFile(encrypted, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			destination := filepath.Join(filepath.Dir(source), "restored")
			w = do(s, http.MethodPost, "/api/files/decrypt", archiveBody(encrypted, destination), a.opts()...)
			if w.Code != want {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
			if strings.Contains(w.Body.String(), source) || strings.Contains(w.Body.String(), "sensitive backend") {
				t.Fatal("sensitive response")
			}
			if mode == "wrong_kind" || mode == "wrong_resource" {
				if f.releases != 1 {
					t.Fatal("unrelated key released")
				}
			}
		})
	}
}

func TestFileEncryptionCreateFailure(t *testing.T) {
	s, f, a, source, destination := archiveTestServer(t)
	f.writeErr = errors.New("denied")
	w := do(s, http.MethodPost, "/api/files/encrypt", archiveBody(source, destination), a.opts()...)
	if w.Code != 403 || f.releases != 0 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestFileEncryptionRejectsDestinationInsideSource(t *testing.T) {
	s, f, a, source, _ := archiveTestServer(t)
	dir := filepath.Dir(source)
	sourceDir := filepath.Join(dir, "source-dir")
	if err := os.Mkdir(sourceDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sourceDir, "input.txt"), []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	w := do(s, http.MethodPost, "/api/files/encrypt", archiveBody(sourceDir, filepath.Join(sourceDir, "output")), a.opts()...)
	if w.Code != 400 || len(f.created) != 0 || f.releases != 0 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestManagedArchiveKeysGuardGenericWrites(t *testing.T) {
	s, f, a, source, encrypted := archiveTestServer(t)
	w := do(s, http.MethodPost, "/api/files/encrypt", archiveBody(source, encrypted), a.opts()...)
	if w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	expectError(t, do(s, http.MethodPost, "/api/create", `{"kind":"secret","resource":"file-archive/reserved","account":"x","fields":{"token":"synthetic"}}`, a.opts()...), http.StatusBadRequest, "invalid")
	expectError(t, do(s, http.MethodPost, "/api/update", `{"id":"new444","account":"renamed","fields":{"encryption_key":"synthetic"}}`, a.opts()...), http.StatusBadRequest, "invalid")
	expectError(t, do(s, http.MethodPost, "/api/update", `{"id":"bbb222","resource":"file-archive/reserved","account":"x","fields":{"token":"synthetic"}}`, a.opts()...), http.StatusBadRequest, "invalid")
	if len(f.updated) != 0 || len(f.created) != 1 {
		t.Fatal("reserved resource reached generic writes")
	}
	if w := do(s, http.MethodPost, "/api/delete", `{"id":"new444"}`, a.opts()...); w.Code != 200 || !slices.Contains(f.deleted, "new444") {
		t.Fatalf("explicit delete should remain available: %d %s", w.Code, w.Body.String())
	}
}

func TestFileRoutesAreLongRunning(t *testing.T) {
	s, _, _, _, _ := archiveTestServer(t)
	for _, path := range []string{"/api/files/encrypt", "/api/files/decrypt"} {
		if !s.routes[path].longRunning {
			t.Fatalf("%s is not long-running", path)
		}
	}
	if s.routes["/api/delete"].longRunning || s.routes["/api/fields"].longRunning {
		t.Fatal("ordinary route unexpectedly long-running")
	}
}
