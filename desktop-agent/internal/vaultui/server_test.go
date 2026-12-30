package vaultui

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/logins"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vault"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vaultcrypto"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vaultwrite"
)

const (
	testAddr   = "127.0.0.1:43123"
	testOrigin = "http://127.0.0.1:43123"
)

type fakeBackend struct {
	mu         sync.Mutex
	entries    []vault.CredentialMeta
	secrets    map[string]map[string]string
	releases   int
	releaseErr error
	writeErr   error
	block      bool
	started    chan struct{}
	ctxErr     chan error
	created    []map[string]string
	updated    []map[string]string
	updateArgs []string
	deleted    []string
	hashes     map[string]string
}

func newFake() *fakeBackend {
	return &fakeBackend{
		entries: []vault.CredentialMeta{
			{CredentialID: "aaa111", Kind: "login", Resource: "https://example.com", Account: "alice", PixelVaultKeyID: "k1", CryptoVersion: 3, CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-02T00:00:00Z"},
			{CredentialID: "bbb222", Kind: "secret", Resource: "api/token", PixelVaultKeyID: "k1", CryptoVersion: 3},
			{CredentialID: "ccc333", Kind: "", Resource: "https://legacy.example", PixelVaultKeyID: "k1", CryptoVersion: 2},
		},
		secrets: map[string]map[string]string{
			"aaa111": {"username": "alice", "password": "synthetic-pass-123"},
			"bbb222": {"token": "synthetic-token-xyz", "url": "https://api.invalid"},
		},
		started: make(chan struct{}, 8),
		ctxErr:  make(chan error, 8),
	}
}

func (f *fakeBackend) List(ctx context.Context) ([]vault.CredentialMeta, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.entries), nil
}

func (f *fakeBackend) Release(ctx context.Context, id string) (map[string]string, error) {
	f.mu.Lock()
	f.releases++
	block, err := f.block, f.releaseErr
	src, ok := f.secrets[id]
	f.mu.Unlock()
	select {
	case f.started <- struct{}{}:
	default:
	}
	if block {
		<-ctx.Done()
		f.ctxErr <- ctx.Err()
		return map[string]string{"password": "late-synthetic-secret"}, nil
	}
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, vault.ErrNotFound
	}
	return maps.Clone(src), nil
}

func (f *fakeBackend) Create(ctx context.Context, kind, resource, account string, fields map[string]string) (*vaultcrypto.Package, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return nil, f.writeErr
	}
	f.created = append(f.created, maps.Clone(fields))
	return &vaultcrypto.Package{CredentialID: "new444", Kind: kind, Resource: resource, Account: account, CryptoVersion: 3, PixelVaultKeyID: "k1"}, nil
}

func (f *fakeBackend) Update(ctx context.Context, id, resource, account string, fields map[string]string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return f.writeErr
	}
	f.updated = append(f.updated, maps.Clone(fields))
	f.updateArgs = append(f.updateArgs, id, resource, account)
	return nil
}

func (f *fakeBackend) PutArchiveHash(ctx context.Context, credentialID, fileHash string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hashes == nil {
		f.hashes = map[string]string{}
	}
	for h, id := range f.hashes {
		if id == credentialID {
			delete(f.hashes, h)
		}
	}
	f.hashes[fileHash] = credentialID
	return nil
}

func (f *fakeBackend) LookupArchiveHash(ctx context.Context, fileHash string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.hashes[fileHash]
	if !ok {
		return "", vault.ErrNotFound
	}
	return id, nil
}

func (f *fakeBackend) Delete(ctx context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return f.writeErr
	}
	f.deleted = append(f.deleted, id)
	return nil
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func testAssets() fstest.MapFS {
	return fstest.MapFS{
		"index.html":    {Data: []byte("<!doctype html><title>vault</title>")},
		"assets/app.js": {Data: []byte("console.log('app')")},
		".hidden":       {Data: []byte("hidden")},
	}
}

func newTestServer(t *testing.T) (*Server, *fakeBackend, *clock) {
	t.Helper()
	f := newFake()
	c := &clock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	s, err := New(Config{Backend: f, Assets: testAssets(), Addr: testAddr, Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	return s, f, c
}

type opt func(*http.Request)

func withHeader(k, v string) opt {
	return func(r *http.Request) { r.Header.Set(k, v) }
}

func withoutHeader(k string) opt {
	return func(r *http.Request) { r.Header.Del(k) }
}

func withHost(h string) opt {
	return func(r *http.Request) { r.Host = h }
}

func do(s *Server, method, target, body string, opts ...opt) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, target, rd)
	r.Host = testAddr
	if method == http.MethodPost {
		r.Header.Set("Origin", testOrigin)
		r.Header.Set("Content-Type", "application/json")
	}
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

type authed struct {
	cookie string
	csrf   string
}

func (a authed) opts(extra ...opt) []opt {
	return append([]opt{withHeader("Cookie", cookieName+"="+a.cookie), withHeader(csrfHeader, a.csrf)}, extra...)
}

func launchCapability(t *testing.T, s *Server) string {
	t.Helper()
	u, err := s.IssueLaunch()
	if err != nil {
		t.Fatal(err)
	}
	prefix := testOrigin + "/#launch="
	if s.Origin() != testOrigin || !strings.HasPrefix(u, prefix) {
		t.Fatalf("launch URL %q does not use the fragment on the exact origin", u)
	}
	return strings.TrimPrefix(u, prefix)
}

func sessionCookie(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName {
			return c.Value
		}
	}
	t.Fatalf("no session cookie in %v", w.Header())
	return ""
}

func login(t *testing.T, s *Server) authed {
	t.Helper()
	w := do(s, http.MethodPost, "/api/session", `{"capability":"`+launchCapability(t, s)+`"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("session: %d %s", w.Code, w.Body)
	}
	a := authed{cookie: sessionCookie(t, w)}
	st := do(s, http.MethodGet, "/api/status", "", withHeader("Cookie", cookieName+"="+a.cookie))
	if st.Code != http.StatusOK {
		t.Fatalf("status: %d %s", st.Code, st.Body)
	}
	var status statusResponse
	if err := json.Unmarshal(st.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	a.csrf = status.CSRFToken
	return a
}

func errCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var e errorBody
	if err := json.Unmarshal(w.Body.Bytes(), &e); err != nil || e.Error == "" {
		t.Fatalf("not a JSON error: %d %q", w.Code, w.Body)
	}
	return e.Code
}

func expectError(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status %d, want %d: %s", w.Code, status, w.Body)
	}
	if got := errCode(t, w); got != code {
		t.Fatalf("code %q, want %q", got, code)
	}
}

func TestNewRequiresNumericLoopbackWithPort(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:4000", "localhost:4000", "127.0.0.1:0", "[::1]:4000", "127.0.0.1", "127.0.0.2:4000"} {
		if _, err := New(Config{Backend: newFake(), Assets: testAssets(), Addr: addr}); err == nil {
			t.Errorf("New accepted %q", addr)
		}
	}
}

func TestSessionBootstrapIsSingleUse(t *testing.T) {
	s, _, _ := newTestServer(t)
	capability := launchCapability(t, s)
	w := do(s, http.MethodPost, "/api/session", `{"capability":"`+capability+`"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("session: %d %s", w.Code, w.Body)
	}
	raw := w.Header().Get("Set-Cookie")
	for _, want := range []string{cookieName + "=", "HttpOnly", "SameSite=Strict", "Path=/"} {
		if !strings.Contains(raw, want) {
			t.Errorf("Set-Cookie %q lacks %q", raw, want)
		}
	}
	for _, bad := range []string{"Max-Age", "Expires"} {
		if strings.Contains(raw, bad) {
			t.Errorf("Set-Cookie %q is persistent", raw)
		}
	}
	expectError(t, do(s, http.MethodPost, "/api/session", `{"capability":"`+capability+`"}`), http.StatusUnauthorized, "launch_expired")
}

func TestSessionBootstrapRejectsWrongCapabilityAndLimitsGuesses(t *testing.T) {
	s, _, _ := newTestServer(t)
	capability := launchCapability(t, s)
	for range maxLaunchFailures {
		expectError(t, do(s, http.MethodPost, "/api/session", `{"capability":"guess"}`), http.StatusUnauthorized, "launch_invalid")
	}
	expectError(t, do(s, http.MethodPost, "/api/session", `{"capability":"`+capability+`"}`), http.StatusUnauthorized, "launch_expired")
}

func TestLaunchCapabilityExpires(t *testing.T) {
	s, _, c := newTestServer(t)
	capability := launchCapability(t, s)
	c.Advance(6 * time.Minute)
	expectError(t, do(s, http.MethodPost, "/api/session", `{"capability":"`+capability+`"}`), http.StatusUnauthorized, "launch_expired")
}

func TestNoBootstrapByGet(t *testing.T) {
	s, _, _ := newTestServer(t)
	capability := launchCapability(t, s)
	for _, target := range []string{"/", "/?launch=" + capability, "/api/session"} {
		w := do(s, http.MethodGet, target, "")
		if w.Header().Get("Set-Cookie") != "" {
			t.Errorf("GET %s set a cookie", target)
		}
	}
	if w := do(s, http.MethodPost, "/api/session", `{"capability":"`+capability+`"}`); w.Code != http.StatusOK {
		t.Fatalf("capability was consumed by a GET: %d", w.Code)
	}
}

func TestStatusContract(t *testing.T) {
	s, _, _ := newTestServer(t)
	a := login(t, s)
	w := do(s, http.MethodGet, "/api/status", "", a.opts()...)
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["manage"] != true || got["generate"] != true || got["nativeCopy"] != false || got["fileEncryption"] != true || got["csrfToken"] == "" || len(got) != 5 {
		t.Fatalf("status = %v", got)
	}
}

func TestHostValidationBlocksRebinding(t *testing.T) {
	s, _, _ := newTestServer(t)
	a := login(t, s)
	for _, host := range []string{"evil.example:43123", "localhost:43123", "127.0.0.1", "127.0.0.1:43124", "attacker.test"} {
		expectError(t, do(s, http.MethodGet, "/api/entries", "", a.opts(withHost(host))...), http.StatusMisdirectedRequest, "bad_host")
		expectError(t, do(s, http.MethodGet, "/", "", withHost(host)), http.StatusMisdirectedRequest, "bad_host")
	}
}

func TestCrossOriginRequestsRefused(t *testing.T) {
	s, _, _ := newTestServer(t)
	a := login(t, s)
	capability := launchCapability(t, s)
	expectError(t, do(s, http.MethodPost, "/api/session", `{"capability":"`+capability+`"}`, withHeader("Origin", "https://evil.example")), http.StatusForbidden, "cross_origin")
	expectError(t, do(s, http.MethodPost, "/api/session", `{"capability":"`+capability+`"}`, withoutHeader("Origin")), http.StatusForbidden, "cross_origin")
	expectError(t, do(s, http.MethodPost, "/api/session", `{"capability":"`+capability+`"}`, withHeader("Origin", "null")), http.StatusForbidden, "cross_origin")
	expectError(t, do(s, http.MethodGet, "/api/entries", "", a.opts(withHeader("Sec-Fetch-Site", "cross-site"))...), http.StatusForbidden, "cross_origin")
	expectError(t, do(s, http.MethodGet, "/api/entries", "", a.opts(withHeader("Sec-Fetch-Site", "same-site"))...), http.StatusForbidden, "cross_origin")
	expectError(t, do(s, http.MethodGet, "/api/entries", "", a.opts(withHeader("Origin", "http://localhost:43123"))...), http.StatusForbidden, "cross_origin")
	expectError(t, do(s, http.MethodPost, "/api/generate", `{"length":20,"symbols":true}`, a.opts(withHeader("Origin", "https://evil.example"))...), http.StatusForbidden, "cross_origin")
	expectError(t, do(s, http.MethodGet, "/", "", withHeader("Sec-Fetch-Site", "cross-site")), http.StatusForbidden, "cross_origin")
	if w := do(s, http.MethodPost, "/api/session", `{"capability":"`+capability+`"}`); w.Code != http.StatusOK {
		t.Fatalf("refused requests consumed the capability: %d", w.Code)
	}
}

func TestNoCORS(t *testing.T) {
	s, _, _ := newTestServer(t)
	a := login(t, s)
	w := do(s, http.MethodOptions, "/api/entries", "", a.opts(withHeader("Access-Control-Request-Method", "GET"))...)
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("preflight status %d", w.Code)
	}
	for _, path := range []string{"/api/entries", "/api/status"} {
		w := do(s, http.MethodGet, path, "", a.opts()...)
		for k := range w.Header() {
			if strings.HasPrefix(strings.ToLower(k), "access-control-") {
				t.Errorf("%s sent CORS header %s", path, k)
			}
		}
	}
}

func TestUnauthenticatedRequestsRefused(t *testing.T) {
	s, f, _ := newTestServer(t)
	expectError(t, do(s, http.MethodGet, "/api/entries", ""), http.StatusUnauthorized, "unauthorized")
	expectError(t, do(s, http.MethodGet, "/api/status", ""), http.StatusUnauthorized, "unauthorized")
	expectError(t, do(s, http.MethodGet, "/api/status", "", withHeader("Cookie", cookieName+"=forged")), http.StatusUnauthorized, "unauthorized")
	for _, path := range []string{"/api/fields", "/api/copy", "/api/edit", "/api/delete", "/api/generate", "/api/lock"} {
		expectError(t, do(s, http.MethodPost, path, `{"id":"aaa111"}`), http.StatusUnauthorized, "unauthorized")
	}
	if f.releases != 0 || len(f.deleted) != 0 {
		t.Fatal("unauthenticated request reached the backend")
	}
}

func TestCSRFRequiredForActions(t *testing.T) {
	s, f, _ := newTestServer(t)
	a := login(t, s)
	cookie := withHeader("Cookie", cookieName+"="+a.cookie)
	for _, path := range []string{"/api/fields", "/api/copy", "/api/edit", "/api/create", "/api/update", "/api/delete", "/api/generate", "/api/lock"} {
		expectError(t, do(s, http.MethodPost, path, `{}`, cookie), http.StatusForbidden, "csrf")
		expectError(t, do(s, http.MethodPost, path, `{}`, cookie, withHeader(csrfHeader, "wrong")), http.StatusForbidden, "csrf")
	}
	if f.releases != 0 {
		t.Fatal("request without CSRF reached the backend")
	}
}

func TestRequestBodyValidation(t *testing.T) {
	s, _, _ := newTestServer(t)
	a := login(t, s)
	expectError(t, do(s, http.MethodPost, "/api/generate", `{"length":20}`, a.opts(withHeader("Content-Type", "text/plain"))...), http.StatusUnsupportedMediaType, "content_type")
	expectError(t, do(s, http.MethodPost, "/api/generate", `{"length":20}`, a.opts(withoutHeader("Content-Type"))...), http.StatusUnsupportedMediaType, "content_type")
	expectError(t, do(s, http.MethodPost, "/api/generate", `{"length":20,"extra":1}`, a.opts()...), http.StatusBadRequest, "invalid")
	expectError(t, do(s, http.MethodPost, "/api/generate", `{"length":20}{}`, a.opts()...), http.StatusBadRequest, "invalid")
	expectError(t, do(s, http.MethodPost, "/api/generate", `{"length":20.5}`, a.opts()...), http.StatusBadRequest, "invalid")
	expectError(t, do(s, http.MethodPost, "/api/generate", `not json`, a.opts()...), http.StatusBadRequest, "invalid")
	expectError(t, do(s, http.MethodPost, "/api/fields", `{"id":"`+strings.Repeat("a", smallBody)+`"}`, a.opts()...), http.StatusRequestEntityTooLarge, "too_large")
	expectError(t, do(s, http.MethodPost, "/api/create", `{"kind":"secret","resource":"x","account":"","fields":{"v":"`+strings.Repeat("a", largeBody)+`"}}`, a.opts()...), http.StatusRequestEntityTooLarge, "too_large")
	expectError(t, do(s, http.MethodPost, "/api/generate?x=1", `{"length":20}`, a.opts()...), http.StatusBadRequest, "invalid")
	expectError(t, do(s, http.MethodGet, "/api/generate", "", a.opts()...), http.StatusMethodNotAllowed, "method")
	expectError(t, do(s, http.MethodPost, "/api/unknown", `{}`, a.opts()...), http.StatusNotFound, "not_found")
}

func TestEntriesAreMetadataOnly(t *testing.T) {
	s, f, _ := newTestServer(t)
	a := login(t, s)
	w := do(s, http.MethodGet, "/api/entries", "", a.opts()...)
	if w.Code != http.StatusOK {
		t.Fatalf("entries: %d %s", w.Code, w.Body)
	}
	if strings.Contains(w.Body.String(), "synthetic") {
		t.Fatal("entries leaked secret values")
	}
	var got []entry
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].ID != "aaa111" || got[0].Kind != "login" || got[0].Resource != "https://example.com" || got[0].Account != "alice" || got[0].UpdatedAt == "" {
		t.Fatalf("entries = %+v", got)
	}
	if got[2].Kind != "login" {
		t.Fatalf("legacy entry kind = %q", got[2].Kind)
	}
	if f.releases != 0 {
		t.Fatal("listing released secrets")
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("entries are cacheable")
	}
}

func TestFieldsReturnsNamesOnlyAndReleasesFreshly(t *testing.T) {
	s, f, _ := newTestServer(t)
	a := login(t, s)
	for i := 1; i <= 2; i++ {
		w := do(s, http.MethodPost, "/api/fields", `{"id":"bbb222"}`, a.opts()...)
		if w.Code != http.StatusOK {
			t.Fatalf("fields: %d %s", w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "synthetic") {
			t.Fatal("field discovery leaked values")
		}
		var got struct {
			Fields []string `json:"fields"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got.Fields, []string{"token", "url"}) {
			t.Fatalf("fields = %v", got.Fields)
		}
		if f.releases != i {
			t.Fatalf("releases = %d, want a fresh release per call", f.releases)
		}
	}
}

func TestCopyReturnsOnlySelectedField(t *testing.T) {
	s, f, _ := newTestServer(t)
	a := login(t, s)
	w := do(s, http.MethodPost, "/api/copy", `{"id":"bbb222","field":"token"}`, a.opts()...)
	if w.Code != http.StatusOK {
		t.Fatalf("copy: %d %s", w.Code, w.Body)
	}
	var got map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got["value"] != "synthetic-token-xyz" {
		t.Fatalf("copy = %v", got)
	}
	expectError(t, do(s, http.MethodPost, "/api/copy", `{"id":"bbb222","field":"missing"}`, a.opts()...), http.StatusNotFound, "field_not_found")
	expectError(t, do(s, http.MethodPost, "/api/copy", `{"id":"bbb222","field":""}`, a.opts()...), http.StatusBadRequest, "invalid")
	expectError(t, do(s, http.MethodPost, "/api/copy", `{"id":"../x","field":"token"}`, a.opts()...), http.StatusBadRequest, "invalid")
	expectError(t, do(s, http.MethodPost, "/api/copy", `{"id":"zzz999","field":"token"}`, a.opts()...), http.StatusNotFound, "not_found")
	if f.releases != 3 {
		t.Fatalf("releases = %d", f.releases)
	}
}

func TestEditReturnsAllFields(t *testing.T) {
	s, _, _ := newTestServer(t)
	a := login(t, s)
	w := do(s, http.MethodPost, "/api/edit", `{"id":"aaa111"}`, a.opts()...)
	var got struct {
		Fields map[string]string `json:"fields"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Fields["username"] != "alice" || got.Fields["password"] != "synthetic-pass-123" {
		t.Fatalf("edit = %v", got.Fields)
	}
}

func TestReleaseFailuresMapToSafeErrors(t *testing.T) {
	s, f, _ := newTestServer(t)
	a := login(t, s)
	f.releaseErr = errors.New("denied")
	expectError(t, do(s, http.MethodPost, "/api/copy", `{"id":"aaa111","field":"password"}`, a.opts()...), http.StatusForbidden, "denied")
	f.releaseErr = errors.New("timeout")
	expectError(t, do(s, http.MethodPost, "/api/copy", `{"id":"aaa111","field":"password"}`, a.opts()...), http.StatusGatewayTimeout, "timeout")
	f.releaseErr = errors.New("dek decrypt: internal detail")
	w := do(s, http.MethodPost, "/api/copy", `{"id":"aaa111","field":"password"}`, a.opts()...)
	expectError(t, w, http.StatusBadGateway, "failed")
	if strings.Contains(w.Body.String(), "internal detail") {
		t.Fatal("internal error detail returned to the browser")
	}
}

func TestCreate(t *testing.T) {
	s, f, _ := newTestServer(t)
	a := login(t, s)
	w := do(s, http.MethodPost, "/api/create", `{"kind":"secret","resource":"api/new","account":"ops","fields":{"token":"synthetic"}}`, a.opts()...)
	if w.Code != http.StatusOK {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	var got entry
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != "new444" || got.Kind != "secret" || got.Resource != "api/new" || got.Account != "ops" {
		t.Fatalf("create = %+v", got)
	}
	if strings.Contains(w.Body.String(), "synthetic") {
		t.Fatal("create echoed secret values")
	}
	w = do(s, http.MethodPost, "/api/create", `{"kind":"login","resource":"https://example.com:443/","account":"","fields":{"username":"bob","password":"pw"}}`, a.opts()...)
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Resource != "https://example.com" || got.Account != "bob" {
		t.Fatalf("login create = %d %+v", w.Code, got)
	}
	if len(f.created) != 2 {
		t.Fatalf("created = %d", len(f.created))
	}
}

func TestCreateValidation(t *testing.T) {
	s, f, _ := newTestServer(t)
	a := login(t, s)
	for _, body := range []string{
		`{"kind":"note","resource":"x","account":"","fields":{"a":"b"}}`,
		`{"kind":"login","resource":"not a url","account":"","fields":{"username":"u","password":"p"}}`,
		`{"kind":"login","resource":"https://example.com","account":"","fields":{"username":"u"}}`,
		`{"kind":"login","resource":"https://example.com","account":"","fields":{"username":"u","password":"p","otp":"x"}}`,
		`{"kind":"secret","resource":"api/x","account":"","fields":{}}`,
		`{"kind":"secret","resource":"Bad Name","account":"","fields":{"a":"b"}}`,
		`{"kind":"secret","resource":"api/x","account":"bad\u0007label","fields":{"a":"b"}}`,
		`{"kind":"secret","resource":"api/x","account":"","fields":{" a":"b"}}`,
		`{"kind":"ssh_key","resource":"keys/x","account":"","fields":{"private_key":"not a key"}}`,
	} {
		expectError(t, do(s, http.MethodPost, "/api/create", body, a.opts()...), http.StatusBadRequest, "invalid")
	}
	if len(f.created) != 0 {
		t.Fatal("invalid create reached the backend")
	}
	f.writeErr = &logins.ErrExists{CredentialID: "aaa111"}
	expectError(t, do(s, http.MethodPost, "/api/create", `{"kind":"secret","resource":"api/x","account":"","fields":{"a":"b"}}`, a.opts()...), http.StatusConflict, "exists")
}

func TestUpdate(t *testing.T) {
	s, f, _ := newTestServer(t)
	a := login(t, s)
	w := do(s, http.MethodPost, "/api/update", `{"id":"bbb222","resource":"","account":"team","fields":{"token":"synthetic-new"}}`, a.opts()...)
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "{}" {
		t.Fatalf("update: %d %s", w.Code, w.Body)
	}
	if !slices.Equal(f.updateArgs, []string{"bbb222", "", "team"}) || f.updated[0]["token"] != "synthetic-new" {
		t.Fatalf("update args %v %v", f.updateArgs, f.updated)
	}
	expectError(t, do(s, http.MethodPost, "/api/update", `{"id":"zzz999","resource":"","account":"","fields":{"a":"b"}}`, a.opts()...), http.StatusNotFound, "not_found")
	expectError(t, do(s, http.MethodPost, "/api/update", `{"id":"aaa111","resource":"","account":"","fields":{"username":"u"}}`, a.opts()...), http.StatusBadRequest, "invalid")
	expectError(t, do(s, http.MethodPost, "/api/update", `{"id":"aaa111","resource":"api/name","account":"","fields":{"username":"u","password":"p"}}`, a.opts()...), http.StatusBadRequest, "invalid")
	f.writeErr = vaultwrite.ErrDenied
	expectError(t, do(s, http.MethodPost, "/api/update", `{"id":"aaa111","resource":"","account":"","fields":{"username":"u","password":"p"}}`, a.opts()...), http.StatusForbidden, "denied")
	f.writeErr = &logins.ErrExists{CredentialID: "ccc333"}
	expectError(t, do(s, http.MethodPost, "/api/update", `{"id":"aaa111","resource":"","account":"","fields":{"username":"u","password":"p"}}`, a.opts()...), http.StatusConflict, "exists")
	if len(f.updated) != 1 {
		t.Fatalf("updates = %d; failures must not retry", len(f.updated))
	}
}

func TestDelete(t *testing.T) {
	s, f, _ := newTestServer(t)
	a := login(t, s)
	w := do(s, http.MethodPost, "/api/delete", `{"id":"aaa111"}`, a.opts()...)
	if w.Code != http.StatusOK || !slices.Equal(f.deleted, []string{"aaa111"}) {
		t.Fatalf("delete: %d %s %v", w.Code, w.Body, f.deleted)
	}
	expectError(t, do(s, http.MethodPost, "/api/delete", `{"id":""}`, a.opts()...), http.StatusBadRequest, "invalid")
	f.writeErr = errors.New("timeout")
	expectError(t, do(s, http.MethodPost, "/api/delete", `{"id":"aaa111"}`, a.opts()...), http.StatusGatewayTimeout, "timeout")
}

func TestGenerate(t *testing.T) {
	s, _, _ := newTestServer(t)
	a := login(t, s)
	w := do(s, http.MethodPost, "/api/generate", `{"length":24,"symbols":false}`, a.opts()...)
	var got struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Value) != 24 || strings.ContainsAny(got.Value, "!@#$%^&*-_=+.?") {
		t.Fatalf("generated %q", got.Value)
	}
	for _, body := range []string{`{"length":4,"symbols":true}`, `{"length":1000,"symbols":true}`, `{"symbols":true}`} {
		expectError(t, do(s, http.MethodPost, "/api/generate", body, a.opts()...), http.StatusBadRequest, "invalid")
	}
}

func TestSessionIdleExpiry(t *testing.T) {
	s, _, c := newTestServer(t)
	a := login(t, s)
	c.Advance(14 * time.Minute)
	if w := do(s, http.MethodGet, "/api/entries", "", a.opts()...); w.Code != http.StatusOK {
		t.Fatalf("active session expired: %d", w.Code)
	}
	c.Advance(16 * time.Minute)
	expectError(t, do(s, http.MethodGet, "/api/entries", "", a.opts()...), http.StatusUnauthorized, "unauthorized")
}

func TestNewLaunchReplacesSession(t *testing.T) {
	s, _, _ := newTestServer(t)
	first := login(t, s)
	second := login(t, s)
	expectError(t, do(s, http.MethodGet, "/api/entries", "", first.opts()...), http.StatusUnauthorized, "unauthorized")
	if w := do(s, http.MethodGet, "/api/entries", "", second.opts()...); w.Code != http.StatusOK {
		t.Fatalf("second session: %d", w.Code)
	}
}

func TestLockEndsSession(t *testing.T) {
	s, _, _ := newTestServer(t)
	a := login(t, s)
	if w := do(s, http.MethodPost, "/api/lock", `{}`, a.opts()...); w.Code != http.StatusOK {
		t.Fatalf("lock: %d %s", w.Code, w.Body)
	}
	expectError(t, do(s, http.MethodGet, "/api/status", "", a.opts()...), http.StatusUnauthorized, "unauthorized")
}

func TestSecurityHeaders(t *testing.T) {
	s, _, _ := newTestServer(t)
	a := login(t, s)
	for _, w := range []*httptest.ResponseRecorder{
		do(s, http.MethodGet, "/", ""),
		do(s, http.MethodGet, "/assets/app.js", ""),
		do(s, http.MethodGet, "/api/entries", "", a.opts()...),
		do(s, http.MethodGet, "/api/entries", ""),
	} {
		h := w.Header()
		if !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") || !strings.Contains(h.Get("Content-Security-Policy"), "script-src 'self'") {
			t.Errorf("CSP = %q", h.Get("Content-Security-Policy"))
		}
		if h.Get("Cache-Control") != "no-store" || h.Get("Referrer-Policy") != "no-referrer" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("X-Frame-Options") != "DENY" {
			t.Errorf("headers = %v", h)
		}
	}
}

func TestStaticAssets(t *testing.T) {
	s, _, _ := newTestServer(t)
	w := do(s, http.MethodGet, "/", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<title>vault</title>") || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("index: %d %s", w.Code, w.Body)
	}
	if w := do(s, http.MethodGet, "/entries/abc", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "vault") {
		t.Fatalf("SPA fallback: %d", w.Code)
	}
	if w := do(s, http.MethodGet, "/assets/app.js", ""); w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Type"), "javascript") {
		t.Fatalf("js: %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	expectError(t, do(s, http.MethodGet, "/assets/missing.js", ""), http.StatusNotFound, "not_found")
	expectError(t, do(s, http.MethodGet, "/.hidden", ""), http.StatusNotFound, "not_found")
	expectError(t, do(s, http.MethodPost, "/", `{}`), http.StatusMethodNotAllowed, "method")
	if w := do(s, http.MethodGet, "/", "", withHeader("Sec-Fetch-Site", "none")); w.Code != http.StatusOK {
		t.Fatalf("direct navigation refused: %d", w.Code)
	}
}

func TestAssetsMustBeStaged(t *testing.T) {
	if _, err := DirAssets(fstest.MapFS{"assets/app.js": {Data: []byte("x")}}); !errors.Is(err, ErrAssetsNotStaged) {
		t.Fatalf("err = %v", err)
	}
	if _, err := DirAssets(testAssets()); err != nil {
		t.Fatal(err)
	}
	if _, err := checkAssets(fstest.MapFS{".gitignore": {Data: []byte("/dist/\n")}}, "web/dist"); !errors.Is(err, ErrAssetsNotStaged) {
		t.Fatalf("err = %v", err)
	}
}

func startReal(t *testing.T, f *fakeBackend) (*Server, *httptest.Server) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{Backend: f, Assets: testAssets(), Addr: ln.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(s)
	ts.Listener.Close()
	ts.Listener = ln
	ts.Start()
	t.Cleanup(func() {
		s.Close()
		ts.Close()
	})
	return s, ts
}

func realDo(ctx context.Context, s *Server, method, path, body string, a authed) (*http.Response, error) {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r, err := http.NewRequestWithContext(ctx, method, s.Origin()+path, rd)
	if err != nil {
		return nil, err
	}
	if method == http.MethodPost {
		r.Header.Set("Origin", s.Origin())
		r.Header.Set("Content-Type", "application/json")
	}
	if a.cookie != "" {
		r.Header.Set("Cookie", cookieName+"="+a.cookie)
		r.Header.Set(csrfHeader, a.csrf)
	}
	return http.DefaultClient.Do(r)
}

func realLogin(t *testing.T, s *Server) authed {
	t.Helper()
	u, err := s.IssueLaunch()
	if err != nil {
		t.Fatal(err)
	}
	_, capability, _ := strings.Cut(u, "#launch=")
	resp, err := realDo(context.Background(), s, http.MethodPost, "/api/session", `{"capability":"`+capability+`"}`, authed{})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var a authed
	for _, c := range resp.Cookies() {
		if c.Name == cookieName {
			a.cookie = c.Value
		}
	}
	resp, err = realDo(context.Background(), s, http.MethodGet, "/api/status", "", a)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var st statusResponse
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	a.csrf = st.CSRFToken
	return a
}

func waitStarted(t *testing.T, f *fakeBackend) {
	t.Helper()
	select {
	case <-f.started:
	case <-time.After(5 * time.Second):
		t.Fatal("backend operation did not start")
	}
}

func waitCancelled(t *testing.T, f *fakeBackend) {
	t.Helper()
	select {
	case err := <-f.ctxErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("backend context ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("backend did not observe cancellation")
	}
}

func TestClientAbortCancelsRelease(t *testing.T) {
	f := newFake()
	f.block = true
	s, _ := startReal(t, f)
	a := realLogin(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		resp, err := realDo(ctx, s, http.MethodPost, "/api/copy", `{"id":"aaa111","field":"password"}`, a)
		if resp != nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if strings.Contains(string(body), "late-synthetic-secret") {
				err = errors.New("cancelled request delivered plaintext")
			}
		}
		done <- err
	}()
	waitStarted(t, f)
	cancel()
	waitCancelled(t, f)
	if err := <-done; err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("client result = %v", err)
	}
}

func TestOneSensitiveOperationPerSession(t *testing.T) {
	f := newFake()
	f.block = true
	s, _ := startReal(t, f)
	a := realLogin(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		resp, err := realDo(ctx, s, http.MethodPost, "/api/fields", `{"id":"bbb222"}`, a)
		if err == nil {
			resp.Body.Close()
		}
	}()
	waitStarted(t, f)
	resp, err := realDo(context.Background(), s, http.MethodPost, "/api/copy", `{"id":"aaa111","field":"password"}`, a)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("concurrent operation status %d", resp.StatusCode)
	}
	resp, err = realDo(context.Background(), s, http.MethodGet, "/api/entries", "", a)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("metadata blocked by pending operation: %d", resp.StatusCode)
	}
	cancel()
	waitCancelled(t, f)
	<-done
}

func TestLockCancelsPendingOperation(t *testing.T) {
	f := newFake()
	f.block = true
	s, _ := startReal(t, f)
	a := realLogin(t, s)
	type result struct {
		status int
		body   string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := realDo(context.Background(), s, http.MethodPost, "/api/edit", `{"id":"aaa111"}`, a)
		if err != nil {
			done <- result{err: err}
			return
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		done <- result{status: resp.StatusCode, body: string(body)}
	}()
	waitStarted(t, f)
	resp, err := realDo(context.Background(), s, http.MethodPost, "/api/lock", `{}`, a)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	waitCancelled(t, f)
	r := <-done
	if r.err != nil || r.status != http.StatusUnauthorized || strings.Contains(r.body, "late-synthetic-secret") {
		t.Fatalf("pending edit after lock = %+v", r)
	}
}
