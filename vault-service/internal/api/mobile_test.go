package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vault-service/internal/approval"
	"vault-service/internal/model"
)

// mobileReq describes one signed mobile read request. Empty fields take
// defaults: GET, current timestamp, random 16-byte nonce, the pixel's device
// ID, and a signature by px.
type mobileReq struct {
	method    string
	rawURL    string // path + optional query, relative to the test server
	ts        time.Time
	nonce     []byte
	nonceText string // optional override, signed verbatim
	deviceID  string
	key       *ecdsa.PrivateKey
	extraHdrs map[string]string
}

func (m *mobileReq) sign(t *testing.T, px *pixel) {
	t.Helper()
	if m.method == "" {
		m.method = http.MethodGet
	}
	if m.ts.IsZero() {
		m.ts = time.Now()
	}
	if m.nonce == nil {
		m.nonce = make([]byte, mobileNonceSize)
		if _, err := rand.Read(m.nonce); err != nil {
			t.Fatal(err)
		}
	}
	if m.deviceID == "" {
		m.deviceID = px.deviceID
	}
	if m.key == nil {
		m.key = px.priv
	}
	u, err := url.Parse(m.rawURL)
	if err != nil {
		t.Fatal(err)
	}
	tsStr := m.ts.UTC().Format(time.RFC3339)
	nonceStr := m.nonceText
	if nonceStr == "" {
		nonceStr = base64.RawURLEncoding.EncodeToString(m.nonce)
	}
	canonical := mobileCanonical(m.method, u.Path, u.RawQuery, tsStr, nonceStr, m.deviceID)
	digest := sha256.Sum256(canonical)
	sig, err := ecdsa.SignASN1(rand.Reader, m.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	m.extraHdrs = map[string]string{
		"X-UA-Device-Id": m.deviceID,
		"X-UA-Timestamp": tsStr,
		"X-UA-Nonce":     nonceStr,
		"X-UA-Signature": base64.RawURLEncoding.EncodeToString(sig),
	}
}

func doMobile(t *testing.T, srv *httptest.Server, m *mobileReq, px *pixel, body []byte) *http.Response {
	t.Helper()
	m.sign(t, px)
	req, err := http.NewRequest(m.method, srv.URL+m.rawURL, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range m.extraHdrs {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// serveSignedMobile exercises the top-level handler without following redirects.
func serveSignedMobile(t *testing.T, h http.Handler, m *mobileReq, px *pixel, prepare func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	m.sign(t, px)
	r := httptest.NewRequest(m.method, m.rawURL, nil)
	for k, v := range m.extraHdrs {
		r.Header.Set(k, v)
	}
	if prepare != nil {
		prepare(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func seedCredential(t *testing.T, srv *httptest.Server, in model.CredentialPackageInput) {
	t.Helper()
	if resp := send(t, http.MethodPost, srv.URL+"/v1/credentials", in); resp.StatusCode != http.StatusCreated {
		t.Fatalf("seed create: %d", resp.StatusCode)
	}
}

func TestMobileListAndGet(t *testing.T) {
	px := newPixel(t)
	srv, _ := approvalServer(t, px)
	in := v3Input(t, "", "https://github.com", "me")
	seedCredential(t, srv, in)

	resp := doMobile(t, srv, &mobileReq{rawURL: "/v1/mobile/credentials"}, px, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("mobile list: %d", resp.StatusCode)
	}
	var list []model.CredentialMeta
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].CredentialID != in.CredentialID {
		t.Fatalf("list: %+v", list)
	}
	// Metadata must not leak secret fields.
	b, _ := json.Marshal(list[0])
	for _, secret := range []string{"ciphertext", "wrapped_dek", "cipher_nonce"} {
		if bytes.Contains(b, []byte(secret)) {
			t.Fatalf("metadata leaks %s: %s", secret, b)
		}
	}

	resp = doMobile(t, srv, &mobileReq{rawURL: "/v1/mobile/credentials/" + in.CredentialID}, px, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("mobile get: %d", resp.StatusCode)
	}
	var pkg model.CredentialPackage
	if err := json.NewDecoder(resp.Body).Decode(&pkg); err != nil {
		t.Fatal(err)
	}
	if pkg.CredentialID != in.CredentialID || pkg.Ciphertext != in.Ciphertext {
		t.Fatalf("package: %+v", pkg)
	}

	// Signed query filter works.
	resp = doMobile(t, srv, &mobileReq{rawURL: "/v1/mobile/credentials?resource=https%3A%2F%2Fgithub.com&kind=login"}, px, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("filtered list: %d", resp.StatusCode)
	}
	list = nil
	_ = json.NewDecoder(resp.Body).Decode(&list)
	if len(list) != 1 {
		t.Fatalf("filtered list: %+v", list)
	}
}

// sendSigned performs m against srv and returns the status code.
func sendSigned(t *testing.T, srv *httptest.Server, m *mobileReq, px *pixel) int {
	t.Helper()
	m.sign(t, px)
	req, err := http.NewRequest(m.method, srv.URL+m.rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range m.extraHdrs {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestMobileRejectsTampering(t *testing.T) {
	px := newPixel(t)
	srv, _ := approvalServer(t, px)
	in := v3Input(t, "", "https://github.com", "")
	seedCredential(t, srv, in)

	// Signature over one query but request sent with another (query binding).
	m := &mobileReq{rawURL: "/v1/mobile/credentials?kind=login"}
	m.sign(t, px)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/mobile/credentials?kind=secret", nil)
	for k, v := range m.extraHdrs {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tampered query: %d", resp.StatusCode)
	}

	// Signature over the list path but request sent to the package path.
	m = &mobileReq{rawURL: "/v1/mobile/credentials"}
	m.sign(t, px)
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/v1/mobile/credentials/"+in.CredentialID, nil)
	for k, v := range m.extraHdrs {
		req.Header.Set(k, v)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tampered path: %d", resp.StatusCode)
	}

	// Timestamp header changed after signing.
	m = &mobileReq{rawURL: "/v1/mobile/credentials"}
	m.sign(t, px)
	req, _ = http.NewRequest(http.MethodGet, srv.URL+m.rawURL, nil)
	for k, v := range m.extraHdrs {
		if k == "X-UA-Timestamp" {
			v = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
		}
		req.Header.Set(k, v)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tampered timestamp: %d", resp.StatusCode)
	}

	// Garbage signature.
	m = &mobileReq{rawURL: "/v1/mobile/credentials"}
	m.sign(t, px)
	req, _ = http.NewRequest(http.MethodGet, srv.URL+m.rawURL, nil)
	for k, v := range m.extraHdrs {
		if k == "X-UA-Signature" {
			v = base64.RawURLEncoding.EncodeToString([]byte("not-a-signature"))
		}
		req.Header.Set(k, v)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad signature: %d", resp.StatusCode)
	}

	// Signature made over a different method.
	m = &mobileReq{method: http.MethodPost, rawURL: "/v1/mobile/credentials"}
	m.sign(t, px)
	req, _ = http.NewRequest(http.MethodGet, srv.URL+m.rawURL, nil)
	for k, v := range m.extraHdrs {
		req.Header.Set(k, v)
	}
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("method mismatch: %d", resp.StatusCode)
	}
}

func TestMobileRejectsForeignKeyAndDevice(t *testing.T) {
	px := newPixel(t)
	foreign := newPixel(t)
	srv, _ := approvalServer(t, px)

	// Signed by a different key but claiming the trusted device ID.
	m := &mobileReq{rawURL: "/v1/mobile/credentials", key: foreign.priv}
	if code := sendSigned(t, srv, m, px); code != http.StatusUnauthorized {
		t.Fatalf("foreign key: %d", code)
	}

	// Signed by the trusted key but a foreign device ID.
	m = &mobileReq{rawURL: "/v1/mobile/credentials", deviceID: foreign.deviceID}
	if code := sendSigned(t, srv, m, px); code != http.StatusUnauthorized {
		t.Fatalf("foreign device: %d", code)
	}
}

func TestMobileReplayRejected(t *testing.T) {
	px := newPixel(t)
	srv, _ := approvalServer(t, px)

	m := &mobileReq{rawURL: "/v1/mobile/credentials"}
	m.sign(t, px)
	send := func() int {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+m.rawURL, nil)
		for k, v := range m.extraHdrs {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	if code := send(); code != http.StatusOK {
		t.Fatalf("first use: %d", code)
	}
	if code := send(); code != http.StatusUnauthorized {
		t.Fatalf("replay: %d", code)
	}
}

func TestMobileTimestampWindow(t *testing.T) {
	px := newPixel(t)
	srv, _ := approvalServer(t, px)

	for _, skew := range []time.Duration{-6 * time.Minute, 6 * time.Minute} {
		m := &mobileReq{rawURL: "/v1/mobile/credentials", ts: time.Now().Add(skew)}
		if code := sendSigned(t, srv, m, px); code != http.StatusUnauthorized {
			t.Fatalf("skew %v: %d", skew, code)
		}
	}
	// Near the edge of the window is accepted.
	m := &mobileReq{rawURL: "/v1/mobile/credentials", ts: time.Now().Add(-4*time.Minute - 30*time.Second)}
	if code := sendSigned(t, srv, m, px); code != http.StatusOK {
		t.Fatalf("in-window: %d", code)
	}
}

func TestMobileNonceFormat(t *testing.T) {
	px := newPixel(t)
	srv, _ := approvalServer(t, px)

	// Wrong size.
	m := &mobileReq{rawURL: "/v1/mobile/credentials", nonce: make([]byte, 8)}
	if code := sendSigned(t, srv, m, px); code != http.StatusUnauthorized {
		t.Fatalf("short nonce: %d", code)
	}

	canonical := base64.RawURLEncoding.EncodeToString(make([]byte, mobileNonceSize))
	for name, nonce := range map[string]string{
		"padding":         canonical + "=",
		"trailing bits":   canonical[:len(canonical)-1] + "B",
		"newline":         canonical[:5] + "\n" + canonical[5:],
		"carriage return": canonical[:5] + "\r" + canonical[5:],
		"wrong alphabet":  canonical[:len(canonical)-1] + "+",
	} {
		t.Run(name, func(t *testing.T) {
			m := &mobileReq{rawURL: mobileListPath, nonceText: nonce}
			w := serveSignedMobile(t, srv.Config.Handler, m, px, nil)
			if w.Code != http.StatusUnauthorized || !bytes.Contains(w.Body.Bytes(), []byte(errMobileNonce.Error())) {
				t.Fatalf("nonce format: %d %s", w.Code, w.Body)
			}
		})
	}
	if code := sendSigned(t, srv, &mobileReq{rawURL: mobileListPath, nonceText: canonical}, px); code != http.StatusOK {
		t.Fatalf("canonical nonce: %d", code)
	}
}

func TestMobileRejectsNonGetBodyAndUnknownPath(t *testing.T) {
	px := newPixel(t)
	srv, _ := approvalServer(t, px)

	// POST is refused even when correctly signed.
	m := &mobileReq{method: http.MethodPost, rawURL: "/v1/mobile/credentials"}
	if resp := doMobile(t, srv, m, px, []byte("{}")); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", resp.StatusCode)
	}

	// GET with a body is refused.
	m = &mobileReq{rawURL: "/v1/mobile/credentials"}
	if resp := doMobile(t, srv, m, px, []byte("{}")); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("GET with body: %d", resp.StatusCode)
	}

	// Unknown mobile paths.
	m = &mobileReq{rawURL: "/v1/mobile/credentials/a/b"}
	if code := sendSigned(t, srv, m, px); code != http.StatusNotFound {
		t.Fatalf("deep path: %d", code)
	}
	m = &mobileReq{rawURL: "/v1/mobile/other"}
	if code := sendSigned(t, srv, m, px); code != http.StatusNotFound {
		t.Fatalf("unknown path: %d", code)
	}

	// Bearer token alone does not open mobile endpoints.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/mobile/credentials", nil)
	req.Header.Set("Authorization", "Bearer test-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bearer on mobile: %d", resp.StatusCode)
	}
}

func TestMobileRequiresApprover(t *testing.T) {
	srv, _ := approvalServer(t, nil)
	// Without the approver key there is no device to sign as; every request is
	// refused before signature checks.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/mobile/credentials", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("no approver: %d", resp.StatusCode)
	}
}

func checkMobileResponse(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Location") != "" {
		t.Fatalf("want status %d, no-store, and no redirect; got %d %v %s", status, w.Code, w.Header(), w.Body)
	}
}

func TestMobileReplayCacheCapacity(t *testing.T) {
	px := newPixel(t)
	_, db := approvalServer(t, nil)
	verifier, err := approval.NewVerifier(px.spki)
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(db, "test-token", verifier)
	h := s.Handler()
	now := time.Now()
	first := &mobileReq{rawURL: mobileListPath, ts: now.Add(-time.Minute)}
	checkMobileResponse(t, serveSignedMobile(t, h, first, px, nil), http.StatusOK)
	// Leave the first real nonce as the earliest live entry (the old eviction target).
	for i := 1; i < mobileNonceCapacity; i++ {
		s.nonces.seen[fmt.Sprint(i)] = now.Add(mobileTimestampSkew)
	}
	fresh := &mobileReq{rawURL: mobileListPath}
	checkMobileResponse(t, serveSignedMobile(t, h, fresh, px, nil), http.StatusServiceUnavailable)
	checkMobileResponse(t, serveSignedMobile(t, h, first, px, nil), http.StatusUnauthorized)
	if len(s.nonces.seen) != mobileNonceCapacity {
		t.Fatalf("cache size: %d", len(s.nonces.seen))
	}
	// Space can only be reclaimed from expired entries. The rejected nonce
	// wasn't consumed and remains usable once a slot opens.
	s.nonces.seen["1"] = now.Add(-time.Second)
	checkMobileResponse(t, serveSignedMobile(t, h, fresh, px, nil), http.StatusOK)
	checkMobileResponse(t, serveSignedMobile(t, h, first, px, nil), http.StatusUnauthorized)
}

func TestMobileRejectsNoncanonicalTargets(t *testing.T) {
	px := newPixel(t)
	srv, _ := approvalServer(t, px)
	h := srv.Config.Handler
	for _, target := range []string{
		"/v1/mobile", "/v1/mobile/", mobileListPath + "/", mobileListPath + "/.", mobileListPath + "/..",
		mobileListPath + "/%2e", mobileListPath + "/%2e%2e", mobileListPath + "/%0Aquery=abc",
		mobileListPath + "/%0D", mobileListPath + "/%61b", mobileListPath + "/ab%2Fcd",
		"/v1/%6dobile/credentials", "/v1/mobile%2Fcredentials", "/v1//mobile/credentials",
		"/v1/./mobile/credentials", "/v1/mobile/../credentials", "/v1/mobile/%2e%2e/credentials",
	} {
		t.Run(target, func(t *testing.T) {
			checkMobileResponse(t, serveSignedMobile(t, h, &mobileReq{rawURL: target}, px, nil), http.StatusNotFound)
		})
	}
	checkMobileResponse(t, serveSignedMobile(t, h, &mobileReq{rawURL: mobileListPath + "?"}, px, nil), http.StatusBadRequest)
	for _, lineBreak := range []string{"\n", "\r"} {
		checkMobileResponse(t, serveSignedMobile(t, h, &mobileReq{rawURL: mobileListPath}, px, func(r *http.Request) {
			r.URL.RawQuery = "kind=login" + lineBreak + "timestamp=malformed"
		}), http.StatusBadRequest)
	}
}

func TestMobileAllowlistedKinds(t *testing.T) {
	px := newPixel(t)
	srv, _ := approvalServer(t, px)
	h := srv.Config.Handler
	login := v3Input(t, "", "https://github.com", "me")
	seedCredential(t, srv, login)
	byKind := map[string]model.CredentialPackageInput{model.KindLogin: login}
	for _, kind := range []string{model.KindSecret, model.KindSSHKey} {
		in := v3Input(t, "", "test/"+kind, "")
		in.Kind = kind
		seedCredential(t, srv, in)
		byKind[kind] = in
	}
	// Every allowlisted kind is listable explicitly and its package readable.
	for _, kind := range []string{model.KindLogin, model.KindSecret, model.KindSSHKey} {
		w := serveSignedMobile(t, h, &mobileReq{rawURL: mobileListPath + "?kind=" + kind}, px, nil)
		checkMobileResponse(t, w, http.StatusOK)
		var list []model.CredentialMeta
		if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list) != 1 || list[0].CredentialID != byKind[kind].CredentialID || list[0].Kind != kind {
			t.Fatalf("mobile list kind=%s: %+v, %v", kind, list, err)
		}
		checkMobileResponse(t, serveSignedMobile(t, h, &mobileReq{rawURL: mobileListPath + "/" + byKind[kind].CredentialID}, px, nil), http.StatusOK)
	}
	// One signed request may combine several allowlisted kinds.
	w := serveSignedMobile(t, h, &mobileReq{rawURL: mobileListPath + "?kind=login&kind=secret&kind=ssh_key"}, px, nil)
	checkMobileResponse(t, w, http.StatusOK)
	var all []model.CredentialMeta
	if err := json.Unmarshal(w.Body.Bytes(), &all); err != nil || len(all) != 3 {
		t.Fatalf("combined list: %+v, %v", all, err)
	}
	// Omitted or empty kind still defaults to login for old clients.
	for _, query := range []string{"", "?kind=", "?kind=login", "?origin=https%3A%2F%2Fgithub.com"} {
		w := serveSignedMobile(t, h, &mobileReq{rawURL: mobileListPath + query}, px, nil)
		checkMobileResponse(t, w, http.StatusOK)
		var list []model.CredentialMeta
		if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list) != 1 || list[0].CredentialID != login.CredentialID || list[0].Kind != model.KindLogin {
			t.Fatalf("mobile list: %+v, %v", list, err)
		}
	}
	// Kinds outside the allowlist are rejected.
	for _, query := range []string{"?kind=note", "?kind=login&kind=note", "?kind=LOGIN", "?kind=secret&kind=ssh_key&kind="} {
		w := serveSignedMobile(t, h, &mobileReq{rawURL: mobileListPath + query}, px, nil)
		if query == "?kind=secret&kind=ssh_key&kind=" {
			checkMobileResponse(t, w, http.StatusOK)
			continue
		}
		checkMobileResponse(t, w, http.StatusBadRequest)
	}
	checkMobileResponse(t, serveSignedMobile(t, h, &mobileReq{rawURL: mobileListPath, key: newPixel(t).priv}, px, nil), http.StatusUnauthorized)
}

func TestMobileWritesNeverReachDesktop(t *testing.T) {
	px := newPixel(t)
	srv, _ := approvalServer(t, px)
	h := srv.Config.Handler
	for _, tc := range []struct{ method, suffix string }{
		{http.MethodPost, ""}, {http.MethodPut, "/abcd"}, {http.MethodDelete, "/abcd"},
	} {
		// Even a valid mobile signature on a desktop write is not bearer auth.
		w := serveSignedMobile(t, h, &mobileReq{method: tc.method, rawURL: "/v1/credentials" + tc.suffix}, px, nil)
		if w.Code != http.StatusUnauthorized || w.Header().Get("Location") != "" {
			t.Fatalf("desktop %s: %d %v", tc.method, w.Code, w.Header())
		}
		// Neither a canonical mobile path nor one that the desktop mux would
		// clean into a mutation path may reach it, even with a valid bearer.
		for _, target := range []string{mobileListPath + tc.suffix, "/v1/mobile/../credentials" + tc.suffix} {
			w := serveSignedMobile(t, h, &mobileReq{method: tc.method, rawURL: target}, px, func(r *http.Request) {
				r.Header.Set("Authorization", "Bearer test-token")
			})
			checkMobileResponse(t, w, http.StatusMethodNotAllowed)
		}
	}
}

// TestMobileCanonicalFixture pins the signed byte string shared with the
// Android client.
func TestMobileCanonicalFixture(t *testing.T) {
	got := mobileCanonical("GET", "/v1/mobile/credentials", "kind=login&resource=https%3A%2F%2Fgithub.com",
		"2026-11-18T03:00:00Z", "AAAAAAAAAAAAAAAAAAAAAA", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	path := filepath.Join("..", "..", "..", "testdata", "contracts", "vault_mobile_read_canonical.txt")
	if os.Getenv("UPDATE_VECTORS") == "1" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("canonical mismatch:\n%s\nwant:\n%s", got, want)
	}
}

// TestDesktopWriteAuthUnchanged guards the bearer-token path: a mobile
// signature must not satisfy /v1/credentials, and the bearer token must not
// satisfy /v1/mobile/*.
func TestDesktopWriteAuthUnchanged(t *testing.T) {
	px := newPixel(t)
	srv, _ := approvalServer(t, px)

	m := &mobileReq{rawURL: "/v1/credentials"}
	m.sign(t, px)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+m.rawURL, nil)
	for k, v := range m.extraHdrs {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("mobile sig on desktop route: %d", resp.StatusCode)
	}

	resp = send(t, http.MethodGet, srv.URL+"/v1/credentials", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("desktop list: %d", resp.StatusCode)
	}
}
