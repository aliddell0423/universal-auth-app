package api

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"vault-service/internal/model"
	"vault-service/internal/store"
)

// Mobile read auth lets the Pixel phone read the vault directly, without the
// broker-issued bearer token that suits the desktop. Each request carries a
// signature from the same P-256 approval key pinned by VAULT_APPROVER_PUBLIC_KEY:
//
//	X-UA-Device-Id:  lowercase hex SHA-256 of the approver SPKI DER
//	X-UA-Timestamp:  RFC3339, within five minutes of server time
//	X-UA-Nonce:      unpadded Base64URL of 16 random bytes, single-use
//	X-UA-Signature:  unpadded Base64URL of an ASN.1 ECDSA/SHA-256 signature
//	                over mobileCanonical(...)
//
// Only two read-only routes exist:
//
//	GET /v1/mobile/credentials          login metadata (optional resource filter)
//	GET /v1/mobile/credentials/{id}     one encrypted login package
//
// The canonical byte string is pinned by
// testdata/contracts/vault_mobile_read_canonical.txt.
const (
	mobileListPath      = "/v1/mobile/credentials"
	mobileTimestampSkew = 5 * time.Minute
	mobileNonceSize     = 16
	// mobileNonceCapacity bounds the in-process replay cache. Entries expire
	// exactly mobileTimestampSkew after the signed timestamp, so a nonce can
	// never be reused while its signature is still valid.
	mobileNonceCapacity = 8192
)

// mobileKinds is the explicit allowlist of credential kinds a signed mobile
// client may read. A list request that omits kind still defaults to login for
// older clients; the shared UI names each kind explicitly.
var mobileKinds = map[string]bool{
	model.KindLogin:  true,
	model.KindSecret: true,
	model.KindSSHKey: true,
}

// mobileCanonical encodes the fields after validation by verifyMobileRequest.
// That validation disallows line breaks in the decoded path and raw query;
// the other fields are constrained by the method and auth header checks.
func mobileCanonical(method, path, rawQuery, timestamp, nonce, deviceID string) []byte {
	var b bytes.Buffer
	b.WriteString("universal-auth:vault-mobile-read:v1\n")
	fmt.Fprintf(&b, "method=%s\n", method)
	fmt.Fprintf(&b, "path=%s\n", path)
	fmt.Fprintf(&b, "query=%s\n", rawQuery)
	fmt.Fprintf(&b, "timestamp=%s\n", timestamp)
	fmt.Fprintf(&b, "nonce=%s\n", nonce)
	fmt.Fprintf(&b, "device_id=%s\n", deviceID)
	return b.Bytes()
}

// nonceCache is an in-process, capacity-bounded set of consumed mobile
// nonces. Nothing is persisted and no request data is logged.
type nonceCache struct {
	mu   sync.Mutex
	seen map[string]time.Time // nonce -> expiry
}

func newNonceCache() *nonceCache {
	return &nonceCache{seen: make(map[string]time.Time)}
}

// consume atomically checks and records a nonce. Never evict a live entry to
// make room: doing so would make its still-valid signed request replayable.
func (c *nonceCache) consume(nonce string, expiry time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if !expiry.After(now) {
		return errMobileTimestamp
	}
	if c.seen[nonce].After(now) {
		return errMobileReplay
	}
	if len(c.seen) >= mobileNonceCapacity {
		for k, exp := range c.seen {
			if !exp.After(now) {
				delete(c.seen, k)
			}
		}
		if len(c.seen) >= mobileNonceCapacity {
			return errMobileNonceCapacity
		}
	}
	c.seen[nonce] = expiry
	return nil
}

var (
	errMobileNotConfigured = errors.New("mobile read auth is not configured")
	errMobileMethod        = errors.New("mobile endpoints are read-only; use GET")
	errMobilePath          = errors.New("unknown mobile endpoint")
	errMobileQuery         = errors.New("invalid mobile query string")
	errMobileNonceCapacity = errors.New("mobile replay cache is full")
	errMobileBody          = errors.New("mobile endpoints do not accept a request body")
	errMobileHeaders       = errors.New("missing mobile auth headers")
	errMobileTimestamp     = errors.New("X-UA-Timestamp must be RFC3339 within five minutes of server time")
	errMobileNonce         = errors.New("X-UA-Nonce must be unpadded Base64URL of 16 bytes")
	errMobileSignature     = errors.New("X-UA-Signature is invalid")
	errMobileDevice        = errors.New("X-UA-Device-Id does not match the trusted device")
	errMobileReplay        = errors.New("mobile nonce has already been used")
)

// verifyMobileRequest authenticates a mobile read request. On success the
// nonce is consumed; any failure rejects the request.
func (s *Server) verifyMobileRequest(r *http.Request) error {
	if s.approver == nil {
		return errMobileNotConfigured
	}
	if r.Method != http.MethodGet {
		return errMobileMethod
	}
	// Require the wire path to be identical to the decoded path being signed.
	if r.URL.RawPath != "" || r.URL.EscapedPath() != r.URL.Path || !mobilePathAllowed(r.URL.Path) {
		return errMobilePath
	}
	if r.URL.ForceQuery || strings.ContainsAny(r.URL.RawQuery, "\r\n") {
		return errMobileQuery
	}
	if r.ContentLength != 0 {
		return errMobileBody
	}
	deviceID := r.Header.Get("X-UA-Device-Id")
	timestamp := r.Header.Get("X-UA-Timestamp")
	nonce := r.Header.Get("X-UA-Nonce")
	sigB64 := r.Header.Get("X-UA-Signature")
	if deviceID == "" || timestamp == "" || nonce == "" || sigB64 == "" {
		return errMobileHeaders
	}
	ts, err := time.Parse(time.RFC3339, timestamp)
	if err != nil {
		return errMobileTimestamp
	}
	now := time.Now()
	if !ts.After(now.Add(-mobileTimestampSkew)) || ts.After(now.Add(mobileTimestampSkew)) {
		return errMobileTimestamp
	}
	if len(nonce) != base64.RawURLEncoding.EncodedLen(mobileNonceSize) {
		return errMobileNonce
	}
	// Strict rejects nonzero trailing bits. The fixed encoded and decoded
	// lengths also exclude CR and LF, which Go's decoder otherwise ignores.
	nonceBytes, err := base64.RawURLEncoding.Strict().DecodeString(nonce)
	if err != nil || len(nonceBytes) != mobileNonceSize {
		return errMobileNonce
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sig) == 0 {
		return errMobileSignature
	}
	if subtle.ConstantTimeCompare([]byte(deviceID), []byte(s.approver.DeviceID())) != 1 {
		return errMobileDevice
	}
	canonical := mobileCanonical(r.Method, r.URL.Path, r.URL.RawQuery, timestamp, nonce, deviceID)
	digest := sha256.Sum256(canonical)
	if !s.approver.VerifyECDSA(digest[:], sig) {
		return errMobileSignature
	}
	// Consume only after verifying the signature, and cover its entire validity window.
	return s.nonces.consume(nonce, ts.Add(mobileTimestampSkew))
}

// Reserve the namespace before ServeMux can redirect a noncanonical path
// into or out of it. Only the original path is eligible for authentication.
func isMobilePath(decodedPath string) bool {
	const namespace = "/v1/mobile"
	inNamespace := func(p string) bool {
		return p == namespace || strings.HasPrefix(p, namespace+"/")
	}
	return inNamespace(decodedPath) || inNamespace(path.Clean(decodedPath))
}

func mobilePathAllowed(path string) bool {
	if strings.ContainsAny(path, "\r\n") {
		return false
	}
	if path == mobileListPath {
		return true
	}
	id, ok := strings.CutPrefix(path, mobileListPath+"/")
	return ok && id != "" && id != "." && id != ".." && !strings.Contains(id, "/")
}

func (s *Server) handleMobile(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if err := s.verifyMobileRequest(r); err != nil {
		writeMobileAuthError(w, err)
		return
	}
	if r.URL.Path == mobileListPath {
		s.handleMobileList(w, r)
		return
	}
	s.handleMobileCredential(w, r)
}

func (s *Server) handleMobileList(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeMobileAuthError(w, errMobileQuery)
		return
	}
	resource := query.Get("resource")
	if resource == "" {
		resource = query.Get("origin")
	}
	// Repeated kind parameters are allowed as long as every value is in the
	// mobile allowlist; each allowlisted kind is listed in one signed request.
	kinds := make(map[string]bool)
	for _, kind := range query["kind"] {
		if kind == "" {
			continue
		}
		if !mobileKinds[kind] {
			writeApiError(w, http.StatusBadRequest, "UA-VAULT-003", "vault.mobile_list", "unsupported credential kind", "Use kind=login, kind=secret or kind=ssh_key.", false)
			return
		}
		kinds[kind] = true
	}
	if len(kinds) == 0 {
		kinds[model.KindLogin] = true
	}
	ordered := make([]string, 0, len(kinds))
	for kind := range kinds {
		ordered = append(ordered, kind)
	}
	sort.Strings(ordered)
	var meta []model.CredentialMeta
	for _, kind := range ordered {
		m, err := s.store.ListFiltered(r.Context(), resource, kind)
		if err != nil {
			if strings.Contains(err.Error(), "invalid resource") {
				writeApiError(w, http.StatusBadRequest, "UA-VAULT-003", "vault.mobile_list", err.Error(), "Check the resource parameter.", false)
				return
			}
			writeApiError(w, http.StatusInternalServerError, "UA-VAULT-004", "vault.mobile_list", "Failed to list credentials.", "Check the vault service logs.", false)
			return
		}
		meta = append(meta, m...)
	}
	if meta == nil {
		meta = []model.CredentialMeta{}
	}
	writeJSON(w, http.StatusOK, meta)
}

func (s *Server) handleMobileCredential(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, mobileListPath+"/")
	pkg, err := s.store.GetPackageByID(r.Context(), id)
	if err != nil {
		s.writeStoreError(w, err, "vault.mobile_package")
		return
	}
	// v2 rows carry no kind column value in the wire package; they are logins.
	kind := pkg.Kind
	if kind == "" {
		kind = model.KindLogin
	}
	if !mobileKinds[kind] {
		s.writeStoreError(w, store.ErrNotFound, "vault.mobile_package")
		return
	}
	writeJSON(w, http.StatusOK, pkg)
}

func writeMobileAuthError(w http.ResponseWriter, err error) {
	if errors.Is(err, errMobileNotConfigured) {
		writeApiError(w, http.StatusServiceUnavailable, "UA-VAULT-011", "vault.mobile_auth",
			"mobile read auth is not configured (VAULT_APPROVER_PUBLIC_KEY)",
			"Set VAULT_APPROVER_PUBLIC_KEY on the vault service.", false)
		return
	}
	if errors.Is(err, errMobileMethod) {
		writeApiError(w, http.StatusMethodNotAllowed, "UA-VAULT-007", "vault.mobile_auth",
			"method not allowed", "Use GET.", false)
		return
	}
	if errors.Is(err, errMobilePath) {
		writeApiError(w, http.StatusNotFound, "UA-VAULT-002", "vault.mobile_auth",
			err.Error(), "Use GET /v1/mobile/credentials or /v1/mobile/credentials/{id}.", false)
		return
	}
	if errors.Is(err, errMobileNonceCapacity) {
		writeApiError(w, http.StatusServiceUnavailable, "UA-VAULT-011", "vault.mobile_auth",
			err.Error(), "Sign a fresh request and retry later.", true)
		return
	}
	if errors.Is(err, errMobileQuery) {
		writeApiError(w, http.StatusBadRequest, "UA-VAULT-003", "vault.mobile_auth",
			err.Error(), "Send a valid query string.", false)
		return
	}
	if errors.Is(err, errMobileBody) {
		writeApiError(w, http.StatusBadRequest, "UA-VAULT-003", "vault.mobile_auth",
			err.Error(), "Send no request body.", false)
		return
	}
	writeApiError(w, http.StatusUnauthorized, "UA-VAULT-008", "vault.mobile_auth",
		err.Error(), "Sign the request with the trusted device key and retry.", false)
}
