package vaultui

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/archivemount"
)

const (
	cookieName        = "ua_vault_session"
	csrfHeader        = "X-UA-CSRF"
	smallBody         = 4 << 10
	largeBody         = 512 << 10
	maxLaunchFailures = 10
	bodyReadTimeout   = 10 * time.Second
)

const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'"

type Config struct {
	Backend     Backend
	Assets      fs.FS
	Addr        string
	Now         func() time.Time
	Logf        func(format string, args ...any)
	LaunchTTL   time.Duration
	IdleTimeout time.Duration
	MaxSession  time.Duration
	OpTimeout   time.Duration
}

type Server struct {
	backend    Backend
	assets     fs.FS
	host       string
	origin     string
	now        func() time.Time
	logf       func(format string, args ...any)
	launchTTL  time.Duration
	idle       time.Duration
	maxSession time.Duration
	opTimeout  time.Duration
	routes     map[string]route

	mu             sync.Mutex
	launchHash     []byte
	launchExpires  time.Time
	launchFailures int
	sess           *session
	mounts         archivemount.Manager
}

type session struct {
	token   string
	csrf    string
	created time.Time
	seen    time.Time
	ctx     context.Context
	cancel  context.CancelFunc
	busy    chan struct{}
}

type route struct {
	method      string
	auth        bool
	sensitive   bool
	limit       int64
	longRunning bool
	handle      func(http.ResponseWriter, *http.Request, *call)
}

type call struct {
	sess *session
	ctx  context.Context
}

func New(cfg Config) (*Server, error) {
	if cfg.Backend == nil {
		return nil, errors.New("vaultui: backend is required")
	}
	if cfg.Assets == nil {
		return nil, errors.New("vaultui: assets are required")
	}
	host, portStr, err := net.SplitHostPort(cfg.Addr)
	if err != nil || host != "127.0.0.1" {
		return nil, errors.New("vaultui: address must be 127.0.0.1:<port>")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, errors.New("vaultui: address must have a concrete port")
	}
	s := &Server{
		backend:    cfg.Backend,
		assets:     cfg.Assets,
		host:       "127.0.0.1:" + strconv.Itoa(port),
		now:        cfg.Now,
		logf:       cfg.Logf,
		launchTTL:  cfg.LaunchTTL,
		idle:       cfg.IdleTimeout,
		maxSession: cfg.MaxSession,
		opTimeout:  cfg.OpTimeout,
	}
	s.origin = "http://" + s.host
	if s.now == nil {
		s.now = time.Now
	}
	if s.logf == nil {
		s.logf = func(string, ...any) {}
	}
	if s.launchTTL <= 0 {
		s.launchTTL = 5 * time.Minute
	}
	if s.idle <= 0 {
		s.idle = 15 * time.Minute
	}
	if s.maxSession <= 0 {
		s.maxSession = 12 * time.Hour
	}
	if s.opTimeout <= 0 {
		s.opTimeout = 150 * time.Second
	}
	s.routes = map[string]route{
		"/api/files/encrypt": {method: http.MethodPost, auth: true, sensitive: true, limit: smallBody, longRunning: true, handle: s.handleFileEncrypt},
		"/api/files/decrypt": {method: http.MethodPost, auth: true, sensitive: true, limit: smallBody, longRunning: true, handle: s.handleFileDecrypt},
		"/api/session":       {method: http.MethodPost, limit: smallBody, handle: s.handleSession},
		"/api/status":        {method: http.MethodGet, auth: true, handle: s.handleStatus},
		"/api/entries":       {method: http.MethodGet, auth: true, handle: s.handleEntries},
		"/api/fields":        {method: http.MethodPost, auth: true, sensitive: true, limit: smallBody, handle: s.handleFields},
		"/api/copy":          {method: http.MethodPost, auth: true, sensitive: true, limit: smallBody, handle: s.handleCopy},
		"/api/edit":          {method: http.MethodPost, auth: true, sensitive: true, limit: smallBody, handle: s.handleEdit},
		"/api/create":        {method: http.MethodPost, auth: true, sensitive: true, limit: largeBody, handle: s.handleCreate},
		"/api/update":        {method: http.MethodPost, auth: true, sensitive: true, limit: largeBody, handle: s.handleUpdate},
		"/api/delete":        {method: http.MethodPost, auth: true, sensitive: true, limit: smallBody, handle: s.handleDelete},
		"/api/generate":      {method: http.MethodPost, auth: true, limit: smallBody, handle: s.handleGenerate},
		"/api/lock":          {method: http.MethodPost, auth: true, limit: smallBody, handle: s.handleLock},
	}
	return s, nil
}

func (s *Server) Origin() string { return s.origin }

func (s *Server) IssueLaunch() (string, error) {
	capability, err := randomToken()
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	s.launchHash = sumCapability(capability)
	s.launchExpires = s.now().Add(s.launchTTL)
	s.launchFailures = 0
	s.mu.Unlock()
	return s.origin + "/#launch=" + capability, nil
}

func (s *Server) Close() {
	_ = s.mounts.SaveAll()
	s.mu.Lock()
	s.launchHash = nil
	s.endLocked()
	s.mu.Unlock()
}

func (s *Server) HTTPServer() *http.Server {
	return &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      0,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	h.Set("Cache-Control", "no-store")
	if r.Host != s.host {
		writeError(w, http.StatusMisdirectedRequest, "bad_host", "Unexpected host.")
		return
	}
	if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
		s.serveAPI(w, r)
		return
	}
	s.serveStatic(w, r)
}

func (s *Server) serveAPI(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin != "" && origin != s.origin {
		writeError(w, http.StatusForbidden, "cross_origin", "Cross-origin request refused.")
		return
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		writeError(w, http.StatusForbidden, "cross_origin", "Cross-origin request refused.")
		return
	}
	rt, ok := s.routes[r.URL.Path]
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "Unknown endpoint.")
		return
	}
	if r.Method != rt.method {
		w.Header().Set("Allow", rt.method)
		writeError(w, http.StatusMethodNotAllowed, "method", "Method not allowed.")
		return
	}
	if r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "invalid", "Query parameters are not accepted.")
		return
	}
	if rt.method == http.MethodPost {
		if origin != s.origin {
			writeError(w, http.StatusForbidden, "cross_origin", "Missing or unexpected Origin.")
			return
		}
		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "application/json" {
			writeError(w, http.StatusUnsupportedMediaType, "content_type", "Content-Type must be application/json.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, rt.limit)
	}
	c := &call{ctx: r.Context()}
	if rt.auth {
		sess := s.authenticate(r)
		if sess == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized", "The vault session is missing or expired; open a new launch link from ua-vault-ui.")
			return
		}
		if rt.method == http.MethodPost && !validCSRF(sess, r) {
			writeError(w, http.StatusForbidden, "csrf", "Missing or invalid CSRF token.")
			return
		}
		c.sess = sess
		if rt.sensitive {
			select {
			case sess.busy <- struct{}{}:
				defer func() { <-sess.busy }()
			default:
				writeError(w, http.StatusConflict, "busy", "Another vault operation is already in progress.")
				return
			}
		}
		ctx := r.Context()
		var cancel context.CancelFunc
		if rt.longRunning {
			ctx, cancel = context.WithCancel(ctx)
		} else {
			ctx, cancel = context.WithTimeout(ctx, s.opTimeout)
		}
		defer cancel()
		stop := context.AfterFunc(sess.ctx, cancel)
		defer stop()
		c.ctx = ctx
	}
	rt.handle(w, r, c)
}

func (s *Server) authenticate(r *http.Request) *session {
	ck, err := r.Cookie(cookieName)
	if err != nil || ck.Value == "" {
		return nil
	}
	s.mu.Lock()
	sess := s.sess
	if sess == nil || subtle.ConstantTimeCompare([]byte(ck.Value), []byte(sess.token)) != 1 {
		s.mu.Unlock()
		return nil
	}
	now := s.now()
	expired := now.Sub(sess.seen) > s.idle || now.Sub(sess.created) > s.maxSession
	if !expired {
		sess.seen = now
		s.mu.Unlock()
		return sess
	}
	s.mu.Unlock()
	// Idle or max-session expiry is a vault lock: save mount edits first.
	if err := s.mounts.SaveAll(); err != nil {
		s.logf("mounted folder save failed: %v", err)
		return nil
	}
	s.mu.Lock()
	if s.sess == sess {
		s.endLocked()
	}
	s.mu.Unlock()
	return nil
}

func validCSRF(sess *session, r *http.Request) bool {
	got := r.Header.Get(csrfHeader)
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(sess.csrf)) == 1
}

func (s *Server) endLocked() {
	if s.sess != nil {
		s.sess.cancel()
		s.sess = nil
	}
}

func (s *Server) endSession(sess *session) {
	s.mu.Lock()
	if s.sess == sess {
		s.endLocked()
	}
	s.mu.Unlock()
}

func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method", "Method not allowed.")
		return
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		writeError(w, http.StatusForbidden, "cross_origin", "Cross-origin request refused.")
		return
	}
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		name = "index.html"
	}
	for _, part := range strings.Split(name, "/") {
		if strings.HasPrefix(part, ".") {
			writeError(w, http.StatusNotFound, "not_found", "Not found.")
			return
		}
	}
	f, ok := s.openAsset(name)
	if !ok && path.Ext(name) == "" {
		name = "index.html"
		f, ok = s.openAsset(name)
	}
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "Not found.")
		return
	}
	defer f.Close()
	rs, ok := f.(io.ReadSeeker)
	if !ok {
		writeError(w, http.StatusInternalServerError, "failed", "Asset cannot be served.")
		return
	}
	http.ServeContent(w, r, name, time.Time{}, rs)
}

func (s *Server) openAsset(name string) (fs.File, bool) {
	f, err := s.assets.Open(name)
	if err != nil {
		return nil, false
	}
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		f.Close()
		return nil, false
	}
	return f, true
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(bodyReadTimeout))
	defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(dst)
	if err == nil {
		var extra json.RawMessage
		if err = dec.Decode(&extra); err == io.EOF {
			return true
		}
		if err == nil {
			err = errors.New("trailing data")
		}
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", "Request body is too large.")
		return false
	}
	writeError(w, http.StatusBadRequest, "invalid", "Invalid JSON request.")
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type errorBody struct {
	Error string `json:"error"`
	Code  string `json:"code"`
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, errorBody{Error: msg, Code: code})
}

func sumCapability(capability string) []byte {
	sum := sha256.Sum256([]byte(capability))
	return sum[:]
}

func equalBytes(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
