package vaultui

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/apierror"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/logins"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vault"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vaultcrypto"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vaultwrite"
)

type entry struct {
	ID            string `json:"credential_id"`
	Kind          string `json:"kind"`
	Resource      string `json:"resource"`
	Account       string `json:"account"`
	CryptoVersion int    `json:"crypto_version"`
	KeyID         string `json:"pixel_vault_key_id"`
	CreatedAt     string `json:"created_at,omitempty"`
	UpdatedAt     string `json:"updated_at,omitempty"`
}

type statusResponse struct {
	FileEncryption bool   `json:"fileEncryption"`
	Manage         bool   `json:"manage"`
	Generate       bool   `json:"generate"`
	NativeCopy     bool   `json:"nativeCopy"`
	CSRFToken      string `json:"csrfToken"`
}

type idRequest struct {
	ID string `json:"id"`
}

type empty struct{}

var errNotFound = errors.New("entry not found")

func kindOf(k string) string {
	if k == "" {
		return vaultcrypto.KindLogin
	}
	return k
}

func toEntry(m vault.CredentialMeta) entry {
	return entry{
		ID: m.CredentialID, Kind: kindOf(m.Kind), Resource: m.Resource, Account: m.Account,
		CryptoVersion: m.CryptoVersion, KeyID: m.PixelVaultKeyID, CreatedAt: m.CreatedAt, UpdatedAt: m.UpdatedAt,
	}
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, _ *call) {
	var req struct {
		Capability string `json:"capability"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	token, err := randomToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed", "Could not create a session.")
		return
	}
	csrf, err := randomToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed", "Could not create a session.")
		return
	}
	sum := sumCapability(req.Capability)
	s.mu.Lock()
	now := s.now()
	if s.launchHash == nil || now.After(s.launchExpires) {
		s.launchHash = nil
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "launch_expired", "This launch link has expired or was already used; issue a new one from ua-vault-ui.")
		return
	}
	if req.Capability == "" || !equalBytes(sum, s.launchHash) {
		s.launchFailures++
		if s.launchFailures >= maxLaunchFailures {
			s.launchHash = nil
		}
		s.mu.Unlock()
		writeError(w, http.StatusUnauthorized, "launch_invalid", "Invalid launch link.")
		return
	}
	s.launchHash = nil
	s.endLocked()
	ctx, cancel := context.WithCancel(context.Background())
	s.sess = &session{token: token, csrf: csrf, created: now, seen: now, ctx: ctx, cancel: cancel, busy: make(chan struct{}, 1)}
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	writeJSON(w, http.StatusOK, empty{})
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request, c *call) {
	writeJSON(w, http.StatusOK, statusResponse{FileEncryption: true, Manage: true, Generate: true, NativeCopy: false, CSRFToken: c.sess.csrf})
}

func (s *Server) handleEntries(w http.ResponseWriter, r *http.Request, c *call) {
	items, err := s.backend.List(c.ctx)
	if err != nil {
		s.fail(w, r, c, "list", err)
		return
	}
	out := make([]entry, 0, len(items))
	for _, m := range items {
		out = append(out, toEntry(m))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) release(w http.ResponseWriter, r *http.Request, c *call, id string) (map[string]string, bool) {
	if !validID(id) {
		writeError(w, http.StatusBadRequest, "invalid", "Invalid entry id.")
		return nil, false
	}
	fields, err := s.backend.Release(c.ctx, id)
	if cerr := c.ctx.Err(); cerr != nil {
		clear(fields)
		s.fail(w, r, c, "release", cerr)
		return nil, false
	}
	if err != nil {
		clear(fields)
		s.fail(w, r, c, "release", err)
		return nil, false
	}
	if fields == nil {
		fields = map[string]string{}
	}
	return fields, true
}

func (s *Server) handleFields(w http.ResponseWriter, r *http.Request, c *call) {
	var req idRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	fields, ok := s.release(w, r, c, req.ID)
	if !ok {
		return
	}
	names := make([]string, 0, len(fields))
	for k := range fields {
		names = append(names, k)
	}
	clear(fields)
	slices.Sort(names)
	writeJSON(w, http.StatusOK, struct {
		Fields []string `json:"fields"`
	}{names})
}

func (s *Server) handleCopy(w http.ResponseWriter, r *http.Request, c *call) {
	var req struct {
		ID    string `json:"id"`
		Field string `json:"field"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Field == "" || len(req.Field) > maxFieldNameLen {
		writeError(w, http.StatusBadRequest, "invalid", "Invalid field name.")
		return
	}
	fields, ok := s.release(w, r, c, req.ID)
	if !ok {
		return
	}
	value, found := fields[req.Field]
	clear(fields)
	if !found {
		writeError(w, http.StatusNotFound, "field_not_found", "That field is not stored in this entry.")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Value string `json:"value"`
	}{value})
}

func (s *Server) handleEdit(w http.ResponseWriter, r *http.Request, c *call) {
	var req idRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	fields, ok := s.release(w, r, c, req.ID)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Fields map[string]string `json:"fields"`
	}{fields})
	clear(fields)
}

func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request, c *call) {
	var req struct {
		Kind     string            `json:"kind"`
		Resource string            `json:"resource"`
		Account  string            `json:"account"`
		Fields   map[string]string `json:"fields"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	defer clear(req.Fields)
	if !vaultcrypto.ValidKind(req.Kind) {
		writeError(w, http.StatusBadRequest, "invalid", "Kind must be login, secret or ssh_key.")
		return
	}
	resource, err := normalizeResource(req.Kind, req.Resource)
	if err != nil {
		s.fail(w, r, c, "create", err)
		return
	}
	if strings.HasPrefix(resource, archiveResourcePrefix) {
		s.fail(w, r, c, "create", invalid("resource is reserved for file encryption"))
		return
	}
	account, err := cleanLabel(req.Account, maxAccountLen, "account")
	if err != nil {
		s.fail(w, r, c, "create", err)
		return
	}
	fields, err := validateFields(req.Kind, resource, req.Fields)
	if err != nil {
		s.fail(w, r, c, "create", err)
		return
	}
	defer clear(fields)
	if req.Kind == vaultcrypto.KindLogin && account == "" {
		if u, err := cleanLabel(fields["username"], maxAccountLen, "username"); err == nil {
			account = u
		}
	}
	if err := c.ctx.Err(); err != nil {
		s.fail(w, r, c, "create", err)
		return
	}
	pkg, err := s.backend.Create(c.ctx, req.Kind, resource, account, fields)
	if err != nil {
		s.fail(w, r, c, "create", err)
		return
	}
	writeJSON(w, http.StatusOK, entry{
		ID: pkg.CredentialID, Kind: kindOf(pkg.Kind), Resource: pkg.Res(), Account: pkg.Account,
		CryptoVersion: pkg.CryptoVersion, KeyID: pkg.PixelVaultKeyID,
	})
}

func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request, c *call) {
	var req struct {
		ID       string            `json:"id"`
		Resource string            `json:"resource"`
		Account  string            `json:"account"`
		Fields   map[string]string `json:"fields"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	defer clear(req.Fields)
	if !validID(req.ID) {
		writeError(w, http.StatusBadRequest, "invalid", "Invalid entry id.")
		return
	}
	meta, err := s.lookup(c.ctx, req.ID)
	if err != nil {
		s.fail(w, r, c, "update", err)
		return
	}
	kind := kindOf(meta.Kind)
	if strings.HasPrefix(meta.Resource, archiveResourcePrefix) {
		s.fail(w, r, c, "update", invalid("file encryption keys cannot be edited"))
		return
	}
	resource := ""
	target := meta.Resource
	if strings.TrimSpace(req.Resource) != "" {
		if resource, err = normalizeResource(kind, req.Resource); err != nil {
			s.fail(w, r, c, "update", err)
			return
		}
		if strings.HasPrefix(resource, archiveResourcePrefix) {
			s.fail(w, r, c, "update", invalid("resource is reserved for file encryption"))
			return
		}
		target = resource
	}
	account, err := cleanLabel(req.Account, maxAccountLen, "account")
	if err != nil {
		s.fail(w, r, c, "update", err)
		return
	}
	fields, err := validateFields(kind, target, req.Fields)
	if err != nil {
		s.fail(w, r, c, "update", err)
		return
	}
	defer clear(fields)
	if err := c.ctx.Err(); err != nil {
		s.fail(w, r, c, "update", err)
		return
	}
	if err := s.backend.Update(c.ctx, req.ID, resource, account, fields); err != nil {
		s.fail(w, r, c, "update", err)
		return
	}
	writeJSON(w, http.StatusOK, empty{})
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request, c *call) {
	var req idRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if !validID(req.ID) {
		writeError(w, http.StatusBadRequest, "invalid", "Invalid entry id.")
		return
	}
	if err := c.ctx.Err(); err != nil {
		s.fail(w, r, c, "delete", err)
		return
	}
	if err := s.backend.Delete(c.ctx, req.ID); err != nil {
		s.fail(w, r, c, "delete", err)
		return
	}
	writeJSON(w, http.StatusOK, empty{})
}

func (s *Server) handleGenerate(w http.ResponseWriter, r *http.Request, c *call) {
	var req struct {
		Length  int  `json:"length"`
		Symbols bool `json:"symbols"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	value, err := generatePassword(req.Length, req.Symbols)
	if err != nil {
		s.fail(w, r, c, "generate", err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Value string `json:"value"`
	}{value})
}

func (s *Server) handleLock(w http.ResponseWriter, r *http.Request, c *call) {
	var req empty
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.mounts.SaveAll(); err != nil {
		writeError(w, http.StatusBadGateway, "file_save_failed", "Mounted folder edits could not be saved back into the archive.")
		return
	}
	s.endSession(c.sess)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	writeJSON(w, http.StatusOK, empty{})
}

func (s *Server) lookup(ctx context.Context, id string) (*vault.CredentialMeta, error) {
	items, err := s.backend.List(ctx)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if items[i].CredentialID == id {
			return &items[i], nil
		}
	}
	return nil, errNotFound
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, c *call, op string, err error) {
	if err == nil {
		err = errors.New("unknown failure")
	}
	var ve *validationError
	var exists *logins.ErrExists
	var apiErr *apierror.Error
	switch {
	case c.sess != nil && c.sess.ctx.Err() != nil:
		writeError(w, http.StatusUnauthorized, "session_ended", "The vault session ended; the operation was cancelled.")
	case r.Context().Err() != nil:
		writeError(w, 499, "cancelled", "The operation was cancelled.")
	case errors.As(err, &ve):
		writeError(w, http.StatusBadRequest, "invalid", ve.msg)
	case errors.Is(err, vaultwrite.ErrDenied) || err.Error() == "denied":
		writeError(w, http.StatusForbidden, "denied", "Denied on the Pixel.")
	case errors.Is(err, context.DeadlineExceeded) || c.ctx.Err() != nil || err.Error() == "timeout":
		writeError(w, http.StatusGatewayTimeout, "timeout", "Timed out waiting for Pixel approval.")
	case errors.As(err, &exists):
		writeError(w, http.StatusConflict, "exists", "An entry for this resource and account already exists.")
	case errors.Is(err, errNotFound) || errors.Is(err, vault.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "Entry not found.")
	case errors.As(err, &apiErr):
		s.logf("vault ui %s failed: %s", op, apiErr.Code)
		status := http.StatusBadGateway
		if apiErr.StatusCode == http.StatusNotFound {
			status = http.StatusNotFound
		}
		writeError(w, status, "vault_error", "The vault service could not complete this operation.")
	default:
		s.logf("vault ui %s failed (%T)", op, err)
		writeError(w, http.StatusBadGateway, "failed", "The vault operation failed; check the ua-vault-ui terminal for details.")
	}
}
