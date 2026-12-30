package api

import (
	"errors"
	"net/http"
	"strings"

	"vault-service/internal/store"
)

type archiveHashBody struct {
	CredentialID string `json:"credential_id"`
	FileHash     string `json:"file_hash"`
}

func (s *Server) handleArchiveHashes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		writeApiError(w, http.StatusMethodNotAllowed, "UA-VAULT-007", "vault.archive_hash", "method not allowed", "Use PUT to store a hash pair.", false)
		return
	}
	var in archiveHashBody
	if err := decodeJSON(w, r, &in); err != nil {
		writeApiError(w, http.StatusBadRequest, "UA-VAULT-003", "vault.archive_hash", "malformed or invalid JSON", "Check the request body.", false)
		return
	}
	if err := s.store.PutArchiveHash(r.Context(), in.CredentialID, strings.ToLower(in.FileHash)); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeApiError(w, http.StatusNotFound, "UA-VAULT-002", "vault.archive_hash", "credential not found", "Store the encryption key first.", false)
			return
		}
		writeApiError(w, http.StatusBadRequest, "UA-VAULT-003", "vault.archive_hash", err.Error(), "Send credential_id and a SHA-256 file_hash.", false)
		return
	}
	writeJSON(w, http.StatusOK, archiveHashBody{CredentialID: in.CredentialID, FileHash: strings.ToLower(in.FileHash)})
}

func (s *Server) handleArchiveHashByValue(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeApiError(w, http.StatusMethodNotAllowed, "UA-VAULT-007", "vault.archive_hash", "method not allowed", "Use GET.", false)
		return
	}
	hash := strings.TrimPrefix(r.URL.Path, "/v1/archive-hashes/")
	id, err := s.store.LookupArchiveHash(r.Context(), hash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeApiError(w, http.StatusNotFound, "UA-VAULT-002", "vault.archive_hash", "archive hash not found", "Decrypt using the key id in the archive header.", false)
			return
		}
		writeApiError(w, http.StatusBadRequest, "UA-VAULT-003", "vault.archive_hash", err.Error(), "Provide a SHA-256 file hash.", false)
		return
	}
	writeJSON(w, http.StatusOK, archiveHashBody{CredentialID: id, FileHash: strings.ToLower(hash)})
}
