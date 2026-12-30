package vaultui

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/archivemount"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/filecrypt"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vault"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vaultcrypto"
)

const archiveFormat = "universal-auth-archive-v1"
const archiveResourcePrefix = "file-archive/"

type fileRequest struct {
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Label       string `json:"label"`
}

func localArchivePaths(source, destination string) bool {
	for _, p := range []string{source, destination} {
		if !filepath.IsAbs(p) || strings.ContainsRune(p, 0) || filepath.Clean(p) != p {
			return false
		}
	}
	if source == destination {
		return false
	}
	for _, p := range []string{source, filepath.Dir(destination)} {
		for {
			info, err := os.Lstat(p)
			if err != nil || info.Mode()&os.ModeSymlink != 0 {
				return false
			}
			parent := filepath.Dir(p)
			if parent == p {
				break
			}
			p = parent
		}
	}
	parent, err := os.Stat(filepath.Dir(destination))
	if err != nil || !parent.IsDir() {
		return false
	}
	_, err = os.Lstat(destination)
	return errors.Is(err, os.ErrNotExist)
}

func readArchiveRequest(w http.ResponseWriter, r *http.Request) (fileRequest, bool) {
	var req fileRequest
	if !decodeJSON(w, r, &req) {
		return req, false
	}
	if !localArchivePaths(req.Source, req.Destination) {
		writeError(w, http.StatusBadRequest, "invalid_paths", "Use absolute local paths without symlinks: the source must exist, and the destination must not exist in an existing directory.")
		return req, false
	}
	return req, true
}

func archiveKey(fields map[string]string) ([]byte, bool) {
	if fields["format"] != archiveFormat || len(fields["encryption_key"]) != base64.StdEncoding.EncodedLen(32) {
		return nil, false
	}
	key, err := base64.StdEncoding.Strict().DecodeString(fields["encryption_key"])
	if err != nil || len(key) != 32 {
		clear(key)
		return nil, false
	}
	return key, true
}

func (s *Server) handleFileEncrypt(w http.ResponseWriter, r *http.Request, c *call) {
	req, ok := readArchiveRequest(w, r)
	if !ok {
		return
	}
	label, err := cleanLabel(req.Label, maxAccountLen, "label")
	if err != nil {
		s.fail(w, r, c, "file_encrypt", err)
		return
	}
	if info, err := os.Stat(req.Source); err != nil || (info.IsDir() && strings.HasPrefix(req.Destination, req.Source+string(os.PathSeparator))) {
		writeError(w, http.StatusBadRequest, "invalid_paths", "The destination must not be inside the source directory.")
		return
	}
	key := make([]byte, 32)
	defer clear(key)
	resourceID := make([]byte, 16)
	if _, err = rand.Read(key); err != nil {
		writeError(w, 500, "failed", "Could not generate an encryption key.")
		return
	}
	if _, err = rand.Read(resourceID); err != nil {
		writeError(w, 500, "failed", "Could not generate a key resource.")
		return
	}
	fields := map[string]string{"encryption_key": base64.StdEncoding.EncodeToString(key), "format": archiveFormat}
	defer clear(fields)
	if err = c.ctx.Err(); err != nil {
		s.fail(w, r, c, "file_encrypt", err)
		return
	}
	pkg, err := s.backend.Create(c.ctx, vaultcrypto.KindSecret, archiveResourcePrefix+hex.EncodeToString(resourceID), label, fields)
	if err != nil {
		s.fail(w, r, c, "file_encrypt", err)
		return
	}
	if pkg == nil || !validID(pkg.CredentialID) {
		writeError(w, 502, "failed", "The vault returned an invalid key entry. Check the vault before retrying; no entries were deleted.")
		return
	}
	id := pkg.CredentialID
	fail := func() {
		writeError(w, http.StatusBadGateway, "file_encryption_failed", "Encryption did not complete. Key entry "+id+" was preserved in the vault; approve its release on the Pixel and check the local paths before retrying.")
	}
	released, err := s.backend.Release(c.ctx, id)
	defer clear(released)
	if err != nil || c.ctx.Err() != nil {
		fail()
		return
	}
	approved, ok := archiveKey(released)
	defer clear(approved)
	if !ok || subtle.ConstantTimeCompare(key, approved) != 1 {
		fail()
		return
	}
	if err = filecrypt.Encrypt(c.ctx, req.Source, req.Destination, id, approved); err != nil {
		fail()
		return
	}
	if hash, err := filecrypt.HashFile(req.Destination); err == nil {
		_ = s.backend.PutArchiveHash(c.ctx, id, hash)
	}
	writeJSON(w, http.StatusOK, struct {
		KeyID string `json:"keyId"`
	}{id})
}

func (s *Server) handleFileDecrypt(w http.ResponseWriter, r *http.Request, c *call) {
	req, ok := readArchiveRequest(w, r)
	if !ok {
		return
	}
	info, err := os.Lstat(req.Source)
	if err != nil || !info.Mode().IsRegular() {
		writeError(w, 400, "invalid_archive", "Choose a regular encrypted archive file.")
		return
	}
	headerID, err := filecrypt.ReadKeyID(req.Source)
	if err != nil || !validID(headerID) {
		writeError(w, 400, "invalid_archive", "The source is not a supported encrypted archive.")
		return
	}
	id := headerID
	if hash, err := filecrypt.HashFile(req.Source); err == nil {
		if mapped, lookupErr := s.backend.LookupArchiveHash(c.ctx, hash); lookupErr == nil && validID(mapped) {
			if mapped != headerID {
				writeError(w, 400, "invalid_key", "The archive hash does not match the key id in the archive header.")
				return
			}
			id = mapped
		} else if lookupErr != nil && !errors.Is(lookupErr, vault.ErrNotFound) {
			s.fail(w, r, c, "file_decrypt", lookupErr)
			return
		}
	}
	meta, err := s.lookup(c.ctx, id)
	if err != nil {
		s.fail(w, r, c, "file_decrypt", err)
		return
	}
	suffix := strings.TrimPrefix(meta.Resource, archiveResourcePrefix)
	resourceID, resourceErr := hex.DecodeString(suffix)
	if meta.Kind != vaultcrypto.KindSecret || !strings.HasPrefix(meta.Resource, archiveResourcePrefix) || resourceErr != nil || len(resourceID) != 16 {
		writeError(w, 400, "invalid_key", "The archive does not reference a file encryption key entry.")
		return
	}
	fields, ok := s.release(w, r, c, id)
	if !ok {
		return
	}
	defer clear(fields)
	key, ok := archiveKey(fields)
	defer clear(key)
	if !ok {
		writeError(w, 400, "invalid_key", "The released entry is not a supported file encryption key.")
		return
	}
	_, isDir, err := filecrypt.InspectRoot(c.ctx, req.Source, key)
	if err != nil {
		writeError(w, 400, "file_decryption_failed", "Decryption did not complete. Check the archive integrity, Pixel approval, and local paths; use a destination that does not exist.")
		return
	}
	if isDir {
		sess, err := archivemount.MountFolder(c.ctx, req.Source, req.Destination, id, key)
		if err != nil {
			writeError(w, 400, "file_decryption_failed", "The folder could not be mounted. Check FUSE or the Windows mount support, archive integrity, and the new destination path.")
			return
		}
		sess.OnSaved = func(_, keyID, hash string) {
			_ = s.backend.PutArchiveHash(context.Background(), keyID, hash)
		}
		s.mounts.Add(sess)
		if hash, err := filecrypt.HashFile(req.Source); err == nil {
			_ = s.backend.PutArchiveHash(c.ctx, id, hash)
		}
		writeJSON(w, http.StatusOK, empty{})
		return
	}
	if err := filecrypt.Decrypt(c.ctx, req.Source, req.Destination, key); err != nil {
		writeError(w, 400, "file_decryption_failed", "Decryption did not complete. Check the archive integrity, Pixel approval, and local paths; use a destination that does not exist.")
		return
	}
	if hash, err := filecrypt.HashFile(req.Source); err == nil {
		_ = s.backend.PutArchiveHash(c.ctx, id, hash)
	}
	writeJSON(w, http.StatusOK, empty{})
}
