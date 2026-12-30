package archives

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/archivemount"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/filecrypt"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/logins"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vault"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vaultcrypto"
)

const archiveFormat = "universal-auth-archive-v1"
const archiveResourcePrefix = "file-archive/"

// Encrypt stores a new vault key and writes an archive. Originals are kept.
func Encrypt(ctx context.Context, svc *logins.Service, source, destination, label string) (string, error) {
	key := make([]byte, 32)
	defer clear(key)
	resourceID := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		return "", err
	}
	if _, err := rand.Read(resourceID); err != nil {
		return "", err
	}
	fields := map[string]string{"encryption_key": base64.StdEncoding.EncodeToString(key), "format": archiveFormat}
	defer clear(fields)
	pkg, err := svc.Save(ctx, vaultcrypto.KindSecret, archiveResourcePrefix+hex.EncodeToString(resourceID), label, fields, "")
	if err != nil {
		return "", err
	}
	released, _, err := svc.Release(ctx, pkg.CredentialID, "")
	if err != nil {
		return pkg.CredentialID, fmt.Errorf("key %s was preserved; encryption did not complete: %w", pkg.CredentialID, err)
	}
	approved, ok := archiveKey(released.Fields)
	defer clear(approved)
	if !ok || subtle.ConstantTimeCompare(key, approved) != 1 {
		return pkg.CredentialID, fmt.Errorf("key %s was preserved; released key did not match", pkg.CredentialID)
	}
	if err := filecrypt.Encrypt(ctx, source, destination, pkg.CredentialID, approved); err != nil {
		return pkg.CredentialID, err
	}
	if hash, err := filecrypt.HashFile(destination); err == nil {
		_ = svc.Vault.PutArchiveHash(ctx, pkg.CredentialID, hash, "")
	}
	return pkg.CredentialID, nil
}

// Decrypt opens an archive. Folder archives are mounted writable at destination.
// Single-file archives still extract into a new folder. Existing header-only
// archives keep working when the hash map has no entry.
func Decrypt(ctx context.Context, svc *logins.Service, source, destination string) (*archivemount.Session, error) {
	headerID, err := filecrypt.ReadKeyID(source)
	if err != nil {
		return nil, err
	}
	id := headerID
	if hash, err := filecrypt.HashFile(source); err == nil {
		if mapped, lookupErr := svc.Vault.LookupArchiveHash(ctx, hash, ""); lookupErr == nil {
			if mapped != headerID {
				return nil, fmt.Errorf("archive hash does not match the key id in the header")
			}
			id = mapped
		} else if lookupErr != vault.ErrNotFound {
			return nil, lookupErr
		}
	}
	released, pkg, err := svc.Release(ctx, id, "")
	if err != nil {
		return nil, err
	}
	if pkg.Kind != vaultcrypto.KindSecret || !strings.HasPrefix(pkg.Resource, archiveResourcePrefix) {
		return nil, fmt.Errorf("archive does not reference a file encryption key")
	}
	key, ok := archiveKey(released.Fields)
	defer clear(key)
	if !ok {
		return nil, fmt.Errorf("released entry is not a file encryption key")
	}
	_, isDir, err := filecrypt.InspectRoot(ctx, source, key)
	if err != nil {
		return nil, err
	}
	if isDir {
		sess, err := archivemount.MountFolder(ctx, source, destination, id, key)
		if err != nil {
			return nil, err
		}
		sess.OnSaved = func(_, keyID, hash string) {
			_ = svc.Vault.PutArchiveHash(context.Background(), keyID, hash, "")
		}
		return sess, nil
	}
	if err := filecrypt.Decrypt(ctx, source, destination, key); err != nil {
		return nil, err
	}
	if hash, err := filecrypt.HashFile(source); err == nil {
		_ = svc.Vault.PutArchiveHash(ctx, id, hash, "")
	}
	return nil, nil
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

// DefaultDestination chooses a sibling path that does not replace plaintext originals.
func DefaultDestination(source string, decrypt bool) string {
	if decrypt {
		return source + ".opened"
	}
	return source + ".uaf"
}

func LabelFor(source string) string {
	return filepath.Base(source)
}

func DestinationFree(path string) bool {
	_, err := os.Lstat(path)
	return os.IsNotExist(err)
}
