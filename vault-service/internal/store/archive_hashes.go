package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// PutArchiveHash stores the pair between an encryption-key credential and the
// SHA-256 hash of the encrypted archive file. Replacing an archive updates the
// hash for that credential and drops the previous hash.
func (d *DB) PutArchiveHash(ctx context.Context, credentialID, fileHash string) error {
	if err := validateArchiveHashPair(credentialID, fileHash); err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var found string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM credentials WHERE id = ?`, credentialID).Scan(&found); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM archive_hashes WHERE credential_id = ?`, credentialID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO archive_hashes (file_hash, credential_id, updated_at)
		VALUES (?, ?, ?)
		ON CONFLICT(file_hash) DO UPDATE SET credential_id = excluded.credential_id, updated_at = excluded.updated_at
	`, fileHash, credentialID, now); err != nil {
		return err
	}
	return tx.Commit()
}

// LookupArchiveHash returns the encryption-key credential id stored for fileHash.
func (d *DB) LookupArchiveHash(ctx context.Context, fileHash string) (string, error) {
	fileHash = strings.ToLower(strings.TrimSpace(fileHash))
	if !validFileHash(fileHash) {
		return "", fmt.Errorf("invalid file hash")
	}
	var id string
	err := d.db.QueryRowContext(ctx, `SELECT credential_id FROM archive_hashes WHERE file_hash = ?`, fileHash).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

func validateArchiveHashPair(credentialID, fileHash string) error {
	if credentialID == "" || strings.ToLower(credentialID) != credentialID {
		return fmt.Errorf("credential_id must be lowercase hex")
	}
	for _, r := range credentialID {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return fmt.Errorf("credential_id must be lowercase hex")
		}
	}
	if !validFileHash(fileHash) {
		return fmt.Errorf("file_hash must be a lowercase SHA-256 hex digest")
	}
	return nil
}

func validFileHash(fileHash string) bool {
	if len(fileHash) != 64 {
		return false
	}
	for _, r := range fileHash {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}
