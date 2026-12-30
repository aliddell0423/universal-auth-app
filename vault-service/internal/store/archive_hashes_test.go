package store

import (
	"context"
	"testing"

	"vault-service/internal/model"
)

func TestArchiveHashPairRoundTripAndReplace(t *testing.T) {
	db := tempDB(t)
	ctx := context.Background()
	pkg := newPackageV3(t, model.KindSecret, "file-archive/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	if _, err := db.CreateCredential(ctx, pkg); err != nil {
		t.Fatal(err)
	}
	first := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	second := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	if err := db.PutArchiveHash(ctx, pkg.CredentialID, first); err != nil {
		t.Fatal(err)
	}
	got, err := db.LookupArchiveHash(ctx, first)
	if err != nil || got != pkg.CredentialID {
		t.Fatalf("lookup first: %q %v", got, err)
	}
	if err := db.PutArchiveHash(ctx, pkg.CredentialID, second); err != nil {
		t.Fatal(err)
	}
	if _, err := db.LookupArchiveHash(ctx, first); err != ErrNotFound {
		t.Fatalf("old hash should be gone: %v", err)
	}
	got, err = db.LookupArchiveHash(ctx, second)
	if err != nil || got != pkg.CredentialID {
		t.Fatalf("lookup second: %q %v", got, err)
	}
}
