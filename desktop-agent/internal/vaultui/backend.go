package vaultui

import (
	"context"
	"crypto/rand"
	"encoding/hex"

	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/logins"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/sshagent"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vault"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vaultcrypto"
)

type Backend interface {
	List(ctx context.Context) ([]vault.CredentialMeta, error)
	Release(ctx context.Context, id string) (map[string]string, error)
	Create(ctx context.Context, kind, resource, account string, fields map[string]string) (*vaultcrypto.Package, error)
	Update(ctx context.Context, id, resource, account string, fields map[string]string) error
	Delete(ctx context.Context, id string) error
	PutArchiveHash(ctx context.Context, credentialID, fileHash string) error
	LookupArchiveHash(ctx context.Context, fileHash string) (string, error)
}

type ServiceBackend struct {
	Service      *logins.Service
	SSHCachePath string
	Warnf        func(format string, args ...any)
}

func (b *ServiceBackend) List(ctx context.Context) ([]vault.CredentialMeta, error) {
	return b.Service.Vault.List(ctx, newTraceID())
}

func (b *ServiceBackend) Release(ctx context.Context, id string) (map[string]string, error) {
	res, _, err := b.Service.Release(ctx, id, newTraceID())
	if err != nil {
		return nil, err
	}
	return res.Fields, nil
}

func (b *ServiceBackend) Create(ctx context.Context, kind, resource, account string, fields map[string]string) (*vaultcrypto.Package, error) {
	pkg, err := b.Service.Save(ctx, kind, resource, account, fields, newTraceID())
	if err != nil {
		return nil, err
	}
	if pkg.Kind == vaultcrypto.KindSSHKey {
		b.cacheSSH(pkg.Resource, fields)
	}
	return pkg, nil
}

func (b *ServiceBackend) Update(ctx context.Context, id, resource, account string, fields map[string]string) error {
	pkg, err := b.Service.Update(ctx, id, resource, account, fields, newTraceID())
	if err != nil {
		return err
	}
	if pkg.Kind == vaultcrypto.KindSSHKey {
		b.cacheSSH(pkg.Resource, fields)
	}
	return nil
}

func (b *ServiceBackend) Delete(ctx context.Context, id string) error {
	return b.Service.Delete(ctx, id, newTraceID())
}

func (b *ServiceBackend) PutArchiveHash(ctx context.Context, credentialID, fileHash string) error {
	return b.Service.Vault.PutArchiveHash(ctx, credentialID, fileHash, newTraceID())
}

func (b *ServiceBackend) LookupArchiveHash(ctx context.Context, fileHash string) (string, error) {
	return b.Service.Vault.LookupArchiveHash(ctx, fileHash, newTraceID())
}

func (b *ServiceBackend) cacheSSH(resource string, fields map[string]string) {
	if b.SSHCachePath == "" {
		return
	}
	id, err := sshagent.IdentityFromFields(resource, fields)
	if err == nil {
		var cache *sshagent.PublicKeyCache
		if cache, err = sshagent.LoadPublicKeyCache(b.SSHCachePath); err == nil {
			err = cache.Put(resource, id)
		}
	}
	if err != nil && b.Warnf != nil {
		b.Warnf("could not cache the SSH public key for %s; ua-ssh-agent will ask for one approval to learn it", resource)
	}
}

func newTraceID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
