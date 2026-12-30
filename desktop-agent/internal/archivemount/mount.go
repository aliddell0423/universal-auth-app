package archivemount

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/filecrypt"
)

// Session is one writable folder mount backed by a private extract directory.
type Session struct {
	Archive    string
	KeyID      string
	Mountpoint string
	RootName   string
	staging    string
	extract    string
	key        []byte
	platform   mountHandle
	OnSaved    func(archive, keyID, fileHash string)
	mu         sync.Mutex
	closed     bool
	done       chan struct{}
}

type mountHandle interface {
	unmount() error
	wait()
}

// MountFolder decrypts a folder archive and mounts the folder contents writable
// at mountpoint. mountpoint must not already exist.
func MountFolder(ctx context.Context, archive, mountpoint, keyID string, key []byte) (*Session, error) {
	if len(key) != filecrypt.KeySize {
		return nil, filecrypt.ErrInvalidKey
	}
	rootName, isDir, err := filecrypt.InspectRoot(ctx, archive, key)
	if err != nil {
		return nil, err
	}
	if !isDir {
		return nil, fmt.Errorf("archivemount: archive is not a folder")
	}
	if err := os.Mkdir(mountpoint, 0o700); err != nil {
		return nil, err
	}
	staging, err := os.MkdirTemp(filepath.Dir(mountpoint), ".ua-mount-*")
	if err != nil {
		os.Remove(mountpoint)
		return nil, err
	}
	extract := filepath.Join(staging, "extract")
	if err := filecrypt.Decrypt(ctx, archive, extract, key); err != nil {
		os.RemoveAll(staging)
		os.Remove(mountpoint)
		return nil, err
	}
	root := filepath.Join(extract, rootName)
	handle, err := mountDir(root, mountpoint)
	if err != nil {
		os.RemoveAll(staging)
		os.Remove(mountpoint)
		return nil, err
	}
	held := append([]byte(nil), key...)
	s := &Session{
		Archive: archive, KeyID: keyID, Mountpoint: mountpoint, RootName: rootName,
		staging: staging, extract: extract, key: held, platform: handle, done: make(chan struct{}),
	}
	go func() {
		handle.wait()
		_ = s.SaveAndUnmount()
	}()
	return s, nil
}

// SaveAndUnmount writes the mount edits back into the opened archive, then
// unmounts and removes the private extract. The plaintext original is not deleted.
func (s *Session) SaveAndUnmount() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.platform != nil {
		// Unmount stops further edits. An already-unmounted folder is fine so
		// the Wait goroutine can still save — see TestUnmountSavesMountEdits.
		_ = s.platform.unmount()
	}
	root := filepath.Join(s.extract, s.RootName)
	err := filecrypt.EncryptReplace(context.Background(), root, s.Archive, s.KeyID, s.key)
	if err != nil {
		s.closed = false
		return err
	}
	clear(s.key)
	_ = os.RemoveAll(s.staging)
	_ = os.Remove(s.Mountpoint)
	if s.OnSaved != nil {
		if hash, err := filecrypt.HashFile(s.Archive); err == nil {
			s.OnSaved(s.Archive, s.KeyID, hash)
		}
	}
	close(s.done)
	return nil
}

// Wait blocks until the mount has been saved and unmounted.
func (s *Session) Wait() {
	if s == nil || s.done == nil {
		return
	}
	<-s.done
}

// Manager tracks mounts owned by one process.
type Manager struct {
	mu       sync.Mutex
	sessions []*Session
}

func (m *Manager) Add(s *Session) {
	m.mu.Lock()
	m.sessions = append(m.sessions, s)
	m.mu.Unlock()
}

// SaveAll saves and unmounts every tracked mount.
func (m *Manager) SaveAll() error {
	m.mu.Lock()
	sessions := append([]*Session(nil), m.sessions...)
	m.sessions = nil
	m.mu.Unlock()
	var first error
	for _, s := range sessions {
		if err := s.SaveAndUnmount(); err != nil && first == nil {
			first = err
		}
	}
	return first
}
