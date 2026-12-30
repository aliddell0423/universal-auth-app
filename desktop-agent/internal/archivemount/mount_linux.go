//go:build linux

package archivemount

import (
	"sync"
	"time"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
)

type linuxMount struct {
	mu     sync.Mutex
	server *fuse.Server
}

func mountDir(root, mountpoint string) (mountHandle, error) {
	loop, err := fs.NewLoopbackRoot(root)
	if err != nil {
		return nil, err
	}
	sec := time.Second
	server, err := fs.Mount(mountpoint, loop, &fs.Options{
		AttrTimeout:  &sec,
		EntryTimeout: &sec,
		MountOptions: fuse.MountOptions{FsName: "ua-archive", Name: "ua-archive"},
	})
	if err != nil {
		return nil, err
	}
	return &linuxMount{server: server}, nil
}

func (m *linuxMount) unmount() error {
	if m == nil || m.server == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// Unmount is not safe to call twice at once; the user unmount and the
	// save path can overlap — see TestUnmountSavesMountEdits.
	_ = m.server.Unmount()
	return nil
}

func (m *linuxMount) wait() {
	m.server.Wait()
}
