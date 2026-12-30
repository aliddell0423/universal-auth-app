//go:build windows

package archivemount

import (
	"fmt"
	"os"
	"os/exec"
	"sync"
)

type windowsMount struct {
	mu         sync.Mutex
	mountpoint string
	done       chan struct{}
	once       sync.Once
}

func mountDir(root, mountpoint string) (mountHandle, error) {
	if err := os.Remove(mountpoint); err != nil {
		return nil, err
	}
	cmd := exec.Command("cmd", "/c", "mklink", "/J", mountpoint, root)
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.Mkdir(mountpoint, 0o700)
		return nil, fmt.Errorf("windows folder mount: %v (%s)", err, out)
	}
	return &windowsMount{mountpoint: mountpoint, done: make(chan struct{})}, nil
}

func (m *windowsMount) unmount() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.once.Do(func() { close(m.done) })
	err := os.Remove(m.mountpoint)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (m *windowsMount) wait() {
	<-m.done
}
