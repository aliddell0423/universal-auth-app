package sshagent

import (
	"net"
	"os"
	"path/filepath"
)

// DefaultEndpoint is the agent address OpenSSH should use without SSH_AUTH_SOCK.
func DefaultEndpoint() string {
	return defaultEndpoint()
}

// Listen opens the platform SSH agent endpoint.
func Listen(path string) (net.Listener, error) {
	if path == "" {
		path = DefaultEndpoint()
	}
	return listenEndpoint(path)
}

func homeSSHDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return os.TempDir()
	}
	dir := filepath.Join(home, ".ssh")
	_ = os.MkdirAll(dir, 0o700)
	return dir
}
