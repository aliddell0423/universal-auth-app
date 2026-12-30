//go:build !windows

package sshagent

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

func testAgentAddr(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "agent.sock")
}

func dialTestAgent(addr string) (net.Conn, error) {
	return net.DialTimeout("unix", addr, 2*time.Second)
}
