//go:build windows

package sshagent

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
)

func testAgentAddr(t *testing.T) string {
	t.Helper()
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return `\\.\pipe\ua-ssh-agent-test-` + hex.EncodeToString(b[:])
}

func dialTestAgent(addr string) (net.Conn, error) {
	timeout := 2 * time.Second
	return winio.DialPipe(addr, &timeout)
}
