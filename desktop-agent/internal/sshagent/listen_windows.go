//go:build windows

package sshagent

import (
	"net"

	"github.com/Microsoft/go-winio"
)

const windowsAgentPipe = `\\.\pipe\openssh-ssh-agent`

func defaultEndpoint() string {
	return windowsAgentPipe
}

func listenEndpoint(path string) (net.Listener, error) {
	return winio.ListenPipe(path, nil)
}
