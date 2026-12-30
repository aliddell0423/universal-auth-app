//go:build !windows

package setup

import (
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/sshagent"
)

func startSSHAgent(agentBin string) {
	if _, err := os.Stat(agentBin); err != nil {
		return
	}
	if conn, err := net.DialTimeout("unix", sshagent.DefaultEndpoint(), time.Second); err == nil {
		conn.Close()
		return
	}
	cmd := exec.Command(agentBin)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	_ = cmd.Start()
}
