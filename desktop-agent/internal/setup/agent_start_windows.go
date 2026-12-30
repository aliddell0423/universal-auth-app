//go:build windows

package setup

import (
	"context"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/sshagent"
)

func startSSHAgent(agentBin string) {
	if _, err := os.Stat(agentBin); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if conn, err := winio.DialPipeContext(ctx, sshagent.DefaultEndpoint()); err == nil {
		conn.Close()
		return
	}
	cmd := exec.Command(agentBin)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP}
	_ = cmd.Start()
}
