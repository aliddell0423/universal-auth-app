package setup

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWriteSSHIdentityAgent(t *testing.T) {
	home := t.TempDir()
	if err := writeSSHIdentityAgent(home, "/home/test/.ssh/ua-ssh-agent.sock"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	if !strings.Contains(text, `IdentityAgent "/home/test/.ssh/ua-ssh-agent.sock"`) {
		t.Fatalf("missing IdentityAgent: %s", text)
	}
	if err := writeSSHIdentityAgent(home, "/home/test/.ssh/ua-ssh-agent.sock"); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(filepath.Join(home, ".ssh", "config"))
	if strings.Count(string(data), sshConfigBegin) != 1 {
		t.Fatalf("duplicate ssh block: %s", data)
	}
}

func TestInstallLinuxDesktopMarksServicemenuExecutable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Dolphin servicemenus are installed on Linux")
	}
	home := t.TempDir()
	action := filepath.Join(home, "ua-file-action")
	agent := filepath.Join(home, "ua-ssh-agent")
	if err := installLinuxDesktop(home, action, agent); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(home, ".local", "share", "kio", "servicemenus", "universal-auth.desktop"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&0o111 == 0 {
		t.Fatalf("servicemenu is not executable: %v", info.Mode())
	}
}
