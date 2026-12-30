package setup

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/sshagent"
)

const sshConfigBegin = "# BEGIN Universal Auth"
const sshConfigEnd = "# END Universal Auth"

func (r *Report) runDesktopIntegration(opts Options) {
	if opts.CheckOnly || opts.ConfigPath != "" {
		r.add(Step{Name: "desktop integration", Status: Skip, Message: "Skipped for check-only or test configuration."})
		return
	}
	home, err := os.UserHomeDir()
	if err != nil {
		r.add(Step{Name: "desktop integration", Status: Fail, Code: "UA-SETUP-010", Message: "Could not determine the home directory.", Detail: err.Error()})
		return
	}
	binDir := filepath.Join(home, ".local", "bin")
	if runtime.GOOS == "windows" {
		binDir = filepath.Join(home, "AppData", "Local", "universal-auth")
	}
	_ = os.MkdirAll(binDir, 0o700)
	actionBin := filepath.Join(binDir, fileActionName())
	agentBin := filepath.Join(binDir, sshAgentName())
	copySiblingBinary(actionBin)
	copySiblingBinary(agentBin)
	if err := installDesktopFiles(home, actionBin, agentBin); err != nil {
		r.add(Step{Name: "desktop integration", Status: Fail, Code: "UA-SETUP-011", Message: "Could not install file-manager or SSH integration.", Detail: err.Error()})
		return
	}
	startSSHAgent(agentBin)
	r.add(Step{Name: "desktop integration", Status: Update, Message: "Installed Dolphin or Explorer actions and SSH agent startup."})
}

func copySiblingBinary(dest string) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	src := filepath.Join(filepath.Dir(exe), filepath.Base(dest))
	data, err := os.ReadFile(src)
	if err != nil {
		return
	}
	_ = os.WriteFile(dest, data, 0o755)
}

func fileActionName() string {
	if runtime.GOOS == "windows" {
		return "ua-file-action.exe"
	}
	return "ua-file-action"
}

func sshAgentName() string {
	if runtime.GOOS == "windows" {
		return "ua-ssh-agent.exe"
	}
	return "ua-ssh-agent"
}

func installDesktopFiles(home, actionBin, agentBin string) error {
	if runtime.GOOS == "windows" {
		return installWindowsDesktop(actionBin, agentBin)
	}
	return installLinuxDesktop(home, actionBin, agentBin)
}

func installLinuxDesktop(home, actionBin, agentBin string) error {
	menuDir := filepath.Join(home, ".local", "share", "kio", "servicemenus")
	if err := os.MkdirAll(menuDir, 0o755); err != nil {
		return err
	}
	menu := fmt.Sprintf(`[Desktop Entry]
Type=Service
MimeType=all/allfiles;inode/directory;application/octet-stream;
Actions=UAEncrypt;UADecrypt;
X-KDE-Priority=TopLevel
X-KDE-ServiceTypes=KonqPopupMenu/Plugin

[Desktop Action UAEncrypt]
Name=Encrypt with Universal Auth
Icon=document-encrypt
Exec="%s" encrypt %%f

[Desktop Action UADecrypt]
Name=Decrypt with Universal Auth
Icon=document-decrypt
Exec="%s" decrypt %%f
`, actionBin, actionBin)
	menuPath := filepath.Join(menuDir, "universal-auth.desktop")
	if err := os.WriteFile(menuPath, []byte(menu), 0o644); err != nil {
		return err
	}
	// Plasma only runs user servicemenus that are marked executable.
	if err := os.Chmod(menuPath, 0o755); err != nil {
		return err
	}
	autoDir := filepath.Join(home, ".config", "autostart")
	if err := os.MkdirAll(autoDir, 0o755); err != nil {
		return err
	}
	auto := fmt.Sprintf(`[Desktop Entry]
Type=Application
Name=Universal Auth SSH agent
Exec=%s
X-KDE-autostart-after=panel
`, agentBin)
	if err := os.WriteFile(filepath.Join(autoDir, "ua-ssh-agent.desktop"), []byte(auto), 0o644); err != nil {
		return err
	}
	return writeSSHIdentityAgent(home, sshagent.DefaultEndpoint())
}

func writeSSHIdentityAgent(home, endpoint string) error {
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(sshDir, "config")
	existing, _ := os.ReadFile(path)
	text := string(existing)
	block := sshConfigBegin + "\nHost *\n  IdentityAgent \"" + endpoint + "\"\n" + sshConfigEnd + "\n"
	if strings.Contains(text, sshConfigBegin) {
		start := strings.Index(text, sshConfigBegin)
		end := strings.Index(text, sshConfigEnd)
		if end >= start {
			end += len(sshConfigEnd)
			text = strings.TrimSpace(text[:start]+text[end:]) + "\n"
		}
	}
	text = strings.TrimSpace(text)
	if text != "" {
		text += "\n\n"
	}
	text += block
	return os.WriteFile(path, []byte(text), 0o600)
}

func installWindowsDesktop(actionBin, agentBin string) error {
	cmds := [][]string{
		{"add", `HKCU\Software\Classes\*\shell\UAEncrypt`, "/ve", "/d", "Encrypt with Universal Auth", "/f"},
		{"add", `HKCU\Software\Classes\*\shell\UAEncrypt\command`, "/ve", "/d", `"` + actionBin + `" encrypt "%1"`, "/f"},
		{"add", `HKCU\Software\Classes\Directory\shell\UAEncrypt`, "/ve", "/d", "Encrypt with Universal Auth", "/f"},
		{"add", `HKCU\Software\Classes\Directory\shell\UAEncrypt\command`, "/ve", "/d", `"` + actionBin + `" encrypt "%1"`, "/f"},
		{"add", `HKCU\Software\Classes\*\shell\UADecrypt`, "/ve", "/d", "Decrypt with Universal Auth", "/f"},
		{"add", `HKCU\Software\Classes\*\shell\UADecrypt\command`, "/ve", "/d", `"` + actionBin + `" decrypt "%1"`, "/f"},
		{"add", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "/v", "UniversalAuthSSHAgent", "/d", `"` + agentBin + `"`, "/f"},
	}
	for _, args := range cmds {
		if out, err := exec.Command("reg", args...).CombinedOutput(); err != nil {
			return fmt.Errorf("reg %v: %v (%s)", args, err, out)
		}
	}
	return nil
}
