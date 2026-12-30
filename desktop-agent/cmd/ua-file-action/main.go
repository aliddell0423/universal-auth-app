// ua-file-action is the Dolphin and Windows Explorer helper for encrypt and decrypt.
package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/archives"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/logins"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "ua-file-action: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: ua-file-action encrypt|decrypt|hold <path>")
	}
	switch args[0] {
	case "encrypt":
		if len(args) != 2 {
			return fmt.Errorf("usage: ua-file-action encrypt <path>")
		}
		return encryptPath(args[1])
	case "decrypt":
		if len(args) != 2 {
			return fmt.Errorf("usage: ua-file-action decrypt <path>")
		}
		return decryptPath(args[1], false)
	case "hold":
		if len(args) != 3 {
			return fmt.Errorf("usage: ua-file-action hold <archive> <mountpoint>")
		}
		return holdMount(args[1], args[2])
	default:
		return fmt.Errorf("unknown action %q", args[0])
	}
}

func encryptPath(source string) error {
	svc, err := logins.Load()
	if err != nil {
		return err
	}
	dest := archives.DefaultDestination(source, false)
	if !archives.DestinationFree(dest) {
		return fmt.Errorf("destination already exists: %s", dest)
	}
	_, err = archives.Encrypt(context.Background(), svc, source, dest, archives.LabelFor(source))
	return err
}

func decryptPath(source string, hold bool) error {
	dest := archives.DefaultDestination(source, true)
	if !archives.DestinationFree(dest) {
		return fmt.Errorf("destination already exists: %s", dest)
	}
	if !hold {
		// Folder mounts must stay alive after the file-manager action returns.
		self, err := os.Executable()
		if err != nil {
			return err
		}
		cmd := exec.Command(self, "hold", source, dest)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			return err
		}
		return nil
	}
	return holdMount(source, dest)
}

func holdMount(source, dest string) error {
	svc, err := logins.Load()
	if err != nil {
		return err
	}
	sess, err := archives.Decrypt(context.Background(), svc, source, dest)
	if err != nil {
		return err
	}
	if sess == nil {
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan struct{})
	go func() {
		sess.Wait()
		close(done)
	}()
	select {
	case <-ctx.Done():
		return sess.SaveAndUnmount()
	case <-done:
		return nil
	}
}
