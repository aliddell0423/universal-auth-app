package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/term"

	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/config"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/logins"
	"github.com/aliddell0423/universal-auth-app/desktop-agent/internal/vaultui"
)

func main() {
	assetsDir := flag.String("assets", "", "serve a built vault-ui directory instead of the embedded copy (development only)")
	timeout := flag.Duration("timeout", 90*time.Second, "Pixel approval timeout per step")
	flag.Parse()

	logger := log.New(os.Stderr, "ua-vault-ui: ", log.LstdFlags)
	if !term.IsTerminal(int(os.Stdout.Fd())) {
		logger.Fatal("stdout must be a terminal so the one-time launch link is never written to a file or log")
	}

	var assets fs.FS
	var err error
	if *assetsDir != "" {
		assets, err = vaultui.DirAssets(os.DirFS(*assetsDir))
	} else {
		assets, err = vaultui.EmbeddedAssets()
	}
	if err != nil {
		logger.Fatal(err)
	}

	svc, err := logins.Load()
	if err != nil {
		logger.Fatal(err)
	}
	svc.Timeout = *timeout

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		logger.Fatal(err)
	}
	srv, err := vaultui.New(vaultui.Config{
		Backend:   &vaultui.ServiceBackend{Service: svc, SSHCachePath: config.SSHPublicKeysPath(), Warnf: logger.Printf},
		Assets:    assets,
		Addr:      ln.Addr().String(),
		Logf:      logger.Printf,
		OpTimeout: *timeout + time.Minute,
	})
	if err != nil {
		logger.Fatal(err)
	}
	hs := srv.HTTPServer()
	hs.ErrorLog = logger
	go func() {
		if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Fatal(err)
		}
	}()

	printLaunch(srv, logger)
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			printLaunch(srv, logger)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	<-ctx.Done()
	stop()
	srv.Close()
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = hs.Shutdown(sctx)
}

func printLaunch(srv *vaultui.Server, logger *log.Logger) {
	u, err := srv.IssueLaunch()
	if err != nil {
		logger.Printf("could not issue a launch link: %v", err)
		return
	}
	fmt.Fprintf(os.Stdout, "\nOpen this one-time link in your browser (single use, expires in 5 minutes):\n\n  %s\n\nPress Enter for a new link; opening a new link ends the previous browser session. Ctrl-C quits.\n", u)
}
