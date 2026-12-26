// mahan-tunnel publishes services of a router without a public IP through
// the Mahan Tunnel server (docs/tunnel-contract.md). It runs as its own
// unprivileged user and is controlled by mahan-agent over a Unix socket.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ashayesteh86/MahanRouter/internal/tunnel"
)

var (
	version = "dev"
	// defaultDomain is TUNNEL_DOMAIN of the build (make TUNNEL_DOMAIN=...).
	defaultDomain = ""
)

func main() {
	stateDir := flag.String("state", "/var/lib/mahan-tunnel", "directory of the device key (mode 0700)")
	runDir := flag.String("run", "/run/mahan-tunnel", "directory of the socket and the frpc file")
	conf := flag.String("config", "/etc/mahan-router/tunnel.json", "service domain, written by mahan-agent")
	frpc := flag.String("frpc", "/usr/sbin/frpc", "frpc program")
	ver := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *ver {
		fmt.Println("mahan-tunnel", version)
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	fatal := func(msg string, err error) {
		log.Error(msg, "err", err)
		os.Exit(1)
	}
	syscall.Umask(0o077)
	for _, d := range []string{*stateDir, *runDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			fatal("directory", err)
		}
	}
	domain := defaultDomain
	if b, err := os.ReadFile(*conf); err == nil {
		var c struct {
			Domain string `json:"domain"`
		}
		if err := json.Unmarshal(b, &c); err != nil {
			fatal("config", err)
		}
		if c.Domain != "" {
			domain = c.Domain
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		fatal("config", err)
	}
	if domain != "" && !tunnel.HostnameOK(domain) {
		fatal("config", errors.New("the service domain is not a domain name"))
	}
	// The API client and frpc must trust the same authorities; frpc gets no
	// other variable of ours.
	var env []string
	for _, k := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
		if v := os.Getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	a, err := tunnel.New(tunnel.Options{StateDir: *stateDir, RunDir: *runDir, Domain: domain, Version: version, Frpc: *frpc, Log: log, Env: env})
	if err != nil {
		fatal("state", err)
	}
	sock := filepath.Join(*runDir, "control.sock")
	_ = os.Remove(sock)
	l, err := net.Listen("unix", sock)
	if err != nil {
		fatal("socket", err)
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		fatal("socket", err)
	}
	srv := &http.Server{Handler: a.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			fatal("socket", err)
		}
	}()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("mahan-tunnel starting", "version", version, "domain", domain)
	a.Run(ctx)
	_ = srv.Close()
}
