// Command mahan-agent is core-agent: it owns the router configuration and
// serves the management API.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ashayesteh86/MahanRouter/internal/agent"
	"github.com/ashayesteh86/MahanRouter/internal/api"
	"github.com/ashayesteh86/MahanRouter/internal/apply"
	"github.com/ashayesteh86/MahanRouter/internal/config"
	"github.com/ashayesteh86/MahanRouter/internal/panel"
	"github.com/ashayesteh86/MahanRouter/internal/store"
)

var version = "dev"

func main() {
	stateDir := flag.String("state", "/var/lib/mahan-router", "state directory (config repo, manifest)")
	root := flag.String("root", "/", "filesystem root for rendered files (lab: a temp dir)")
	socket := flag.String("socket", "/run/mahan-router/agent.sock", "Unix socket for local tools")
	listen := flag.String("listen", "", "optional TCP address for the API, e.g. 127.0.0.1:8090")
	tokenFile := flag.String("token-file", "/etc/mahan-router/api-token", "bearer token file for the TCP API")
	noReload := flag.Bool("no-reload", false, "write files but do not reload services (lab mode)")
	panelListen := flag.String("panel-listen", "", "HTTPS address for the web panel, e.g. :443 (empty = off)")
	panelHTTP := flag.String("panel-http", "", "plain-HTTP address that redirects to the panel, e.g. :80")
	panelUsers := flag.String("panel-users", "/etc/mahan-router/panel-users.json", "panel user file")
	panelCert := flag.String("panel-cert", "/etc/mahan-router/panel.crt", "panel TLS certificate (self-signed one is created if missing)")
	panelKey := flag.String("panel-key", "/etc/mahan-router/panel.key", "panel TLS key")
	platform := flag.String("platform", "", "\"hosted\": run as an add-on on another firmware; only the firewall is managed, with iptables")
	remove := flag.Bool("remove", false, "hosted mode: take our chains and sets out of the firewall and exit")
	flag.Parse()
	switch *platform {
	case "":
	case "hosted":
		config.Hosted = true
	default:
		fmt.Fprintf(os.Stderr, "unknown platform %q\n", *platform)
		os.Exit(2)
	}
	if *remove {
		if !config.Hosted {
			fmt.Fprintln(os.Stderr, "-remove needs -platform hosted")
			os.Exit(2)
		}
		(&apply.Applier{}).RemoveHosted()
		return
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	log.Info("mahan-agent starting", "version", version, "root", *root, "state", *stateDir)

	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		log.Error("state dir", "err", err)
		os.Exit(1)
	}
	ag := &agent.Agent{
		Store: &store.Store{Dir: *stateDir},
		Applier: &apply.Applier{
			Root: *root, StateDir: *stateDir, Reload: !*noReload, Precheck: true, Log: log,
		},
		Log: log,
	}
	factory := func() *config.Config {
		if config.Hosted {
			h, _ := os.Hostname()
			port := 0
			if _, p, err := net.SplitHostPort(*panelListen); err == nil {
				port, _ = strconv.Atoi(p)
			}
			return config.HostedDefault("/sys/class/net", h, port)
		}
		nics, err := config.DetectNICs("/sys/class/net")
		if err != nil {
			log.Warn("NIC detection failed", "err", err)
		}
		return config.FactoryDefault(nics)
	}
	if err := ag.Boot(factory); err != nil {
		// Keep serving the API so the operator can fix the config.
		log.Error("boot apply failed", "err", err)
	}

	if config.Hosted && !*noReload {
		// The host firmware rebuilds its firewall now and then; keep our
		// jumps first in its chains.
		go func() {
			for range time.Tick(20 * time.Second) {
				if err := ag.Applier.EnsureHostedJumps(); err != nil {
					log.Warn("hosted firewall jumps", "err", err)
				}
			}
		}()
	}

	srv := &api.Server{Agent: ag, Version: version}
	var servers []*http.Server

	_ = os.MkdirAll(filepath.Dir(*socket), 0o750)
	_ = os.Remove(*socket)
	ul, err := net.Listen("unix", *socket)
	if err != nil {
		log.Error("listen unix", "err", err)
		os.Exit(1)
	}
	_ = os.Chmod(*socket, 0o660)
	us := &http.Server{Handler: srv.Handler(true), ReadHeaderTimeout: 10 * time.Second}
	servers = append(servers, us)
	go serve(log, us, ul)

	if *listen != "" {
		tok, err := os.ReadFile(*tokenFile)
		if err != nil || len(strings.TrimSpace(string(tok))) < 16 {
			log.Error("TCP API needs a token of at least 16 characters", "file", *tokenFile)
			os.Exit(1)
		}
		srv.Token = strings.TrimSpace(string(tok))
		tl, err := net.Listen("tcp", *listen)
		if err != nil {
			log.Error("listen tcp", "err", err)
			os.Exit(1)
		}
		ts := &http.Server{Handler: srv.Handler(false), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, ts)
		go serve(log, ts, tl)
		log.Info("TCP API listening", "addr", *listen)
	}

	if *panelListen != "" {
		users := &panel.Users{Path: *panelUsers}
		if err := users.Load(); err != nil {
			log.Error("panel users", "err", err)
		} else {
			host, _ := os.Hostname()
			cert, err := panel.LoadOrCreateCert(*panelCert, *panelKey, host)
			if err != nil {
				log.Error("panel certificate", "err", err)
			} else {
				ps := &panel.Server{Users: users, API: srv.Routes(), Version: version}
				hs := &http.Server{
					Addr: *panelListen, Handler: ps.Handler(), ReadHeaderTimeout: 10 * time.Second,
					TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
				}
				servers = append(servers, hs)
				go func() {
					// The panel binds to all addresses; the router firewall decides who
					// may reach it (the factory default allows the LAN only).
					for {
						err := hs.ListenAndServeTLS("", "")
						if errors.Is(err, http.ErrServerClosed) {
							return
						}
						log.Error("panel listener", "err", err)
						time.Sleep(5 * time.Second)
					}
				}()
				log.Info("web panel listening", "addr", *panelListen)
				if *panelHTTP != "" {
					_, port, _ := net.SplitHostPort(*panelListen)
					rs := &http.Server{Addr: *panelHTTP, Handler: panel.RedirectHTTPS(port), ReadHeaderTimeout: 10 * time.Second}
					servers = append(servers, rs)
					go func() {
						if err := rs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
							log.Error("panel http redirect", "err", err)
						}
					}()
				}
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	if config.Hosted {
		apply.HostedStop() // tunnel programs and policy routing go with the agent
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(sctx)
	}
	log.Info("stopped")
}

func serve(log *slog.Logger, s *http.Server, l net.Listener) {
	if err := s.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("api server", "err", err)
	}
}
