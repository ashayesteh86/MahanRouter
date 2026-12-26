package tunnel

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// obj is a piece of the frpc file. The file is JSON, which frpc reads like
// TOML: every value is escaped by the encoder.
type obj map[string]any

// frpcProxy is the frpc entry of one valid, enabled service.
func frpcProxy(s Service, secret string) obj {
	p := obj{"name": s.ID}
	switch s.Type {
	case TypeHTTP:
		p["type"], p["customDomains"] = "http", []string{s.Hostname}
		p["localIP"], p["localPort"] = s.TargetHost, s.TargetPort
	case TypeHTTPS:
		// The visitor's TLS ends at the server, which checks the login.
		// This plugin speaks HTTPS to the device in the LAN and accepts
		// its self-signed certificate.
		p["type"], p["customDomains"] = "http", []string{s.Hostname}
		p["plugin"] = obj{"type": "http2https", "localAddr": net.JoinHostPort(s.TargetHost, strconv.Itoa(s.TargetPort))}
	case TypeTCP:
		p["type"], p["secretKey"] = "stcp", secret
		p["localIP"], p["localPort"] = s.TargetHost, s.TargetPort
	}
	return p
}

type frpcParams struct {
	Host, ServerName string
	Port             int
	SessionToken     string
	DeviceID         string
	AdminPort        int
	AdminPassword    string
	Proxies          []obj
}

// frpcConfig builds the whole frpc file. frpc's own defaults do not check
// the server's certificate and send no heartbeat, so both are set here.
func frpcConfig(p frpcParams) ([]byte, error) {
	proxies := p.Proxies
	if proxies == nil {
		proxies = []obj{}
	}
	return json.MarshalIndent(obj{
		"serverAddr":    p.Host,
		"serverPort":    p.Port,
		"loginFailExit": true, // the agent reconnects, with a fresh session
		"log":           obj{"to": "console", "level": "info", "disablePrintColor": true},
		"metadatas":     obj{"session_token": p.SessionToken, "device_id": p.DeviceID},
		"webServer":     obj{"addr": "127.0.0.1", "port": p.AdminPort, "user": "agent", "password": p.AdminPassword},
		"transport": obj{
			"protocol":          "tcp",
			"tcpMux":            true,
			"poolCount":         1,
			"heartbeatInterval": 20,
			"heartbeatTimeout":  60,
			"tls":               obj{"enable": true, "useSystemCa": true, "serverName": p.ServerName},
		},
		"proxies": proxies,
	}, "", " ")
}

// frpc is one run of the program: one connection to the server. When the
// connection is lost the run ends.
type frpc struct {
	params frpcParams
	file   string
	log    *slog.Logger
	cancel context.CancelFunc

	up   chan struct{} // closed after the login
	done chan struct{} // closed when the program is gone

	mu  sync.Mutex
	err *Error
}

func startFrpc(ctx context.Context, bin, runDir string, env []string, p frpcParams, log *slog.Logger) (*frpc, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p.AdminPort = l.Addr().(*net.TCPAddr).Port
	l.Close()
	p.AdminPassword = rand.Text()

	f := &frpc{params: p, file: filepath.Join(runDir, "frpc.json"), log: log, up: make(chan struct{}), done: make(chan struct{})}
	if err := f.write(); err != nil {
		return nil, err
	}
	ctx, f.cancel = context.WithCancel(ctx)
	cmd := exec.CommandContext(ctx, bin, "-c", f.file)
	cmd.Env = append([]string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}, env...) // no http_proxy from outside
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 3 * time.Second
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	if err := cmd.Start(); err != nil {
		f.cancel()
		return nil, errf(CodeTunnel, "the tunnel program (frpc) could not be started")
	}
	read := make(chan struct{})
	go func() { defer close(read); f.watch(pr) }()
	go func() {
		_ = cmd.Wait()
		pw.Close()
		<-read
		f.cancel()
		close(f.done)
	}()
	return f, nil
}

func (f *frpc) write() error {
	b, err := frpcConfig(f.params)
	if err != nil {
		return err
	}
	return writeSecret(f.file, b)
}

// watch follows frpc's output. frpc would reconnect by itself, but with the
// session token of its first login; the agent ends it instead.
func (f *frpc) watch(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	up := false
	for sc.Scan() {
		line := strings.ReplaceAll(sc.Text(), f.params.SessionToken, "***")
		switch {
		case strings.Contains(line, "login to server success"):
			if !up {
				up = true
				close(f.up)
			}
		case strings.Contains(line, "try to connect to server"):
			if up {
				f.fail(errf(CodeTunnel, "the connection to the server was lost"))
				f.cancel()
			}
		case strings.Contains(line, "connect to server error") || strings.Contains(line, "login to the server failed"):
			f.fail(loginError(line))
		case strings.Contains(line, "[E]") || strings.Contains(line, "[W]"):
			f.log.Warn("frpc", "line", line)
		}
	}
	_, _ = io.Copy(io.Discard, r) // a line that is too long must not block frpc
}

func loginError(line string) *Error {
	if c := codeInText(line); c != "" {
		return errf(c, "the server refused the tunnel")
	}
	switch {
	case strings.Contains(line, "certificate has expired or is not yet valid"):
		return errf(CodeClock, "the server's certificate is not valid now; check the router's clock")
	case strings.Contains(line, "x509:"):
		return errf(CodeCert, "the server's certificate could not be verified")
	case strings.Contains(line, "no such host"):
		return errf(CodeDNS, "the server's name could not be resolved")
	}
	return errf(CodeTunnel, "the tunnel server could not be reached")
}

// fail keeps the first reason.
func (f *frpc) fail(e *Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err == nil {
		f.err = e
	}
}

func (f *frpc) reason() *Error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err == nil {
		return errf(CodeTunnel, "the tunnel program stopped")
	}
	return f.err
}

func (f *frpc) stop() {
	f.cancel()
	<-f.done
}

func (f *frpc) admin(ctx context.Context, path string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("http://127.0.0.1:%d%s", f.params.AdminPort, path), nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth("agent", f.params.AdminPassword)
	res, err := adminHTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if res.StatusCode == http.StatusBadRequest {
		return fmt.Errorf("frpc %s: %w", path, errRejected)
	}
	if res.StatusCode != 200 {
		return fmt.Errorf("frpc %s: %s", path, res.Status)
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// errRejected: frpc itself refused the new file. Any other failure means
// the control interface is not there.
var errRejected = errors.New("the services were refused")

var adminHTTP = &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

// reload changes the services of a running tunnel. Services that did not
// change keep their connections.
func (f *frpc) reload(ctx context.Context, proxies []obj) error {
	f.params.Proxies = proxies
	if err := f.write(); err != nil {
		return err
	}
	return f.admin(ctx, "/api/reload", nil)
}

type proxyState struct{ Status, Err string }

// proxies returns frpc's view of every service.
func (f *frpc) proxies(ctx context.Context) (map[string]proxyState, error) {
	var m map[string][]struct {
		Name   string `json:"name"`
		Status string `json:"status"`
		Err    string `json:"err"`
	}
	if err := f.admin(ctx, "/api/status", &m); err != nil {
		return nil, err
	}
	out := map[string]proxyState{}
	for _, l := range m {
		for _, p := range l {
			out[p.Name] = proxyState{p.Status, p.Err}
		}
	}
	return out, nil
}
