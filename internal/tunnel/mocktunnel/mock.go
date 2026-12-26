// Package mocktunnel is a stand-in for the Mahan Tunnel server, for tests
// and demos. It implements docs/tunnel-contract.md in memory and runs a real
// frps, whose plugin hooks enforce the login rules. It is not a server to
// offer to anyone.
package mocktunnel

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

type obj = map[string]any

// Device is a device registered in the (imaginary) customer panel.
type Device struct {
	ID, Name  string
	PublicKey []byte
	Revoked   bool
	Services  []obj
	Revision  int
	DDNSOn    bool
	LastState obj // last /status body
	Logins    int
}

type token struct {
	device  *Device
	key     []byte // the key it was used with
	expires time.Time
}

// Server is the mock.
type Server struct {
	Domain   string
	Dir      string // CA file and frps config go here
	Frps     string // frps program
	CAFile   string
	APIAddr  string // host:port to listen on
	FrpsAddr string // host:port frps listens on
	HTTPAddr string // host:port visitors reach (plain http in the mock)

	SubExpires time.Time

	mu       sync.Mutex
	observed string // observed_ip of /ddns; empty = the caller's address
	expired  bool
	tokens   map[string]*token
	devices  map[string]*Device
	nonces   map[string]string // nonce -> device
	sessions map[string]*Device
	runs     map[string]*Device // live frp connections by run id
	hang     chan struct{}      // requests wait here while it is set
	seen     []string           // "METHOD path", for tests

	cert   tls.Certificate
	api    *http.Server
	plugin *http.Server
	frps   *exec.Cmd
	conf   string
}

// Start brings up the API and frps. Addresses with port 0 are not supported:
// frps needs to know them; use FreePort.
func (s *Server) Start() error {
	s.tokens, s.devices, s.nonces = map[string]*token{}, map[string]*Device{}, map[string]string{}
	s.sessions, s.runs = map[string]*Device{}, map[string]*Device{}
	if s.SubExpires.IsZero() {
		s.SubExpires = time.Now().AddDate(0, 6, 0)
	}
	if err := s.certificates(); err != nil {
		return err
	}
	pl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	s.plugin = &http.Server{Handler: http.HandlerFunc(s.hook)}
	go func() { _ = s.plugin.Serve(pl) }()
	if err := s.writeFrps(pl.Addr().String()); err != nil {
		return err
	}
	if err := s.StartAPI(); err != nil {
		return err
	}
	return s.StartFrps()
}

// Stop ends everything.
func (s *Server) Stop() {
	s.StopFrps()
	s.StopAPI()
	_ = s.plugin.Close()
}

// StartAPI (re)opens the Router API.
func (s *Server) StartAPI() error {
	l, err := net.Listen("tcp", s.APIAddr)
	if err != nil {
		return err
	}
	s.api = &http.Server{Handler: s.routes(), TLSConfig: &tls.Config{Certificates: []tls.Certificate{s.cert}}}
	go func(a *http.Server) { _ = a.ServeTLS(l, "", "") }(s.api)
	return nil
}

// StopAPI closes it, with its connections.
func (s *Server) StopAPI() { _ = s.api.Close() }

// StartFrps starts frps and waits until it listens.
func (s *Server) StartFrps() error {
	s.frps = exec.Command(s.Frps, "-c", s.conf)
	log, err := os.OpenFile(filepath.Join(s.Dir, "frps.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()
	s.frps.Stdout, s.frps.Stderr = log, log
	if err := s.frps.Start(); err != nil {
		return err
	}
	for range 100 {
		if c, err := net.Dial("tcp", s.FrpsAddr); err == nil {
			c.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("frps does not listen on %s", s.FrpsAddr)
}

// StopFrps kills it, like a server that goes down.
func (s *Server) StopFrps() {
	_ = s.frps.Process.Kill()
	_ = s.frps.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runs = map[string]*Device{}
}

// FreePort finds a free TCP port on 127.0.0.1.
func FreePort() string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func port(addr string) int {
	_, p, _ := net.SplitHostPort(addr)
	var n int
	fmt.Sscan(p, &n)
	return n
}

func host(addr string) string { h, _, _ := net.SplitHostPort(addr); return h }

func (s *Server) writeFrps(plugin string) error {
	s.conf = filepath.Join(s.Dir, "frps.json")
	b, _ := json.Marshal(obj{
		"bindAddr": host(s.FrpsAddr), "bindPort": port(s.FrpsAddr), "proxyBindAddr": host(s.HTTPAddr), "vhostHTTPPort": port(s.HTTPAddr),
		"log":         obj{"to": "console", "level": "info", "disablePrintColor": true},
		"transport":   obj{"tcpMux": true, "heartbeatTimeout": 60, "tls": obj{"force": true, "certFile": filepath.Join(s.Dir, "server.crt"), "keyFile": filepath.Join(s.Dir, "server.key")}},
		"httpPlugins": []obj{{"name": "mahan", "addr": plugin, "path": "/hook", "ops": []string{"Login", "NewProxy", "Ping"}}},
	})
	return os.WriteFile(s.conf, b, 0o600)
}

func (s *Server) certificates() error {
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mock CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: s.Domain}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		DNSNames: []string{"api." + s.Domain, "connect." + s.Domain}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		return err
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	crt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kp := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
	s.CAFile = filepath.Join(s.Dir, "ca.crt")
	for f, b := range map[string][]byte{"ca.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), "server.crt": crt, "server.key": kp} {
		if err := os.WriteFile(filepath.Join(s.Dir, f), b, 0o644); err != nil {
			return err
		}
	}
	s.cert, err = tls.X509KeyPair(crt, kp)
	return err
}

// ---- the customer panel ----

func uuid() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// NewDevice registers a device and returns its token.
func (s *Server) NewDevice(name string) (*Device, string) {
	s.mu.Lock()
	d := &Device{ID: uuid(), Name: name, Revision: 1}
	s.devices[d.ID] = d
	s.mu.Unlock()
	return d, s.NewToken(d, 7*24*time.Hour)
}

// NewToken issues a token for a device; a bound router keeps working until
// the new token is used.
func (s *Server) NewToken(d *Device, valid time.Duration) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	t := "mht_" + base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[t] = &token{device: d, expires: time.Now().Add(valid)}
	return t
}

// Revoke refuses the device from now on and closes its tunnel.
func (s *Server) Revoke(d *Device) { s.mu.Lock(); defer s.mu.Unlock(); d.Revoked = true }

// SetExpired ends or renews the subscription.
func (s *Server) SetExpired(v bool) { s.mu.Lock(); defer s.mu.Unlock(); s.expired = v }

// SetObserved sets the address the server claims to see.
func (s *Server) SetObserved(ip string) { s.mu.Lock(); defer s.mu.Unlock(); s.observed = ip }

// Hang makes the API accept requests without answering until the returned
// function is called.
func (s *Server) Hang() (release func()) {
	h := make(chan struct{})
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hang = h
	return func() { s.mu.Lock(); s.hang = nil; s.mu.Unlock(); close(h) }
}

// DropSessions forgets every session token, like a server restart.
func (s *Server) DropSessions() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions = map[string]*Device{}
}

// SetService adds or replaces a service as the customer panel would.
func (s *Server) SetService(d *Device, svc obj) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d.set(svc)
}

// Requests returns "METHOD path" of every API call so far.

func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.seen...)
}

// State returns a copy of a device.
func (s *Server) State(d *Device) Device { s.mu.Lock(); defer s.mu.Unlock(); return *d }

func (d *Device) set(svc obj) {
	d.Revision++
	for i, o := range d.Services {
		if o["id"] == svc["id"] {
			n := append([]obj{}, d.Services...)
			n[i] = svc
			d.Services = n
			return
		}
	}
	d.Services = append(append([]obj{}, d.Services...), svc)
}

func (d *Device) list() obj {
	l := d.Services
	if l == nil {
		l = []obj{}
	}
	return obj{"revision": d.Revision, "services": l}
}

// ---- Router API ----

func send(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code string) {
	send(w, status, obj{"code": code, "message": "mock: " + code})
}

// refused returns the reason a device may not connect. s.mu held.
func (s *Server) refused(d *Device) string {
	switch {
	case d == nil:
		return "invalid_token"
	case d.Revoked:
		return "device_revoked"
	case s.expired:
		return "subscription_expired"
	}
	return ""
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	const p = "/api/router/v1"
	open := func(pattern string, fn func(w http.ResponseWriter, r *http.Request, in obj)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			var in obj
			_ = json.NewDecoder(r.Body).Decode(&in)
			s.mu.Lock()
			if h := s.hang; h != nil {
				s.mu.Unlock()
				<-h
				s.mu.Lock()
			}
			defer s.mu.Unlock()
			s.seen = append(s.seen, r.Method+" "+r.URL.Path[len(p):])
			fn(w, r, in)
		})
	}
	with := func(pattern string, fn func(w http.ResponseWriter, r *http.Request, in obj, d *Device)) {
		open(pattern, func(w http.ResponseWriter, r *http.Request, in obj) {
			d := s.sessions[bearer(r)]
			if d == nil {
				fail(w, 401, "session_expired")
				return
			}
			if c := s.refused(d); c != "" {
				fail(w, 403, c)
				return
			}
			fn(w, r, in, d)
		})
	}
	open("POST "+p+"/enroll", func(w http.ResponseWriter, r *http.Request, in obj) {
		t := s.tokens[bearer(r)]
		key, err := base64.StdEncoding.DecodeString(str(in["public_key"]))
		switch {
		case t == nil:
			fail(w, 401, "invalid_token")
		case err != nil || len(key) != ed25519.PublicKeySize:
			fail(w, 400, "invalid_request")
		case t.key != nil && !bytes.Equal(t.key, key):
			fail(w, 409, "token_already_used")
		case t.key == nil && time.Now().After(t.expires):
			fail(w, 401, "token_expired")
		default:
			t.key, t.device.PublicKey, t.device.Revoked = key, key, false
			send(w, 200, obj{"device_id": t.device.ID, "device_name": t.device.Name, "future_field": true})
		}
	})
	open("POST "+p+"/challenge", func(w http.ResponseWriter, r *http.Request, in obj) {
		b := make([]byte, 24)
		_, _ = rand.Read(b)
		n := base64.RawURLEncoding.EncodeToString(b)
		s.nonces[n] = str(in["device_id"])
		send(w, 200, obj{"nonce": n, "expires_at": time.Now().Add(time.Minute).UTC()})
	})
	open("POST "+p+"/session", func(w http.ResponseWriter, r *http.Request, in obj) {
		n, id := str(in["nonce"]), str(in["device_id"])
		d := s.devices[id]
		sig, _ := base64.StdEncoding.DecodeString(str(in["signature"]))
		known := s.nonces[n] == id && n != ""
		delete(s.nonces, n) // single use
		if d == nil || !known {
			fail(w, 401, "invalid_request")
			return
		}
		if !ed25519.Verify(d.PublicKey, []byte("mahan-tunnel-v1:"+id+":"+n), sig) {
			fail(w, 403, "device_revoked") // another router took the device over
			return
		}
		if c := s.refused(d); c != "" {
			fail(w, 403, c)
			return
		}
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		t := base64.RawURLEncoding.EncodeToString(b)
		s.sessions[t] = d
		send(w, 200, obj{"session_token": t, "expires_at": time.Now().Add(15 * time.Minute).UTC(),
			"tunnel": obj{"host": "connect." + s.Domain, "port": port(s.FrpsAddr)}, "device_name": d.Name,
			"subscription_expires_at": s.SubExpires.UTC(), "grace_until": s.SubExpires.AddDate(0, 0, 7).UTC()})
	})
	with("GET "+p+"/services", func(w http.ResponseWriter, r *http.Request, in obj, d *Device) { send(w, 200, d.list()) })
	with("PUT "+p+"/services/{id}", func(w http.ResponseWriter, r *http.Request, in obj, d *Device) {
		for _, o := range s.devices {
			for _, x := range o.Services {
				if x["hostname"] == in["hostname"] && x["id"] != in["id"] {
					fail(w, 409, "hostname_taken")
					return
				}
			}
		}
		if in["id"] != r.PathValue("id") {
			fail(w, 400, "invalid_request")
			return
		}
		d.set(in)
		send(w, 200, d.list())
	})
	with("DELETE "+p+"/services/{id}", func(w http.ResponseWriter, r *http.Request, in obj, d *Device) {
		var n []obj
		for _, x := range d.Services {
			if x["id"] != r.PathValue("id") {
				n = append(n, x)
			}
		}
		d.Services = n
		d.Revision++
		send(w, 200, d.list())
	})
	with("POST "+p+"/status", func(w http.ResponseWriter, r *http.Request, in obj, d *Device) {
		d.LastState = in
		send(w, 200, obj{"revision": d.Revision})
	})
	ddns := func(w http.ResponseWriter, r *http.Request, d *Device) {
		seen := s.observed
		if seen == "" {
			seen = host(r.RemoteAddr)
		}
		out := obj{"enabled": d.DDNSOn, "hostname": "office-7k2p.ddns." + s.Domain, "ip": nil, "updated_at": nil, "observed_ip": seen}
		if d.DDNSOn {
			out["ip"], out["updated_at"] = seen, time.Now().UTC()
		}
		send(w, 200, out)
	}
	with("GET "+p+"/ddns", func(w http.ResponseWriter, r *http.Request, in obj, d *Device) { ddns(w, r, d) })
	with("PUT "+p+"/ddns", func(w http.ResponseWriter, r *http.Request, in obj, d *Device) { d.DDNSOn = true; ddns(w, r, d) })
	with("DELETE "+p+"/ddns", func(w http.ResponseWriter, r *http.Request, in obj, d *Device) { d.DDNSOn = false; ddns(w, r, d) })
	return mux
}

func str(v any) string { s, _ := v.(string); return s }

func bearer(r *http.Request) string {
	const p = "Bearer "
	if h := r.Header.Get("Authorization"); len(h) > len(p) {
		return h[len(p):]
	}
	return ""
}

// ---- frps plugin ----

func (s *Server) hook(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Op      string `json:"op"`
		Content obj    `json:"content"`
	}
	_ = json.NewDecoder(r.Body).Decode(&q)
	s.mu.Lock()
	defer s.mu.Unlock()
	reject := func(code string) { send(w, 200, obj{"reject": true, "reject_reason": code}) }
	run := func() *Device { u, _ := q.Content["user"].(obj); return s.runs[str(u["run_id"])] }
	switch q.Op {
	case "Login":
		m, _ := q.Content["metas"].(obj)
		d := s.sessions[str(m["session_token"])]
		if d == nil || d.ID != str(m["device_id"]) {
			reject("session_expired")
			return
		}
		if c := s.refused(d); c != "" {
			reject(c)
			return
		}
		d.Logins++
		s.runs[d.ID] = d
		q.Content["run_id"] = d.ID // a new login replaces the older one
		send(w, 200, obj{"reject": false, "unchange": false, "content": q.Content})
	case "NewProxy":
		d := run()
		if c := s.refused(d); c != "" {
			reject(c)
			return
		}
		for _, x := range d.Services {
			if x["id"] == q.Content["proxy_name"] && x["enabled"] == true {
				if x["type"] == "tcp" {
					q.Content["sk"] = "server-secret"
				} else {
					q.Content["custom_domains"] = []any{x["hostname"]}
				}
				send(w, 200, obj{"reject": false, "unchange": false, "content": q.Content})
				return
			}
		}
		reject("not_found")
	case "Ping":
		// How the mock closes the tunnel of a revoked or expired device.
		if c := s.refused(run()); c != "" {
			reject(c)
			return
		}
		send(w, 200, obj{"reject": false, "unchange": true})
	default:
		send(w, 200, obj{"reject": false, "unchange": true})
	}
}

// Visit fetches a published http service like a visitor.
func (s *Server) Visit(ctx context.Context, hostname string) (int, string, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+s.HTTPAddr+"/", nil)
	req.Host = hostname
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	res, err := c.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer res.Body.Close()
	var b bytes.Buffer
	_, _ = b.ReadFrom(http.MaxBytesReader(nil, res.Body, 1<<20))
	return res.StatusCode, b.String(), nil
}
