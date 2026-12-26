package tunnel

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func svc(mod func(*Service)) Service {
	s := Service{ID: "0b9f4a51-7f0e-4d53-9c1e-2f6f0f7a1c11", Name: "Office camera", Type: TypeHTTP, Hostname: "camera.example.com",
		TargetHost: "192.168.1.50", TargetPort: 80, Access: AccessPublic, Enabled: true}
	if mod != nil {
		mod(&s)
	}
	return s
}

func TestSign(t *testing.T) {
	seed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	id := &identity{Seed: seed, DeviceID: "0b9f4a51-7f0e-4d53-9c1e-2f6f0f7a1c11"}
	// The public key of RFC 8032 test 1: keys are plain Ed25519.
	if got := hex.EncodeToString(id.public()); got != "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" {
		t.Fatalf("public key %s", got)
	}
	msg := []byte("mahan-tunnel-v1:0b9f4a51-7f0e-4d53-9c1e-2f6f0f7a1c11:abc")
	if !ed25519.Verify(id.public(), msg, id.sign("abc")) {
		t.Fatal("the signature does not cover the contract's string")
	}
	if ed25519.Verify(id.public(), msg, id.sign("abd")) {
		t.Fatal("the signature does not cover the nonce")
	}
}

func TestValidate(t *testing.T) {
	good := []func(*Service){
		nil,
		func(s *Service) { s.Type = TypeHTTPS; s.TargetPort = 65535 },
		func(s *Service) { s.Type = TypeTCP; s.Access = AccessLogin },
		func(s *Service) { s.TargetHost = "fd00::1" },
		func(s *Service) { s.TargetHost = "100.64.1.1" },
		func(s *Service) { s.Name = "دوربین دفتر" },
	}
	for i, m := range good {
		s := svc(m)
		if err := s.Validate(); err != nil {
			t.Errorf("good %d: %v", i, err)
		}
	}
	bad := map[string]func(*Service){
		"id":            func(s *Service) { s.ID = "../x" },
		"empty name":    func(s *Service) { s.Name = " " },
		"control char":  func(s *Service) { s.Name = "a\nb" },
		"type":          func(s *Service) { s.Type = "udp" },
		"one label":     func(s *Service) { s.Hostname = "camera" },
		"upper case":    func(s *Service) { s.Hostname = "Camera.example.com" },
		"template":      func(s *Service) { s.Hostname = "{{.Envs.X}}.example.com" },
		"wildcard":      func(s *Service) { s.Hostname = "*.example.com" },
		"ip as host":    func(s *Service) { s.Hostname = "192.168.1.1" },
		"target name":   func(s *Service) { s.TargetHost = "nas.lan" },
		"public target": func(s *Service) { s.TargetHost = "8.8.8.8" },
		"unspecified":   func(s *Service) { s.TargetHost = "0.0.0.0" },
		"link-local":    func(s *Service) { s.TargetHost = "169.254.169.254" },
		"zone":          func(s *Service) { s.TargetHost = "fe80::1%eth0" },
		"port 0":        func(s *Service) { s.TargetPort = 0 },
		"port high":     func(s *Service) { s.TargetPort = 65536 },
		"tcp public":    func(s *Service) { s.Type = TypeTCP },
		"access":        func(s *Service) { s.Access = "" },
	}
	for n, m := range bad {
		s := svc(m)
		if s.Validate() == nil {
			t.Errorf("%s: accepted", n)
		}
	}
}

func TestVerdictRisk(t *testing.T) {
	a := netip.MustParseAddr
	n := network{own: []netip.Addr{a("192.168.88.1"), a("100.64.5.5")}, wan: a("100.64.5.5"), source: func(x netip.Addr) netip.Addr {
		if netip.MustParsePrefix("192.168.88.0/24").Contains(x) {
			return a("192.168.88.1")
		}
		return a("100.64.5.5")
	}}
	for h, risk := range map[string]string{"192.168.88.1": riskRouter, "127.0.0.1": riskRouter, "::1": riskRouter, "::ffff:192.168.88.1": riskRouter,
		"100.64.5.5": riskRouter, "100.64.5.1": riskOutside, "10.0.0.1": riskOutside} {
		s := svc(func(s *Service) { s.TargetHost = h; s.TargetPort = 443; s.Access = AccessLogin })
		if st, _ := verdict(&s, n, nil); st != svcHeld || n.risk(&s) != risk {
			t.Errorf("%s: %q %q, want held, %s", h, st, n.risk(&s), risk)
		}
		ok := map[string]string{s.ID: s.consent()}
		if st, _ := verdict(&s, n, ok); st != "" {
			t.Errorf("%s: %q after the confirmation", h, st)
		}
		for what, m := range map[string]func(*Service){"port": func(s *Service) { s.TargetPort = 22 }, "access": func(s *Service) { s.Access = AccessPublic }, "type": func(s *Service) { s.Type = TypeHTTPS }} {
			c := s
			m(&c)
			if st, _ := verdict(&c, n, ok); st != svcHeld {
				t.Errorf("%s: a changed %s kept its confirmation", h, what)
			}
		}
		s.Enabled = false
		if st, _ := verdict(&s, n, nil); st != svcDisabled {
			t.Errorf("%s: switched off: %q", h, st)
		}
	}
	s := svc(func(s *Service) { s.TargetHost = "192.168.88.50" })
	if st, _ := verdict(&s, n, nil); st != "" {
		t.Errorf("LAN device: %q", st)
	}
	n.own = nil // the system did not answer
	if st, _ := verdict(&s, n, nil); st != svcHeld {
		t.Error("published without knowing the router's own addresses")
	}
}

func TestFrpcConfig(t *testing.T) {
	b, err := frpcConfig(frpcParams{Host: "connect.example.com", ServerName: "connect.example.com", Port: 443, SessionToken: "tok", DeviceID: "dev",
		AdminPort: 7400, AdminPassword: "pw", Proxies: []obj{
			frpcProxy(svc(nil), "x"),
			frpcProxy(svc(func(s *Service) { s.Type = TypeHTTPS; s.TargetHost = "fd00::5"; s.TargetPort = 8443 }), "x"),
			frpcProxy(svc(func(s *Service) { s.Type = TypeTCP; s.TargetPort = 554 }), "sec"),
		}})
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		ServerAddr    string
		ServerPort    int
		LoginFailExit bool
		Metadatas     map[string]string
		Auth          any
		Transport     struct {
			HeartbeatInterval, HeartbeatTimeout int
			TCPMux                              bool
			TLS                                 struct {
				Enable, UseSystemCa bool
				ServerName          string
			}
		}
		Proxies []map[string]any
	}
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	if !c.Transport.TLS.Enable || !c.Transport.TLS.UseSystemCa || c.Transport.TLS.ServerName != "connect.example.com" {
		t.Error("the server's certificate is not verified")
	}
	if c.Transport.HeartbeatInterval != 20 || !c.Transport.TCPMux || !c.LoginFailExit {
		t.Errorf("transport %+v", c.Transport)
	}
	if c.ServerPort != 443 || c.Metadatas["session_token"] != "tok" || c.Metadatas["device_id"] != "dev" || c.Auth != nil {
		t.Errorf("login %+v", c)
	}
	h, hs, tcp := c.Proxies[0], c.Proxies[1], c.Proxies[2]
	if h["type"] != "http" || h["localIP"] != "192.168.1.50" || h["localPort"] != 80.0 {
		t.Errorf("http %v", h)
	}
	if hs["type"] != "http" || hs["plugin"].(map[string]any)["localAddr"] != "[fd00::5]:8443" || hs["plugin"].(map[string]any)["type"] != "http2https" {
		t.Errorf("https %v", hs)
	}
	if tcp["type"] != "stcp" || tcp["secretKey"] != "sec" || tcp["remotePort"] != nil {
		t.Errorf("tcp %v", tcp)
	}
}

func TestNATKind(t *testing.T) {
	a := func(s string) netip.Addr {
		if s == "" {
			return netip.Addr{}
		}
		return netip.MustParseAddr(s)
	}
	for _, c := range []struct{ wan, seen, want string }{
		{"100.64.0.1", "203.0.113.5", natCGNAT}, {"100.127.255.254", "", natCGNAT}, {"100.128.0.1", "100.128.0.1", natPublic},
		{"192.168.1.2", "203.0.113.5", natPrivate}, {"10.0.0.2", "", natPrivate}, {"203.0.113.5", "203.0.113.5", natPublic},
		{"203.0.113.5", "203.0.113.6", natOther}, {"203.0.113.5", "", natUnknown}, {"", "", natUnknown},
	} {
		if got := natKind(a(c.wan), a(c.seen)); got != c.want {
			t.Errorf("wan %s seen %s: %s, want %s", c.wan, c.seen, got, c.want)
		}
	}
}

func TestBackoff(t *testing.T) {
	a := &Agent{opt: Options{MinBackoff: time.Second, MaxBackoff: time.Minute}}
	for f, base := range []float64{1, 2, 4, 8, 16, 32, 60, 60} {
		seen := map[time.Duration]bool{}
		for range 50 {
			d := a.backoff(f)
			if s := d.Seconds(); s < base*0.74 || s > min(base*1.26, 60) {
				t.Fatalf("try %d: %v", f, d)
			}
			seen[d] = true
		}
		if len(seen) < 5 {
			t.Errorf("try %d has no jitter", f)
		}
	}
	if d := a.backoff(1000); d > time.Minute || d < 40*time.Second {
		t.Errorf("many tries: %v", d)
	}
}

func TestLoginError(t *testing.T) {
	for in, want := range map[string]string{
		"[W] connect to server error: device_revoked":                                                         CodeDeviceRevoked,
		"[W] connect to server error: tls: failed to verify certificate: x509: certificate signed by unknown": CodeCert,
		"[W] connect to server error: x509: certificate has expired or is not yet valid: current time":        CodeClock,
		"[W] connect to server error: lookup connect.x.y: no such host":                                       CodeDNS,
		"[W] connect to server error: dial tcp 1.2.3.4:443: connect: connection refused":                      CodeTunnel,
	} {
		if got := loginError(in).Code; got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}

func apiFor(t *testing.T, h http.HandlerFunc) *client {
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	return newClient(s.URL, pool, nil)
}

func TestClientErrors(t *testing.T) {
	ctx := context.Background()
	code := func(c *client) string {
		_, err := c.services(ctx, "tok")
		if err == nil {
			return ""
		}
		return asError(err).Code
	}
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status); _, _ = w.Write([]byte(body)) }
	}
	for _, c := range []struct {
		status     int
		body, want string
	}{
		{403, `{"code":"plan_limit","message":"x"}`, CodePlanLimit},
		{403, `{"code":"made_up","message":"x"}`, CodeBadResponse},
		{502, `<html>`, CodeUnreachable},
		{200, `<html>`, CodeBadResponse},
		{200, `{"revision":1,"services":[],"new_field":1}`, ""},
	} {
		if got := code(apiFor(t, answer(c.status, c.body))); got != c.want {
			t.Errorf("%d %s: %q, want %q", c.status, c.body, got, c.want)
		}
	}

	// A redirect is not followed: the token must not travel.
	leaked := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = true }))
	defer other.Close()
	if got := code(apiFor(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, 307) })); got != CodeBadResponse || leaked {
		t.Errorf("redirect: %q leaked=%v", got, leaked)
	}

	// Every request has its own connection: one that died with the old WAN
	// address must not hold up the next request.
	conns := map[string]bool{}
	c := apiFor(t, func(w http.ResponseWriter, r *http.Request) { conns[r.RemoteAddr] = true; _, _ = w.Write([]byte("{}")) })
	for range 3 {
		if got := code(c); got != "" {
			t.Fatal(got)
		}
	}
	if len(conns) != 3 {
		t.Errorf("3 requests used %d connections", len(conns))
	}

	// A certificate from an unknown authority is refused before anything is sent.
	hit := false
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer s.Close()
	if got := code(newClient(s.URL, x509.NewCertPool(), nil)); got != CodeCert || hit {
		t.Errorf("unknown CA: %q hit=%v", got, hit)
	}
	if got := code(newClient("https://127.0.0.1:1", nil, nil)); got != CodeUnreachable {
		t.Errorf("closed port: %q", got)
	}
}

func TestSessionChecks(t *testing.T) {
	id, _ := newIdentity()
	id.DeviceID = NewUUID()
	open := func(host string, port int, tok string, exp time.Duration) (*session, error) {
		c := apiFor(t, func(w http.ResponseWriter, r *http.Request) {
			// The server's clock is three hours ahead of the router's.
			now := time.Now().Add(3 * time.Hour)
			w.Header().Set("Date", now.UTC().Format(http.TimeFormat))
			if strings.HasSuffix(r.URL.Path, "/challenge") {
				_, _ = w.Write([]byte(`{"nonce":"0123456789abcdef0123"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"session_token": tok, "expires_at": now.Add(exp), "tunnel": map[string]any{"host": host, "port": port}})
		})
		return c.open(context.Background(), id, "example.com")
	}
	tok := strings.Repeat("a", 43)
	s, err := open("connect.example.com", 443, tok, 15*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(s.until); left < 14*time.Minute || left > 15*time.Minute {
		t.Errorf("lifetime %v with a wrong clock", left)
	}
	if s.stale(time.Now()) || !s.stale(time.Now().Add(13*time.Minute)) {
		t.Error("the session is not renewed before it ends")
	}
	for n, f := range map[string]func() (*session, error){
		"other domain": func() (*session, error) { return open("connect.evil.com", 443, tok, time.Minute) },
		"suffix trick": func() (*session, error) { return open("evilexample.com", 443, tok, time.Minute) },
		"port":         func() (*session, error) { return open("connect.example.com", 0, tok, time.Minute) },
		"template": func() (*session, error) {
			return open("connect.example.com", 443, "{{ .Envs.SECRET }}aaaaaa", time.Minute)
		},
	} {
		if _, err := f(); err == nil {
			t.Errorf("%s: accepted", n)
		}
	}
}

func TestStateFiles(t *testing.T) {
	dir := t.TempDir()
	d := stateDir(dir)
	a, err := d.loadIdentity()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := d.loadIdentity()
	if string(a.Seed) != string(b.Seed) {
		t.Error("the key changed between starts")
	}
	st, _ := os.Stat(filepath.Join(dir, "identity.json"))
	if st.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v", st.Mode())
	}
	_ = os.WriteFile(filepath.Join(dir, "identity.json"), []byte("{broken"), 0o600)
	if _, err := d.loadIdentity(); err == nil {
		t.Error("a damaged key was silently replaced")
	}
}
