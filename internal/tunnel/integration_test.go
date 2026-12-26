package tunnel

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ashayesteh86/MahanRouter/internal/tunnel/mocktunnel"
)

const domain = "tunnel.test"

// program finds bin/frpc and bin/frps (make frpc frps).
func program(t *testing.T, n string) string {
	p, _ := filepath.Abs("../../bin/" + n)
	if _, err := os.Stat(p); err != nil {
		t.Skipf("%s is missing: run `make %s`", p, n)
	}
	return p
}

func server(t *testing.T) *mocktunnel.Server {
	s := &mocktunnel.Server{Domain: domain, Dir: t.TempDir(), Frps: program(t, "frps"),
		APIAddr: mocktunnel.FreePort(), FrpsAddr: mocktunnel.FreePort(), HTTPAddr: mocktunnel.FreePort()}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	return s
}

type buffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *buffer) Write(p []byte) (int, error) { b.mu.Lock(); defer b.mu.Unlock(); return b.b.Write(p) }
func (b *buffer) String() string              { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

type router struct {
	*Agent
	dir  string
	log  *buffer
	stop func()
}

// boot starts a router on a state directory; the same directory again is a
// restart of the same router.
func boot(t *testing.T, s *mocktunnel.Server, dir string, mod func(*Options)) *router {
	ca, err := os.ReadFile(s.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	log := &buffer{}
	o := Options{StateDir: dir, RunDir: t.TempDir(), Domain: domain, Version: "test", Frpc: program(t, "frpc"),
		Log: slog.New(slog.NewTextHandler(log, nil)), RootCAs: pool, APIBase: "https://api." + domain, AnyPort: true,
		Dial: func(ctx context.Context, n, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, n, s.APIAddr)
		},
		FrpsAddr: "127.0.0.1", Env: []string{"SSL_CERT_FILE=" + s.CAFile, "SSL_CERT_DIR=/nonexistent"},
		MinBackoff: 50 * time.Millisecond, MaxBackoff: 400 * time.Millisecond, Report: 200 * time.Millisecond,
		OwnAddrs: func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.0.2.10")} }, WANAddr: func() netip.Addr { return netip.MustParseAddr("100.64.3.4") }}
	if mod != nil {
		mod(&o)
	}
	a, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	var once sync.Once
	r := &router{Agent: a, dir: dir, log: log, stop: func() { once.Do(func() { cancel(); <-done }) }}
	t.Cleanup(func() {
		if t.Failed() {
			frps, _ := os.ReadFile(filepath.Join(s.Dir, "frps.log"))
			t.Logf("status %s\nagent log:\n%s\nfrps log:\n%s", mustJSON(a.Status()), log, frps)
		}
		r.stop()
	})
	return r
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(30 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("never happened: %s", what)
}

func (r *router) wait(t *testing.T, state string) {
	t.Helper()
	eventually(t, "state "+state, func() bool { return r.Status().State == state })
}

func (r *router) waitErr(t *testing.T, code string) {
	t.Helper()
	eventually(t, "error "+code, func() bool {
		e := r.Status().Error
		return e != nil && e.Code == code && r.Status().State == StateWaiting
	})
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	if err == nil || asError(err).Code != code {
		t.Fatalf("got %v, want %s", err, code)
	}
}

// device is a web server in the LAN behind the router.
func device(t *testing.T, text string, tls bool) (string, int) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintf(w, "%s for %s", text, r.Host) })
	s := httptest.NewUnstartedServer(h)
	if tls {
		s.StartTLS()
	} else {
		s.Start()
	}
	t.Cleanup(s.Close)
	a := s.Listener.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port
}

func visits(s *mocktunnel.Server, host, want string) func() bool {
	return func() bool {
		code, body, err := s.Visit(context.Background(), host)
		return err == nil && code == 200 && body == want+" for "+host
	}
}

func web(id, host, target string, port int) Service {
	return Service{ID: id, Name: "Web", Type: TypeHTTP, Hostname: host, TargetHost: target, TargetPort: port, Access: AccessPublic, Enabled: true}
}

func TestEnrollConnectServices(t *testing.T) {
	s := server(t)
	r := boot(t, s, t.TempDir(), nil)
	d, tok := s.NewDevice("Office")
	if st := r.Status(); st.Enrolled || st.State != StateOff {
		t.Fatalf("fresh router: %+v", st)
	}
	if err := r.Enroll(t.Context(), "  "+tok+"\n"); err != nil {
		t.Fatal(err)
	}
	r.wait(t, StateConnected)
	st := r.Status()
	if !st.Enrolled || st.DeviceName != "Office" || st.SubExpires == nil || st.GraceUntil == nil || st.Error != nil {
		t.Fatalf("status %+v", st)
	}

	// Add: http and https targets, visible from outside. 127.0.0.1 stands
	// for the LAN here, so it takes the confirmation.
	ip, port := device(t, "plain", false)
	wantCode(t, r.PutService(t.Context(), web("", "a."+domain, ip, port), nil, false), CodeNeedsConfirm)
	if err := r.PutService(t.Context(), web("", "a."+domain, ip, port), nil, true); err != nil {
		t.Fatal(err)
	}
	eventually(t, "http service", visits(s, "a."+domain, "plain"))
	ip2, port2 := device(t, "secure", true)
	sec := web(NewUUID(), "b."+domain, ip2, port2)
	sec.Type = TypeHTTPS
	if err := r.PutService(t.Context(), sec, nil, true); err != nil {
		t.Fatal(err)
	}
	eventually(t, "https service", visits(s, "b."+domain, "secure"))
	raw := web(NewUUID(), "c."+domain, ip, port)
	raw.Type, raw.Access = TypeTCP, AccessLogin
	if err := r.PutService(t.Context(), raw, nil, true); err != nil {
		t.Fatal(err)
	}
	eventually(t, "all online", func() bool {
		n := 0
		for _, x := range r.Status().Services {
			if x.Status == svcOnline {
				n++
			}
		}
		return n == 3 && r.Status().LatencyMS > 0
	})
	if got := s.State(d).Logins; got != 1 {
		t.Errorf("service changes reconnected the tunnel: %d logins", got)
	}

	// Errors of the server reach the page.
	wantCode(t, r.PutService(t.Context(), web("", "a."+domain, "192.168.7.7", 80), nil, false), CodeHostnameTaken)

	// Edit from the router and from the customer's panel.
	sec.Enabled = false
	if err := r.PutService(t.Context(), sec, nil, false); err != nil { // same target: no second question
		t.Fatal(err)
	}
	eventually(t, "disabled service is gone", func() bool { c, _, _ := s.Visit(t.Context(), "b."+domain); return c == 404 })
	s.SetService(d, map[string]any{"id": NewUUID(), "name": "From panel", "type": "http", "hostname": "p." + domain,
		"target_host": ip, "target_port": port, "access": "public", "enabled": true})
	eventually(t, "a service of the panel that points here is held", func() bool {
		for _, x := range r.Status().Services {
			if x.Name == "From panel" {
				return x.Status == svcHeld
			}
		}
		return false
	})
	if c, _, _ := s.Visit(t.Context(), "p."+domain); c == 200 {
		t.Fatal("a held service is reachable")
	}
	for _, x := range r.Status().Services {
		if x.Name == "From panel" {
			wantCode(t, r.ConfirmService(x.ID, "127.0.0.1:1 http public"), CodeChanged)
			if err := r.ConfirmService(x.ID, x.Consent); err != nil {
				t.Fatal(err)
			}
		}
	}
	eventually(t, "confirmed service", visits(s, "p."+domain, "plain"))
	eventually(t, "status report", func() bool {
		st := s.State(d).LastState
		return st["connected"] == true && len(st["services"].([]any)) == 4
	})

	// Delete.
	if err := r.DeleteService(t.Context(), sec.ID); err != nil {
		t.Fatal(err)
	}
	if n := len(r.Status().Services); n != 3 {
		t.Errorf("%d services after the delete", n)
	}

	// Disconnect stays off over a restart; connect brings everything back.
	if err := r.SetConnect(false); err != nil {
		t.Fatal(err)
	}
	r.wait(t, StateOff)
	r.stop()
	r2 := boot(t, s, r.dir, nil)
	eventually(t, "services listed while off", func() bool { return len(r2.Status().Services) == 3 })
	if st := r2.Status(); st.State != StateOff || !st.Enrolled {
		t.Fatalf("after restart %+v", st)
	}
	if err := r2.SetConnect(true); err != nil {
		t.Fatal(err)
	}
	eventually(t, "service after the restart", visits(s, "a."+domain, "plain"))

	// No secret in the logs, no device token on disk.
	key, _ := os.ReadFile(filepath.Join(r.dir, "identity.json"))
	seed := base64.StdEncoding.EncodeToString(r2.identity().Seed)
	if !bytes.Contains(key, []byte(seed)) {
		t.Fatal("test looks for the wrong key")
	}
	for _, l := range []string{r.log.String(), r2.log.String()} {
		for n, secret := range map[string]string{"device token": tok, "private key": seed, "session": r2.sess.Token, "session 1": r.sess.Token} {
			if strings.Contains(l, secret) {
				t.Errorf("%s in the log", n)
			}
		}
	}
	_ = filepath.Walk(r.dir, func(p string, i os.FileInfo, _ error) error {
		if b, _ := os.ReadFile(p); bytes.Contains(b, []byte("mht_")) {
			t.Errorf("device token kept in %s", p)
		}
		return nil
	})
}

func TestServerRestart(t *testing.T) {
	s := server(t)
	r := boot(t, s, t.TempDir(), nil)
	d, tok := s.NewDevice("Office")
	if err := r.Enroll(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	ip, port := device(t, "plain", false)
	if err := r.PutService(t.Context(), web("", "a."+domain, ip, port), nil, true); err != nil {
		t.Fatal(err)
	}
	eventually(t, "service", visits(s, "a."+domain, "plain"))

	// The API alone going away does not end a tunnel.
	s.StopAPI()
	time.Sleep(700 * time.Millisecond)
	if !visits(s, "a."+domain, "plain")() || r.Status().State != StateConnected {
		t.Fatal("the tunnel ended with the API")
	}
	// Now all of it, and every session with it.
	s.StopFrps()
	s.DropSessions()
	r.waitErr(t, CodeUnreachable)
	if err := s.StartAPI(); err != nil {
		t.Fatal(err)
	}
	r.waitErr(t, CodeTunnel)
	if err := s.StartFrps(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "service after the restart", visits(s, "a."+domain, "plain"))
	eventually(t, "clean status", func() bool { st := r.Status(); return st.State == StateConnected && st.Error == nil })
	if s.State(d).Logins < 2 {
		t.Error("no new login")
	}
}

// TestStaleConnection: the router comes back while the server still holds
// its old connection.
func TestStaleConnection(t *testing.T) {
	s := server(t)
	dir := t.TempDir()
	r := boot(t, s, dir, nil)
	_, tok := s.NewDevice("Office")
	if err := r.Enroll(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	ip, port := device(t, "plain", false)
	if err := r.PutService(t.Context(), web("", "a."+domain, ip, port), nil, true); err != nil {
		t.Fatal(err)
	}
	eventually(t, "service", visits(s, "a."+domain, "plain"))
	copyDir := t.TempDir() // same key: the same router after a crash
	if err := os.CopyFS(copyDir, os.DirFS(dir)); err != nil {
		t.Fatal(err)
	}
	r2 := boot(t, s, copyDir, nil)
	r2.wait(t, StateConnected)
	r.stop()
	eventually(t, "service through the new connection", visits(s, "a."+domain, "plain"))
	eventually(t, "online", func() bool { x := r2.Status().Services; return len(x) == 1 && x[0].Status == svcOnline })
}

func TestExpiredSubscription(t *testing.T) {
	s := server(t)
	r := boot(t, s, t.TempDir(), nil)
	_, tok := s.NewDevice("Office")
	if err := r.Enroll(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	ip, port := device(t, "plain", false)
	if err := r.PutService(t.Context(), web("", "a."+domain, ip, port), nil, true); err != nil {
		t.Fatal(err)
	}
	eventually(t, "service", visits(s, "a."+domain, "plain"))
	s.SetExpired(true)
	r.waitErr(t, CodeSubExpired)
	if c, _, _ := s.Visit(t.Context(), "a."+domain); c == 200 {
		t.Fatal("still published after the subscription ended")
	}
	if n := len(r.Status().Services); n != 1 {
		t.Errorf("the list was lost: %d", n)
	}
	s.SetExpired(false)
	eventually(t, "back after renewal", visits(s, "a."+domain, "plain"))
}

func TestRevokedAndMoved(t *testing.T) {
	s := server(t)
	old := boot(t, s, t.TempDir(), nil)
	d, tok := s.NewDevice("Office")
	if err := old.Enroll(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	old.wait(t, StateConnected)
	s.Revoke(d)
	old.waitErr(t, CodeDeviceRevoked)
	time.Sleep(300 * time.Millisecond)
	n := len(s.Requests())
	time.Sleep(time.Second)
	if len(s.Requests()) > n {
		t.Error("a revoked router keeps asking")
	}

	// New hardware with a new token takes the device over, with its services.
	s.SetService(d, map[string]any{"id": NewUUID(), "name": "NAS", "type": "http", "hostname": "nas." + domain,
		"target_host": "192.168.1.9", "target_port": 80, "access": "public", "enabled": true})
	fresh := boot(t, s, t.TempDir(), nil)
	if err := fresh.Enroll(t.Context(), s.NewToken(d, time.Hour)); err != nil {
		t.Fatal(err)
	}
	fresh.wait(t, StateConnected)
	if x := fresh.Status().Services; len(x) != 1 || x[0].Name != "NAS" {
		t.Errorf("services on the new router: %+v", x)
	}
	if err := old.SetConnect(true); err != nil { // the old one tries again
		t.Fatal(err)
	}
	old.waitErr(t, CodeDeviceRevoked)
}

func TestTokens(t *testing.T) {
	s := server(t)
	r := boot(t, s, t.TempDir(), nil)
	d, _ := s.NewDevice("Office")

	wantCode(t, r.Enroll(t.Context(), "my-panel-password"), CodeInvalidToken)
	if n := len(s.Requests()); n != 0 {
		t.Error("something that is not a token was sent to the server")
	}
	wantCode(t, r.Enroll(t.Context(), "mht_"+strings.Repeat("A", 43)), CodeInvalidToken)
	wantCode(t, r.Enroll(t.Context(), s.NewToken(d, -time.Minute)), CodeTokenExpired)

	tok := s.NewToken(d, time.Hour)
	other := boot(t, s, t.TempDir(), nil)
	if err := other.Enroll(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	wantCode(t, r.Enroll(t.Context(), tok), CodeTokenUsed)
	if st := r.Status(); st.Enrolled || st.State != StateOff {
		t.Errorf("refused router: %+v", st)
	}
	// The same router may repeat a token whose answer was lost.
	if err := other.Enroll(t.Context(), tok); err != nil {
		t.Fatal(err)
	}

	// Remove forgets the key too: this is a new router now.
	key := string(other.identity().Seed)
	if err := other.Remove(t.Context()); err != nil {
		t.Fatal(err)
	}
	other.wait(t, StateOff)
	if other.Status().Enrolled || string(other.identity().Seed) == key {
		t.Error("the identity survived")
	}
	wantCode(t, other.Enroll(t.Context(), tok), CodeTokenUsed)
}

// TestOtherDomain: an identity is only used with the service it came from.
func TestOtherDomain(t *testing.T) {
	s := server(t)
	r := boot(t, s, t.TempDir(), nil)
	_, tok := s.NewDevice("Office")
	if err := r.Enroll(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	r.wait(t, StateConnected)
	r.stop()
	n := len(s.Requests())
	r2 := boot(t, s, r.dir, func(o *Options) { o.Domain = "other.test" })
	time.Sleep(500 * time.Millisecond)
	if st := r2.Status(); st.Enrolled || st.State != StateOff || len(s.Requests()) != n {
		t.Errorf("the device was used with another service: %+v", st)
	}
}

func TestDDNS(t *testing.T) {
	s := server(t)
	var mu sync.Mutex
	wan := netip.MustParseAddr("203.0.113.7")
	set := func(ip string) { mu.Lock(); wan = netip.MustParseAddr(ip); mu.Unlock(); s.SetObserved(ip) }
	s.SetObserved("203.0.113.7")
	r := boot(t, s, t.TempDir(), func(o *Options) {
		o.WANAddr = func() netip.Addr { mu.Lock(); defer mu.Unlock(); return wan }
	})
	d, tok := s.NewDevice("Office")
	if err := r.Enroll(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	eventually(t, "public address seen", func() bool { return r.Status().DDNS.NAT == natPublic })
	if s.State(d).DDNSOn {
		t.Fatal("DDNS is on without being asked")
	}
	if err := r.SetDDNS(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if x := r.Status().DDNS; !x.Enabled || x.IP != "203.0.113.7" || x.Hostname == "" {
		t.Fatalf("ddns %+v", x)
	}
	set("203.0.113.99")
	eventually(t, "the new address", func() bool { return r.Status().DDNS.IP == "203.0.113.99" })
	if err := r.SetDDNS(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if s.State(d).DDNSOn || r.Status().DDNS.Enabled {
		t.Error("DDNS is still on")
	}
	// Behind CGNAT the record would point at the provider.
	mu.Lock()
	wan = netip.MustParseAddr("100.70.0.9")
	mu.Unlock()
	eventually(t, "cgnat seen", func() bool { return r.Status().DDNS.NAT == natCGNAT })
	wantCode(t, r.SetDDNS(t.Context(), true), CodeDDNSNotPublic)
	if s.State(d).DDNSOn || r.Status().DDNS.Enabled {
		t.Error("DDNS was turned on behind CGNAT")
	}
}

// TestTunnelCertificate: frpc refuses a server it cannot verify, even when
// the API was fine.
func TestTunnelCertificate(t *testing.T) {
	s := server(t)
	r := boot(t, s, t.TempDir(), func(o *Options) { o.Env = []string{"SSL_CERT_FILE=/dev/null", "SSL_CERT_DIR=/nonexistent"} })
	d, tok := s.NewDevice("Office")
	if err := r.Enroll(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	r.waitErr(t, CodeCert)
	if s.State(d).Logins != 0 {
		t.Error("frpc logged in to a server it did not verify")
	}
}

func panelService(id, host, ip string, port int, access string) map[string]any {
	return map[string]any{"id": id, "name": "From panel", "type": "http", "hostname": host + "." + domain, "target_host": ip, "target_port": port,
		"access": access, "enabled": true}
}

func (r *router) service(id string) ServiceStatus {
	for _, x := range r.Status().Services {
		if x.ID == id {
			return x
		}
	}
	return ServiceStatus{}
}

// TestHeldService: what the server's panel adds on the router itself.
func TestHeldService(t *testing.T) {
	s := server(t)
	r := boot(t, s, t.TempDir(), nil)
	d, tok := s.NewDevice("Office")
	if err := r.Enroll(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	r.wait(t, StateConnected)
	_, port := device(t, "plain", false)
	id := NewUUID()
	held := func() bool { return r.service(id).Status == svcHeld }

	// Another spelling of the address can be confirmed too.
	s.SetService(d, panelService(id, "p", "::ffff:127.0.0.1", port, AccessLogin))
	eventually(t, "held", held)
	if x := r.service(id); x.Risk != riskRouter {
		t.Errorf("risk %q", x.Risk)
	}

	// Switching it off needs no consent and gives none.
	off := r.service(id).Service
	off.Enabled = false
	if err := r.PutService(t.Context(), off, nil, false); err != nil {
		t.Fatal(err)
	}
	off.Enabled = true
	wantCode(t, r.PutService(t.Context(), off, nil, false), CodeNeedsConfirm)
	s.SetService(d, panelService(id, "p", "::ffff:127.0.0.1", port, AccessLogin))
	eventually(t, "held again", held)
	if err := r.ConfirmService(id, r.service(id).Consent); err != nil {
		t.Fatal(err)
	}
	eventually(t, "published", visits(s, "p."+domain, "plain"))

	// The consent was for a login. Opening it to everyone asks again, and
	// changing it back does not revive the old consent.
	s.SetService(d, panelService(id, "p", "::ffff:127.0.0.1", port, AccessPublic))
	eventually(t, "held after the login was dropped", held)
	eventually(t, "not published", func() bool { c, _, err := s.Visit(t.Context(), "p."+domain); return err == nil && c != 200 })
	s.SetService(d, panelService(id, "p", "::ffff:127.0.0.1", port, AccessLogin))
	eventually(t, "the change arrived", func() bool { return r.service(id).Access == AccessLogin })
	if !held() {
		t.Error("an old consent came back")
	}
}

// TestDisconnectNow: nothing the server does delays a disconnect.
func TestDisconnectNow(t *testing.T) {
	s := server(t)
	r := boot(t, s, t.TempDir(), nil)
	_, tok := s.NewDevice("Office")
	if err := r.Enroll(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	ip, port := device(t, "plain", false)
	if err := r.PutService(t.Context(), web("", "a."+domain, ip, port), nil, true); err != nil {
		t.Fatal(err)
	}
	eventually(t, "service", visits(s, "a."+domain, "plain"))
	release := s.Hang() // the API takes requests and does not answer
	defer release()
	time.Sleep(400 * time.Millisecond) // a report is waiting now
	go func() { _ = r.PutService(context.Background(), web("", "x."+domain, "192.168.7.7", 80), nil, false) }()
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	if err := r.SetConnect(false); err != nil {
		t.Fatal(err)
	}
	r.wait(t, StateOff)
	if c, _, _ := s.Visit(t.Context(), "a."+domain); c == 200 {
		t.Error("still published")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the disconnect took %v", d)
	}
}

// TestPanelChanges: changes made on the server arrive while the tunnel is
// off, and the router does not overwrite them.
func TestPanelChanges(t *testing.T) {
	s := server(t)
	r := boot(t, s, t.TempDir(), nil)
	d, tok := s.NewDevice("Office")
	if err := r.Enroll(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	r.wait(t, StateConnected)
	if err := r.SetConnect(false); err != nil {
		t.Fatal(err)
	}
	r.wait(t, StateOff)
	id := NewUUID()
	s.SetService(d, panelService(id, "n", "192.168.7.7", 80, AccessLogin))
	eventually(t, "a new service while off", func() bool { return r.service(id).Name != "" })

	shown := r.service(id).Service
	s.SetService(d, panelService(id, "n", "192.168.7.8", 80, AccessLogin))
	shown.Name = "Renamed"
	base := r.service(id).Service
	base.TargetHost = "192.168.7.7" // the page is a moment behind, whether or not the agent already knows
	wantCode(t, r.PutService(t.Context(), shown, &base, false), CodeChanged)
	if got := s.State(d).Services[0]["target_host"]; got != "192.168.7.8" {
		t.Errorf("the panel's change was overwritten: %v", got)
	}
	now := r.service(id).Service
	next := now
	next.Name = "Renamed"
	if err := r.PutService(t.Context(), next, &now, false); err != nil {
		t.Fatal(err)
	}
	if got := s.State(d).Services[0]["name"]; got != "Renamed" {
		t.Errorf("name %v", got)
	}
}

// TestLostControlPort: another program took the local port that was chosen
// for frpc's control interface. The agent notices and starts over.
func TestLostControlPort(t *testing.T) {
	s := server(t)
	dir := t.TempDir()
	// The first start of frpc listens somewhere else than the agent thinks.
	wrap := filepath.Join(dir, "frpc.sh")
	script := fmt.Sprintf("#!/bin/sh\nif [ ! -e %[1]s/ran ]; then : > %[1]s/ran; sed '/webServer/,/}/s/\"port\": [0-9]*/\"port\": %[2]s/' \"$2\" > %[1]s/other.json; exec %[3]s -c %[1]s/other.json; fi\nexec %[3]s \"$@\"\n",
		dir, mocktunnel.FreePort()[len("127.0.0.1:"):], program(t, "frpc"))
	if err := os.WriteFile(wrap, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	r := boot(t, s, t.TempDir(), func(o *Options) { o.Frpc = wrap })
	_, tok := s.NewDevice("Office")
	if err := r.Enroll(t.Context(), tok); err != nil {
		t.Fatal(err)
	}
	r.wait(t, StateConnected)
	ip, port := device(t, "plain", false)
	if err := r.PutService(t.Context(), web("", "a."+domain, ip, port), nil, true); err != nil {
		t.Fatal(err)
	}
	eventually(t, "service", visits(s, "a."+domain, "plain"))
}
