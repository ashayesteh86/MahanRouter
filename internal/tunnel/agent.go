package tunnel

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Options configure the agent. The second block is for tests.
type Options struct {
	StateDir string // identity.json and settings.json, mode 0700
	RunDir   string // frpc.json, on a RAM disk
	Domain   string // TUNNEL_DOMAIN
	Version  string
	Frpc     string // path of the pinned frpc
	Log      *slog.Logger

	RootCAs    *x509.CertPool // instead of the system's authorities
	APIBase    string         // instead of https://api.DOMAIN
	Dial       func(ctx context.Context, network, addr string) (net.Conn, error)
	FrpsAddr   string // dial this instead of the tunnel host (the name is still verified)
	AnyPort    bool   // accept a tunnel port other than 443
	Env        []string
	MinBackoff time.Duration
	MaxBackoff time.Duration
	Report     time.Duration
	OwnAddrs   func() []netip.Addr
	WANAddr    func() netip.Addr
	Source     func(netip.Addr) netip.Addr
}

// Connection states shown in the panel.
const (
	StateOff        = "off"
	StateConnecting = "connecting"
	StateConnected  = "connected"
	StateWaiting    = "waiting"
)

// Agent keeps the tunnel up and carries out what the panel asks.
type Agent struct {
	opt Options
	dir stateDir
	api *client

	wake  chan struct{} // the connection should be looked at again
	apply chan struct{} // the services changed
	kick  chan struct{} // look at DDNS now

	// opMu lets one enrollment or service edit run at a time. It is held
	// during calls to the server, so disconnecting never takes it.
	opMu   sync.Mutex
	ddMu   sync.Mutex // one DDNS call at a time
	sessMu sync.Mutex // one login at a time

	mu        sync.Mutex
	id        *identity
	set       *settings
	sess      *session
	info      *session // last session, for the subscription dates
	list      *ServiceList
	edits     int // local service edits, to drop lists that were read before one
	state     string
	err       *Error
	retryAt   time.Time
	since     time.Time
	latency   time.Duration
	health    map[string]string
	proxyErrs map[string]string
	dd        ddnsState
}

// New loads (or on first start makes) the router's key.
func New(o Options) (*Agent, error) {
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d == 0 {
			*d = v
		}
	}
	def(&o.MinBackoff, time.Second)
	def(&o.MaxBackoff, time.Minute)
	def(&o.Report, time.Minute)
	if o.OwnAddrs == nil {
		o.OwnAddrs = localAddrs
	}
	if o.WANAddr == nil {
		o.WANAddr = wanAddr
	}
	if o.Source == nil {
		o.Source = sourceAddr
	}
	if o.APIBase == "" {
		o.APIBase = "https://api." + o.Domain
	}
	a := &Agent{opt: o, dir: stateDir(o.StateDir), api: newClient(o.APIBase, o.RootCAs, o.Dial), state: StateOff,
		wake: make(chan struct{}, 1), apply: make(chan struct{}, 1), kick: make(chan struct{}, 1),
		health: map[string]string{}, proxyErrs: map[string]string{}}
	var err error
	if a.id, err = a.dir.loadIdentity(); err != nil {
		return nil, err
	}
	if a.set, err = a.dir.loadSettings(); err != nil {
		return nil, err
	}
	return a, nil
}

func poke(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// enrolled: the identity belongs to the service that is configured now.
func (a *Agent) enrolled(id *identity) bool {
	return a.opt.Domain != "" && id.DeviceID != "" && id.Domain == a.opt.Domain
}

func (a *Agent) network() network { return network{a.opt.OwnAddrs(), a.opt.WANAddr(), a.opt.Source} }

func (a *Agent) identity() *identity {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.id
}

// wanted returns the identity to connect with, or nil.
func (a *Agent) wanted() *identity {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.set.Connect && a.enrolled(a.id) {
		return a.id
	}
	return nil
}

// login returns a session, opening a new one when the old one is about to
// expire or fresh is set.
func (a *Agent) login(ctx context.Context, fresh bool) (*session, error) {
	a.sessMu.Lock()
	defer a.sessMu.Unlock()
	a.mu.Lock()
	id, s := a.id, a.sess
	a.mu.Unlock()
	if !a.enrolled(id) {
		return nil, errf(CodeNotEnrolled, "this router is not connected to an account yet")
	}
	if !fresh && !s.stale(time.Now()) {
		return s, nil
	}
	n, err := a.api.open(ctx, id, a.opt.Domain)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.id != id {
		return nil, errf(CodeNotEnrolled, "the device was changed meanwhile")
	}
	if err != nil {
		if blocked(asError(err).Code) {
			a.sess = nil
		}
		return nil, err
	}
	a.sess, a.info = n, n
	return n, nil
}

// withSession runs fn with a session token; a token the server no longer
// knows is replaced once.
func (a *Agent) withSession(ctx context.Context, fn func(token string) error) error {
	s, err := a.login(ctx, false)
	if err != nil {
		return err
	}
	err = fn(s.Token)
	if err != nil && asError(err).Code == CodeSessionExpired {
		if s, err = a.login(ctx, true); err != nil {
			return err
		}
		err = fn(s.Token)
	}
	return err
}

func (a *Agent) backoff(fails int) time.Duration {
	d := a.opt.MinBackoff << min(fails, 16)
	d = min(d, a.opt.MaxBackoff)
	// Up to 25 % either way, so routers do not all return at once.
	return min(time.Duration(float64(d)*(0.75+mrand.Float64()/2)), a.opt.MaxBackoff)
}

// Run keeps the tunnel up until ctx ends.
func (a *Agent) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Go(func() { a.background(ctx) })
	defer wg.Wait()
	fails := 0
	for ctx.Err() == nil {
		id := a.wanted()
		if id == nil {
			a.setConn(StateOff, nil, 0)
			fails = 0
			select {
			case <-ctx.Done():
			case <-a.wake:
			}
			continue
		}
		up, err := a.connect(ctx, id)
		if ctx.Err() != nil {
			return
		}
		if a.wanted() != id {
			continue
		}
		if up >= time.Minute {
			fails = 0
		}
		e := asError(err)
		delay := a.backoff(fails)
		fails++
		if e.Code == CodeDeviceRevoked {
			// Final until a new token is entered; look rarely.
			delay = max(delay, 60*a.opt.MaxBackoff)
		} else if blocked(e.Code) || e.Code == CodeRateLimited {
			delay = a.opt.MaxBackoff
		}
		a.opt.Log.Warn("tunnel down", "code", e.Code, "message", e.Message, "retry_in", delay.Round(100*time.Millisecond))
		a.setConn(StateWaiting, e, delay)
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
		case <-t.C:
		case <-a.wake:
			fails = 0
		}
		t.Stop()
	}
}

func (a *Agent) setConn(state string, e *Error, retry time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.state = state
	if state != StateConnecting { // keep the last error while trying again
		a.err = e
	}
	a.retryAt, a.since = time.Time{}, time.Time{}
	if retry > 0 {
		a.retryAt = time.Now().Add(retry)
	}
	if state == StateConnected {
		a.since = time.Now()
	}
	a.proxyErrs = map[string]string{}
}

// connect opens one tunnel and stays until it ends. up is how long it was
// connected.
func (a *Agent) connect(ctx context.Context, id *identity) (up time.Duration, err error) {
	a.setConn(StateConnecting, nil, 0)
	s, err := a.login(ctx, true)
	if err != nil {
		return 0, err
	}
	if s.Tunnel.Port != 443 && !a.opt.AnyPort {
		return 0, errf(CodeBadResponse, "the server named a tunnel port other than 443")
	}
	if err := a.fetch(ctx); err != nil {
		return 0, err
	}
	proxies := a.proxies()
	host := s.Tunnel.Host
	if a.opt.FrpsAddr != "" {
		host = a.opt.FrpsAddr
	}
	f, err := startFrpc(ctx, a.opt.Frpc, a.opt.RunDir, a.opt.Env, frpcParams{Host: host, ServerName: s.Tunnel.Host, Port: s.Tunnel.Port,
		SessionToken: s.Token, DeviceID: id.DeviceID, Proxies: proxies}, a.opt.Log)
	if err != nil {
		return 0, err
	}
	defer f.stop()
	timeout := time.After(40 * time.Second)
	for waiting := true; waiting; {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-f.done:
			return 0, f.reason()
		case <-timeout:
			return 0, errf(CodeUnreachable, "the tunnel server did not answer in time")
		case <-a.wake:
			if a.wanted() != id {
				return 0, nil
			}
		case <-f.up:
			waiting = false
		}
	}
	start := time.Now()
	a.setConn(StateConnected, nil, 0)
	poke(a.kick)
	a.opt.Log.Info("tunnel connected", "server", s.Tunnel.Host, "services", len(proxies))

	current := mustJSON(proxies)
	sync := func() {
		p := a.proxies()
		if j := mustJSON(p); j != current {
			err := f.reload(ctx, p)
			if err == nil {
				current = j
				return
			}
			a.opt.Log.Warn("services not reloaded", "err", err) // tried again on the next round
		}
	}
	// Everything that waits for the server or for targets runs beside this
	// loop, so a disconnect or a changed service takes effect at once.
	wctx, cancel := context.WithCancel(ctx)
	round := make(chan error, 1)
	busy := false
	lost := 0         // rounds in a row without frpc's control interface
	var control error // of the last round; read after it ended
	defer func() {
		cancel()
		if busy {
			<-round
		}
	}()
	defer f.stop() // before waiting for the round
	tick := time.NewTicker(min(time.Second, a.opt.Report))
	defer tick.Stop()
	next := time.Now()
	// After a change frpc needs a moment to register the services: look a
	// few times in short order.
	quick := 3
	for {
		select {
		case <-ctx.Done():
			return time.Since(start), ctx.Err()
		case <-f.done:
			return time.Since(start), f.reason()
		case <-a.wake:
			if a.wanted() != id {
				return time.Since(start), nil
			}
		case <-a.apply:
			sync()
			next, quick = time.Now(), 3
		case err := <-round:
			busy = false
			if err != nil && blocked(asError(err).Code) {
				// An expired subscription or a revoked device closes the
				// tunnel here too; a server API that is briefly away does not.
				return time.Since(start), err
			}
			if lost++; control == nil || errors.Is(control, errRejected) {
				lost = 0
			} else if lost >= 3 {
				// Without it no change of a service gets through. Another
				// program may have the port; a new run picks a new one.
				return time.Since(start), errf(CodeTunnel, "the tunnel program does not answer")
			}
			sync() // also when one of the router's own addresses changed
		case <-tick.C:
			if a.wanted() != id {
				return time.Since(start), nil
			}
			if !busy && time.Now().After(next) {
				busy = true
				next = time.Now().Add(a.opt.Report)
				if quick > 0 {
					quick--
					next = time.Now().Add(min(3*time.Second, a.opt.Report))
				}
				go func() {
					control = a.check(wctx, f)
					round <- a.report(wctx) // renews the session when it is due
				}()
			}
		}
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// fetch reads the service list.
func (a *Agent) fetch(ctx context.Context) error {
	a.mu.Lock()
	id, edits := a.id, a.edits
	a.mu.Unlock()
	return a.withSession(ctx, func(tok string) error {
		l, err := a.api.services(ctx, tok)
		if err != nil {
			return err
		}
		a.mu.Lock()
		old := a.id != id || a.edits != edits // answered before a change made here
		a.mu.Unlock()
		if !old {
			a.setList(id, l)
		}
		return nil
	})
}

// setList takes over a list from the server. A consent whose service is
// gone or changed ends here, so changing it back asks again.
func (a *Agent) setList(id *identity, l *ServiceList) {
	a.mu.Lock()
	if a.id != id {
		a.mu.Unlock()
		return
	}
	a.list = l
	now := map[string]string{}
	for _, s := range l.Services {
		now[s.ID] = s.consent()
	}
	stale := false
	for k, v := range a.set.Confirmed {
		stale = stale || now[k] != v
	}
	a.mu.Unlock()
	if stale {
		if err := a.change(func(x *settings) {
			for k, v := range x.Confirmed {
				if now[k] != v {
					delete(x.Confirmed, k)
				}
			}
		}); err != nil {
			a.opt.Log.Error("settings not saved", "err", err)
		}
	}
}

// Service status values in the panel. The contract's health values are the
// same words, except ok for online; pending is not reported.
const (
	svcOnline      = "online"
	svcPending     = "pending"
	svcDisabled    = "disabled"
	svcHeld        = "held"
	svcInvalid     = "invalid"
	svcUnreachable = "unreachable"
	svcError       = "error"
)

// verdict decides whether a service from the server may run here.
func verdict(s *Service, n network, confirmed map[string]string) (status, detail string) {
	if err := s.Validate(); err != nil {
		return svcInvalid, err.Error()
	}
	if !s.Enabled {
		return svcDisabled, ""
	}
	if confirmed[s.ID] != s.consent() && n.risk(s) != "" {
		return svcHeld, ""
	}
	return "", ""
}

// runnable are the services that may be published now, each once.
func (a *Agent) runnable() []Service {
	n := a.network()
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []Service
	seen := map[string]bool{}
	for _, s := range a.services() {
		if st, _ := verdict(&s, n, a.set.Confirmed); st == "" && !seen[s.ID] {
			seen[s.ID] = true
			out = append(out, s)
		}
	}
	return out
}

// proxies is what frpc should publish now.
func (a *Agent) proxies() []obj {
	id := a.identity()
	out := []obj{}
	for _, s := range a.runnable() {
		// The server replaces the stcp secret; it only has to be stable
		// while the agent runs and unknown to others.
		out = append(out, frpcProxy(s, secretFor(id, s.ID)))
	}
	return out
}

func (a *Agent) services() []Service { // a.mu held
	if a.list == nil {
		return nil
	}
	return a.list.Services
}

// check looks at the targets and at frpc's view of the services. A service
// is online only when frpc carries it and its target answers.
func (a *Agent) check(ctx context.Context, f *frpc) (control error) {
	run := a.runnable()
	ps, control := f.proxies(ctx)
	var wg sync.WaitGroup
	var hmu sync.Mutex
	health, errs := map[string]string{}, map[string]string{}
	limit := make(chan struct{}, 64)
	for _, s := range run {
		wg.Go(func() {
			limit <- struct{}{}
			defer func() { <-limit }()
			p, st := ps[s.ID], svcPending
			if _, err := probe(ctx, s.TargetHost, s.TargetPort); err != nil {
				st = svcUnreachable
			} else if p.Status == "running" {
				st = svcOnline
			}
			hmu.Lock()
			defer hmu.Unlock()
			health[s.ID] = st
			if p.Err != "" {
				errs[s.ID] = p.Err
			}
		})
	}
	wg.Wait()
	lat := a.measure(ctx)
	if ctx.Err() != nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.health, a.proxyErrs, a.latency = health, errs, lat
	return control
}

// probe opens a TCP connection to an internal target.
func probe(ctx context.Context, host string, port int) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	start := time.Now()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return 0, err
	}
	c.Close()
	return time.Since(start), nil
}

// measure times a TCP handshake with the API server, without the name lookup.
func (a *Agent) measure(ctx context.Context) time.Duration {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addr := strings.TrimPrefix(a.opt.APIBase, "https://")
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, port = addr, "443"
	}
	dial := a.opt.Dial
	if dial == nil {
		ips, err := net.DefaultResolver.LookupHost(ctx, host)
		if err != nil || len(ips) == 0 {
			return 0
		}
		host, dial = ips[0], (&net.Dialer{}).DialContext
	}
	start := time.Now()
	c, err := dial(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return 0
	}
	c.Close()
	return time.Since(start)
}

// report sends the status and picks up changes made in the server's panel.
func (a *Agent) report(ctx context.Context) error {
	var rev int64
	err := a.withSession(ctx, func(tok string) (err error) {
		rev, err = a.api.status(ctx, tok, a.statusReport())
		return err
	})
	if err != nil {
		a.opt.Log.Warn("status not reported", "code", asError(err).Code)
		return err
	}
	a.mu.Lock()
	old := a.list == nil || a.list.Revision != rev
	a.mu.Unlock()
	if old {
		return a.fetch(ctx)
	}
	return nil
}

func (a *Agent) statusReport() statusReport {
	r := statusReport{Version: a.opt.Version, Uptime: uptime(), Services: []ServiceHealth{}}
	st := a.Status()
	r.Revision, r.Connected = st.Revision, st.State == StateConnected
	for _, s := range st.Services {
		h := s.Status
		switch h {
		case svcPending:
			continue // nothing to say yet
		case svcOnline:
			h = "ok"
		case svcError:
			h = svcUnreachable
		}
		r.Services = append(r.Services, ServiceHealth{s.ID, h})
	}
	return r
}

func uptime() int64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f, _, _ := strings.Cut(string(b), ".")
	n, _ := strconv.ParseInt(f, 10, 64)
	return n
}

// ServiceStatus is a service with what the router knows about it.
type ServiceStatus struct {
	Service
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	// Risk marks a target that needs the owner's consent; Consent is what
	// the panel sends back to give it.
	Risk    string `json:"risk,omitempty"`
	Consent string `json:"consent,omitempty"`
}

// Status is everything the panel shows. It holds no key and no token.
type Status struct {
	Installed      bool            `json:"installed"`
	Domain         string          `json:"domain"`
	Enrolled       bool            `json:"enrolled"`
	Connect        bool            `json:"connect"`
	State          string          `json:"state"`
	Error          *Error          `json:"error,omitempty"`
	RetryAt        *time.Time      `json:"retry_at,omitempty"`
	ConnectedSince *time.Time      `json:"connected_since,omitempty"`
	LatencyMS      float64         `json:"latency_ms,omitempty"`
	DeviceName     string          `json:"device_name,omitempty"`
	SubExpires     *time.Time      `json:"subscription_expires_at,omitempty"`
	GraceUntil     *time.Time      `json:"grace_until,omitempty"`
	Revision       int64           `json:"revision"`
	Services       []ServiceStatus `json:"services"`
	DDNS           DDNSStatus      `json:"ddns"`
}

// Status returns the current state.
func (a *Agent) Status() Status {
	n := a.network()
	a.mu.Lock()
	defer a.mu.Unlock()
	tm := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		return &t
	}
	st := Status{Installed: true, Domain: a.opt.Domain, Enrolled: a.enrolled(a.id), Connect: a.set.Connect, State: a.state,
		Error: a.err, RetryAt: tm(a.retryAt), ConnectedSince: tm(a.since), Services: []ServiceStatus{}, DDNS: a.dd.status(a.set.DDNS)}
	if !st.Enrolled {
		return st
	}
	st.DeviceName = a.id.DeviceName
	if a.info != nil {
		st.SubExpires, st.GraceUntil = a.info.SubExpires, a.info.GraceUntil
		if a.info.DeviceName != "" {
			st.DeviceName = a.info.DeviceName
		}
	}
	if a.state == StateConnected {
		st.LatencyMS = float64(a.latency.Microseconds()) / 1000
	}
	if a.list != nil {
		st.Revision = a.list.Revision
	}
	for _, s := range a.services() {
		v := ServiceStatus{Service: s}
		if v.Status, v.Detail = verdict(&s, n, a.set.Confirmed); v.Status == svcHeld {
			v.Risk, v.Consent = n.risk(&s), s.consent()
		}
		if v.Status == "" {
			v.Status = svcPending
			if a.state == StateConnected {
				if h := a.health[s.ID]; h != "" {
					v.Status = h
				}
				if e := a.proxyErrs[s.ID]; e != "" {
					v.Status, v.Detail = svcError, e
				}
			}
		}
		st.Services = append(st.Services, v)
	}
	return st
}

// ---- actions from the panel ----

// Enroll binds this router's key to the device the token belongs to. The
// token is used for this one request and kept nowhere.
func (a *Agent) Enroll(ctx context.Context, token string) error {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	if a.opt.Domain == "" {
		return errf(CodeNoDomain, "the service domain is not set")
	}
	token = strings.TrimSpace(token)
	if !deviceTokenRe.MatchString(token) {
		return errf(CodeInvalidToken, "this is not a device token; it starts with mht_")
	}
	old := a.identity()
	host, _ := os.Hostname()
	did, name, err := a.api.enroll(ctx, token, old, a.opt.Version, host)
	if err != nil {
		return err
	}
	n := &identity{Seed: old.Seed, Domain: a.opt.Domain, DeviceID: did, DeviceName: name}
	if err := a.dir.write("identity.json", n); err != nil {
		return err
	}
	a.mu.Lock()
	a.id, a.sess, a.info, a.list = n, nil, nil, nil
	a.mu.Unlock()
	if err := a.change(func(s *settings) { s.Connect, s.Confirmed = true, map[string]string{} }); err != nil {
		return err
	}
	a.opt.Log.Info("device enrolled", "device", did)
	poke(a.wake)
	poke(a.kick)
	return nil
}

// change saves new settings.
func (a *Agent) change(fn func(*settings)) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := &settings{Connect: a.set.Connect, DDNS: a.set.DDNS, Confirmed: map[string]string{}}
	for k, v := range a.set.Confirmed {
		n.Confirmed[k] = v
	}
	fn(n)
	if err := a.dir.write("settings.json", n); err != nil {
		return err
	}
	a.set = n
	return nil
}

// SetConnect opens or closes the tunnel and remembers it for the next start.
func (a *Agent) SetConnect(on bool) error {
	if on && !a.enrolled(a.identity()) {
		return errf(CodeNotEnrolled, "this router is not connected to an account yet")
	}
	if err := a.change(func(s *settings) { s.Connect = on }); err != nil {
		return err
	}
	poke(a.wake)
	return nil
}

// Remove forgets the device and its key. The next enrollment is a new
// router to the server.
func (a *Agent) Remove(ctx context.Context) error {
	if err := a.SetConnect(false); err != nil { // first, and without waiting
		return err
	}
	a.opMu.Lock()
	defer a.opMu.Unlock()
	a.ddMu.Lock()
	defer a.ddMu.Unlock()
	a.mu.Lock()
	ddns := a.set.DDNS && a.enrolled(a.id)
	a.mu.Unlock()
	if ddns { // best effort: the server also drops it when the device goes
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		_ = a.withSession(c, func(tok string) error { _, err := a.api.ddns(c, "DELETE", tok); return err })
		cancel()
	}
	n, err := newIdentity()
	if err != nil {
		return err
	}
	if err := a.dir.write("identity.json", n); err != nil {
		return err
	}
	a.mu.Lock()
	a.id, a.sess, a.info, a.list, a.dd = n, nil, nil, nil, ddnsState{}
	a.mu.Unlock()
	if err := a.change(func(s *settings) { *s = settings{Confirmed: map[string]string{}} }); err != nil {
		return err
	}
	a.opt.Log.Info("device removed")
	poke(a.wake)
	poke(a.kick)
	return nil
}

// PutService creates (empty id) or changes a service. confirm accepts a
// target on the router itself or outside the LAN. base is the service as
// the page showed it, for a change.
func (a *Agent) PutService(ctx context.Context, s Service, base *Service, confirm bool) error {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	if s.ID == "" {
		s.ID = NewUUID()
	}
	if err := s.Validate(); err != nil {
		return errf(CodeInvalidRequest, err.Error())
	}
	risk := a.network().risk(&s)
	a.mu.Lock()
	known := a.set.Confirmed[s.ID] == s.consent()
	a.mu.Unlock()
	// Switching a risky service off, or saving it switched off, is safe.
	if s.Enabled && risk != "" && !known && !confirm {
		if risk == riskOutside {
			return errf(CodeOutside, "this address is not in the internal network")
		}
		return errf(CodeNeedsConfirm, "this service opens the router itself to the internet")
	}
	if base != nil {
		if err := a.unchanged(ctx, s.ID, *base); err != nil {
			return err
		}
	}
	return a.edit(ctx, func(tok string) (*ServiceList, error) { return a.api.putService(ctx, tok, s) }, func(x *settings) {
		// Only what the owner saw is confirmed, whatever the server returns.
		if s.Enabled && risk != "" {
			x.Confirmed[s.ID] = s.consent()
		}
	})
}

// unchanged refuses to overwrite a service that was changed in the
// server's panel since the router's page showed it.
func (a *Agent) unchanged(ctx context.Context, id string, shown Service) error {
	if err := a.fetch(ctx); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range a.services() {
		if x.ID == id && x == shown {
			return nil
		}
	}
	poke(a.apply)
	return errf(CodeChanged, "the service was changed in the panel meanwhile; look at it again")
}

// edit sends one change to the server and takes over the list it returns.
// a.opMu held.
func (a *Agent) edit(ctx context.Context, call func(token string) (*ServiceList, error), save func(*settings)) error {
	id := a.identity()
	count := func() { a.mu.Lock(); a.edits++; a.mu.Unlock() }
	count()       // lists read before the change ...
	defer count() // ... or while it ran are out of date
	var l *ServiceList
	if err := a.withSession(ctx, func(tok string) (err error) { l, err = call(tok); return err }); err != nil {
		return err
	}
	if a.identity() != id {
		return errf(CodeNotEnrolled, "the device was changed meanwhile")
	}
	if err := a.change(save); err != nil {
		return err
	}
	a.setList(id, l)
	poke(a.apply)
	return nil
}

// ConfirmService accepts a risky service that came from the server's
// panel. consent is what the owner was shown.
func (a *Agent) ConfirmService(id, consent string) error {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	a.mu.Lock()
	found := false
	for _, s := range a.services() {
		found = found || s.ID == id && s.Validate() == nil && s.consent() == consent
	}
	a.mu.Unlock()
	if !found {
		return errf(CodeChanged, "the service was changed meanwhile; look at it again")
	}
	if err := a.change(func(x *settings) { x.Confirmed[id] = consent }); err != nil {
		return err
	}
	poke(a.apply)
	return nil
}

// DeleteService removes a service on the server.
func (a *Agent) DeleteService(ctx context.Context, id string) error {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	if !uuidRe.MatchString(id) {
		return errf(CodeInvalidRequest, "the service id is not a UUID")
	}
	return a.edit(ctx, func(tok string) (*ServiceList, error) { return a.api.deleteService(ctx, tok, id) },
		func(x *settings) { delete(x.Confirmed, id) })
}

// Test tries to reach an internal target from the router.
func (a *Agent) Test(ctx context.Context, host string, port int) (time.Duration, error) {
	addr, err := targetAddr(host)
	if err != nil {
		return 0, errf(CodeInvalidRequest, err.Error())
	}
	if port < 1 || port > 65535 {
		return 0, errf(CodeInvalidRequest, "the port must be 1 to 65535")
	}
	d, err := probe(ctx, addr.String(), port)
	if err != nil {
		msg := "no answer from the target"
		if errors.Is(err, errRefused) {
			msg = "the target refuses connections on this port"
		}
		return 0, errf("target_unreachable", msg)
	}
	return d, nil
}

var processSecret = rand.Text()
