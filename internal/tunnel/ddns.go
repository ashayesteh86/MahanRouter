package tunnel

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"syscall"
	"time"
)

var errRefused error = syscall.ECONNREFUSED

// secretFor derives a per-service secret that changes with every start of
// the agent.
func secretFor(id *identity, service string) string {
	m := hmac.New(sha256.New, append([]byte(processSecret), id.Seed...))
	m.Write([]byte(service))
	return hex.EncodeToString(m.Sum(nil))
}

// NAT kinds: how the router's WAN address relates to the internet.
const (
	natPublic  = "public"  // the WAN address is what the internet sees
	natCGNAT   = "cgnat"   // 100.64.0.0/10
	natPrivate = "private" // a private WAN address: another router in front
	natOther   = "nat"     // public range, but the internet sees another one
	natUnknown = "unknown"
)

func natKind(wan, seen netip.Addr) string {
	switch {
	case !wan.IsValid():
		return natUnknown
	case cgnat.Contains(wan):
		return natCGNAT
	case wan.IsPrivate() || !wan.IsGlobalUnicast():
		return natPrivate
	case !seen.IsValid():
		return natUnknown
	case seen != wan:
		return natOther
	}
	return natPublic
}

type ddnsState struct {
	wan, seen netip.Addr
	last      ddnsReply
	err       *Error
}

// DDNSStatus is the DDNS part of the page.
type DDNSStatus struct {
	Enabled    bool       `json:"enabled"`
	Hostname   string     `json:"hostname,omitempty"`
	IP         string     `json:"ip,omitempty"`
	UpdatedAt  *time.Time `json:"updated_at,omitempty"`
	WANIP      string     `json:"wan_ip,omitempty"`
	ObservedIP string     `json:"observed_ip,omitempty"`
	NAT        string     `json:"nat"`
	Error      *Error     `json:"error,omitempty"`
}

func (d *ddnsState) status(on bool) DDNSStatus {
	s := DDNSStatus{Enabled: on, Hostname: d.last.Hostname, NAT: natKind(d.wan, d.seen), Error: d.err}
	if on {
		s.IP, s.UpdatedAt = d.last.IP, d.last.UpdatedAt
	}
	if d.wan.IsValid() {
		s.WANIP = d.wan.String()
	}
	if d.seen.IsValid() {
		s.ObservedIP = d.seen.String()
	}
	return s
}

// wanAddr is the router's own IPv4 address towards the internet. Connecting
// a UDP socket only asks the kernel for the route; nothing is sent.
func wanAddr() netip.Addr {
	c, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	ap, _ := netip.ParseAddrPort(c.LocalAddr().String())
	return ap.Addr().Unmap()
}

// background follows the WAN address, keeps the DDNS record current and
// loads the service list while the tunnel is off.
func (a *Agent) background(ctx context.Context) {
	var next time.Time
	var last netip.Addr
	t := time.NewTicker(min(15*time.Second, a.opt.Report))
	defer t.Stop()
	for {
		wan := a.opt.WANAddr()
		a.mu.Lock()
		if a.dd.wan != wan {
			a.dd.wan, a.dd.seen = wan, netip.Addr{}
		}
		on, id, noList := a.set.DDNS, a.id, a.list == nil
		a.mu.Unlock()
		if a.enrolled(id) && (wan != last || time.Now().After(next)) {
			last = wan
			next = time.Now().Add(time.Hour)
			if err := a.updateDDNS(ctx, on); err != nil && asError(err).Code != CodeDDNSNotPublic {
				next = time.Now().Add(time.Minute)
			}
			if noList && a.wanted() == nil {
				_ = a.fetch(ctx)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-a.kick:
			next = time.Time{}
		case <-t.C:
		}
	}
}

// updateDDNS asks how the server sees this router and, with set, points the
// record here. It never does so from behind a NAT: the record would lead
// to somebody else's address.
func (a *Agent) updateDDNS(ctx context.Context, set bool) error {
	id := a.identity()
	var r *ddnsReply
	err := a.withSession(ctx, func(tok string) (err error) {
		if r, err = a.api.ddns(ctx, "GET", tok); err != nil || !set {
			return err
		}
		seen, _ := netip.ParseAddr(r.ObservedIP)
		a.mu.Lock()
		kind := natKind(a.dd.wan, seen.Unmap())
		a.mu.Unlock()
		if kind != natPublic {
			return errf(CodeDDNSNotPublic, "this router has no public IP address of its own")
		}
		n, err := a.api.ddns(ctx, "PUT", tok)
		if err == nil {
			r = n
		}
		return err
	})
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.id != id {
		return err
	}
	a.dd.err = nil
	if err != nil && set {
		a.dd.err = asError(err)
	}
	if r != nil {
		a.dd.last = *r
		if seen, e := netip.ParseAddr(r.ObservedIP); e == nil {
			a.dd.seen = seen.Unmap()
		}
	}
	return err
}

// SetDDNS turns the DDNS record on or off.
func (a *Agent) SetDDNS(ctx context.Context, on bool) error {
	a.opMu.Lock()
	defer a.opMu.Unlock()
	if on {
		if err := a.updateDDNS(ctx, true); err != nil {
			a.mu.Lock()
			if !a.set.DDNS {
				a.dd.err = nil // still off: the answer to the click is enough
			}
			a.mu.Unlock()
			return err
		}
		return a.change(func(s *settings) { s.DDNS = true })
	}
	err := a.withSession(ctx, func(tok string) error { _, err := a.api.ddns(ctx, "DELETE", tok); return err })
	if err != nil && !blocked(asError(err).Code) {
		return err // keep it on: the record still exists
	}
	a.mu.Lock()
	a.dd.err, a.dd.last.IP, a.dd.last.UpdatedAt = nil, "", nil
	a.mu.Unlock()
	return a.change(func(s *settings) { s.DDNS = false })
}
