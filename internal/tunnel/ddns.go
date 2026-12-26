package tunnel

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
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

// wanAddr is the router's own IPv4 address towards the internet.
func wanAddr() netip.Addr { return sourceAddr(netip.MustParseAddr("192.0.2.1")) }

// background follows the WAN address, keeps the DDNS record current and
// refreshes the service list while there is no tunnel to do it.
func (a *Agent) background(ctx context.Context) {
	var next, nextList time.Time
	var last netip.Addr
	var lastID *identity
	// after is when to try again; a server that refuses the device is not
	// asked every minute.
	after := func(err error, ok time.Duration) time.Time {
		if err == nil {
			return time.Now().Add(ok)
		}
		switch c := asError(err).Code; {
		case c == CodeDDNSNotPublic:
			return time.Now().Add(ok)
		case c == CodeDeviceRevoked:
			return time.Now().Add(time.Hour)
		case blocked(c):
			return time.Now().Add(5 * time.Minute)
		}
		return time.Now().Add(time.Minute)
	}
	t := time.NewTicker(min(15*time.Second, a.opt.Report))
	defer t.Stop()
	for {
		wan := a.opt.WANAddr()
		a.mu.Lock()
		if a.dd.wan != wan {
			a.dd.wan, a.dd.seen = wan, netip.Addr{}
		}
		id, connected := a.id, a.state == StateConnected
		a.mu.Unlock()
		if id != lastID {
			lastID, next, nextList = id, time.Time{}, time.Time{}
		}
		if a.enrolled(id) {
			if wan != last || time.Now().After(next) {
				last = wan
				next = after(a.refreshDDNS(ctx), time.Hour)
			}
			if !connected && time.Now().After(nextList) {
				nextList = after(a.fetch(ctx), a.opt.Report)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-a.kick:
			next, nextList = time.Time{}, time.Time{}
		case <-t.C:
		}
	}
}

func (a *Agent) refreshDDNS(ctx context.Context) error {
	a.ddMu.Lock()
	defer a.ddMu.Unlock()
	a.mu.Lock()
	on := a.set.DDNS // read under ddMu: it may just have been turned off
	a.mu.Unlock()
	return a.updateDDNS(ctx, on)
}

// updateDDNS asks how the server sees this router and, with set, points the
// record here. It never does so from behind a NAT: the record would lead
// to somebody else's address. a.ddMu held.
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
	if err != nil && a.set.DDNS {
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
	a.ddMu.Lock()
	defer a.ddMu.Unlock()
	id := a.identity()
	if on {
		if err := a.updateDDNS(ctx, true); err != nil {
			return err
		}
	} else {
		err := a.withSession(ctx, func(tok string) error { _, err := a.api.ddns(ctx, "DELETE", tok); return err })
		if err != nil && !blocked(asError(err).Code) {
			return err // keep it on: the record still exists
		}
	}
	if a.identity() != id {
		return errf(CodeNotEnrolled, "the device was changed meanwhile")
	}
	if !on {
		a.mu.Lock()
		a.dd.err, a.dd.last.IP, a.dd.last.UpdatedAt = nil, "", nil
		a.mu.Unlock()
	}
	return a.change(func(s *settings) { s.DDNS = on })
}
