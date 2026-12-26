package tunnel

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const apiPrefix = "/api/router/v1"

// client talks to the Router API of one TUNNEL_DOMAIN.
type client struct {
	base string // https://api.TUNNEL_DOMAIN
	http *http.Client
	v4   *http.Client // DDNS: the server must see the IPv4 address
}

func newClient(base string, roots *x509.CertPool, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *client {
	if dial == nil {
		dial = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	}
	mk := func(network string) *http.Client {
		return &http.Client{
			Timeout: 20 * time.Second,
			Transport: &http.Transport{
				// No proxy from the environment, and the system's
				// certificate authorities: there is no way to skip the check.
				DialContext: func(ctx context.Context, n, addr string) (net.Conn, error) {
					if network != "" {
						n = network
					}
					return dial(ctx, n, addr)
				},
				TLSClientConfig:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
				TLSHandshakeTimeout: 10 * time.Second,
				// A new connection each time. A kept one dies silently when
				// the line gets a new address (5G, PPPoE), and every request
				// would wait for it. There are only a few a minute.
				DisableKeepAlives: true,
			},
			// A redirect could carry a token somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &client{base: base, http: mk(""), v4: mk("tcp4")}
}

// call does one request. date is the server's clock when it answered.
func (c *client) call(ctx context.Context, hc *http.Client, method, path, token string, in, out any) (date time.Time, err error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return date, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+apiPrefix+path, body)
	if err != nil {
		return date, errf(CodeInternal, "bad server address")
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := hc.Do(req)
	if err != nil {
		return date, asError(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return date, asError(err)
	}
	date, _ = http.ParseTime(res.Header.Get("Date"))
	if res.StatusCode/100 != 2 {
		var e Error
		if json.Unmarshal(b, &e) == nil && contractCodes[e.Code] {
			// The panel explains the code itself; keep the text short.
			if r := []rune(e.Message); len(r) > 300 {
				e.Message = string(r[:300])
			}
			return date, &e
		}
		if res.StatusCode >= 500 {
			return date, errf(CodeUnreachable, "the server has a problem ("+res.Status+")")
		}
		return date, errf(CodeBadResponse, "unexpected answer from the server ("+res.Status+")")
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			return date, errf(CodeBadResponse, "the server's answer could not be read")
		}
	}
	return date, nil
}

func (c *client) enroll(ctx context.Context, token string, id *identity, version, hostname string) (deviceID, name string, err error) {
	var out struct {
		DeviceID   string `json:"device_id"`
		DeviceName string `json:"device_name"`
	}
	_, err = c.call(ctx, c.http, "POST", "/enroll", token, map[string]string{
		"public_key": base64.StdEncoding.EncodeToString(id.public()), "router_version": version, "hostname": hostname}, &out)
	if err != nil {
		return "", "", err
	}
	if !uuidRe.MatchString(out.DeviceID) {
		return "", "", errf(CodeBadResponse, "the server returned no device id")
	}
	return out.DeviceID, out.DeviceName, nil
}

// session is a session token and what came with it.
type session struct {
	Token  string `json:"session_token"`
	Tunnel struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	} `json:"tunnel"`
	DeviceName string     `json:"device_name"`
	ExpiresAt  time.Time  `json:"expires_at"`
	SubExpires *time.Time `json:"subscription_expires_at"`
	GraceUntil *time.Time `json:"grace_until"`

	until time.Time // local time the token is good for
}

const (
	sessionLife  = 15 * time.Minute
	refreshAhead = 3 * time.Minute
)

func (s *session) stale(now time.Time) bool {
	return s == nil || !now.Before(s.until.Add(-refreshAhead))
}

// open signs a challenge and gets a session.
func (c *client) open(ctx context.Context, id *identity, domain string) (*session, error) {
	var ch struct {
		Nonce string `json:"nonce"`
	}
	if _, err := c.call(ctx, c.http, "POST", "/challenge", "", map[string]string{"device_id": id.DeviceID}, &ch); err != nil {
		return nil, err
	}
	if !nonceRe.MatchString(ch.Nonce) {
		return nil, errf(CodeBadResponse, "the server's challenge could not be read")
	}
	s := &session{}
	start := time.Now()
	date, err := c.call(ctx, c.http, "POST", "/session", "", map[string]string{"device_id": id.DeviceID, "nonce": ch.Nonce,
		"signature": base64.StdEncoding.EncodeToString(id.sign(ch.Nonce))}, s)
	if err != nil {
		return nil, err
	}
	if !sessionTokenRe.MatchString(s.Token) || len(s.Token) > 4096 {
		return nil, errf(CodeBadResponse, "the server returned no session")
	}
	// The endpoint must belong to the service: this answer decides where
	// the session token goes next.
	if s.Tunnel.Host != domain && !strings.HasSuffix(s.Tunnel.Host, "."+domain) || !HostnameOK(s.Tunnel.Host) || s.Tunnel.Port < 1 || s.Tunnel.Port > 65535 {
		return nil, errf(CodeBadResponse, "the server named a tunnel address outside its own domain")
	}
	// Count the lifetime on the server's clock: a router that just booted
	// may have the wrong time.
	life := sessionLife
	if !date.IsZero() && !s.ExpiresAt.IsZero() {
		life = min(max(s.ExpiresAt.Sub(date), refreshAhead+time.Minute), sessionLife)
	}
	s.until = start.Add(life)
	return s, nil
}

func (c *client) services(ctx context.Context, token string) (*ServiceList, error) {
	return c.serviceCall(ctx, "GET", "/services", token, nil)
}

func (c *client) putService(ctx context.Context, token string, s Service) (*ServiceList, error) {
	return c.serviceCall(ctx, "PUT", "/services/"+s.ID, token, s)
}

func (c *client) deleteService(ctx context.Context, token, id string) (*ServiceList, error) {
	return c.serviceCall(ctx, "DELETE", "/services/"+id, token, nil)
}

func (c *client) serviceCall(ctx context.Context, method, path, token string, in any) (*ServiceList, error) {
	var l ServiceList
	if _, err := c.call(ctx, c.http, method, path, token, in, &l); err != nil {
		return nil, err
	}
	return &l, nil
}

// ServiceHealth is one service in a status report.
type ServiceHealth struct {
	ID     string `json:"id"`
	Health string `json:"health"`
}

type statusReport struct {
	Version   string          `json:"router_version"`
	Uptime    int64           `json:"uptime_seconds"`
	Revision  int64           `json:"revision"`
	Connected bool            `json:"connected"`
	Services  []ServiceHealth `json:"services"`
}

func (c *client) status(ctx context.Context, token string, r statusReport) (revision int64, err error) {
	var out struct {
		Revision int64 `json:"revision"`
	}
	_, err = c.call(ctx, c.http, "POST", "/status", token, r, &out)
	return out.Revision, err
}

type ddnsReply struct {
	Enabled    bool       `json:"enabled"`
	Hostname   string     `json:"hostname"`
	IP         string     `json:"ip"`
	UpdatedAt  *time.Time `json:"updated_at"`
	ObservedIP string     `json:"observed_ip"`
}

func (c *client) ddns(ctx context.Context, method, token string) (*ddnsReply, error) {
	var in any
	if method == "PUT" {
		in = map[string]bool{"enabled": true}
	}
	var out ddnsReply
	if _, err := c.call(ctx, c.v4, method, "/ddns", token, in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
