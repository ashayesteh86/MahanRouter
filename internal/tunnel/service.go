// Package tunnel is the Mahan Tunnel agent: it publishes services of a
// router without a public IP through the tunnel server. It follows
// docs/tunnel-contract.md; the names of the JSON fields come from there.
package tunnel

import (
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"unicode"

	"github.com/ashayesteh86/MahanRouter/internal/config"
)

// Service is the service object of the contract.
type Service struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Type       string `json:"type"`
	Hostname   string `json:"hostname"`
	TargetHost string `json:"target_host"`
	TargetPort int    `json:"target_port"`
	Access     string `json:"access"`
	Enabled    bool   `json:"enabled"`
}

// ServiceList is what every /services call returns.
type ServiceList struct {
	Revision int64     `json:"revision"`
	Services []Service `json:"services"`
}

const (
	TypeHTTP      = "http"
	TypeHTTPS     = "https"
	TypeTCP       = "tcp"
	AccessPublic  = "public"
	AccessLogin   = "login_required"
	maxServiceLen = 64
)

var (
	uuidRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	// tokenRe allows at least 256 bits in base64url or hex.
	deviceTokenRe = regexp.MustCompile(`^mht_[A-Za-z0-9_-]{43,252}$`)
	// sessionTokenRe also keeps "{{" out of the frpc file, which frpc
	// reads as a Go template.
	sessionTokenRe = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{16,}$`)
	nonceRe        = regexp.MustCompile(`^[\x21-\x7e]{16,256}$`)
)

// NewUUID makes a random (version 4) UUID.
func NewUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// HostnameOK reports a full lower-case DNS name with at least two labels.
func HostnameOK(h string) bool { return config.FQDNOK(h) }

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// targetAddr parses an internal target. Public addresses are refused: the
// tunnel publishes services behind this router, not other people's.
func targetAddr(host string) (netip.Addr, error) {
	a, err := netip.ParseAddr(host)
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("the internal address must be an IP address, for example 192.168.1.50")
	}
	a = a.Unmap()
	if !a.IsPrivate() && !a.IsLoopback() && !cgnat.Contains(a) {
		return netip.Addr{}, fmt.Errorf("%s is not an internal address", host)
	}
	return a, nil
}

// Validate checks a service before it is sent to the server, and again
// when the server returns it.
func (s *Service) Validate() error {
	if !uuidRe.MatchString(s.ID) {
		return fmt.Errorf("the service id is not a UUID")
	}
	if n := strings.TrimSpace(s.Name); n == "" || n != s.Name || len([]rune(n)) > maxServiceLen || strings.ContainsFunc(n, unicode.IsControl) {
		return fmt.Errorf("the name must be 1 to %d characters", maxServiceLen)
	}
	switch s.Type {
	case TypeHTTP, TypeHTTPS, TypeTCP:
	default:
		return fmt.Errorf("the type must be http, https or tcp")
	}
	if !HostnameOK(s.Hostname) {
		return fmt.Errorf("the public hostname must be a full lower-case name, for example camera.example.com")
	}
	if _, err := targetAddr(s.TargetHost); err != nil {
		return err
	}
	if s.TargetPort < 1 || s.TargetPort > 65535 {
		return fmt.Errorf("the port must be 1 to 65535")
	}
	switch {
	case s.Type == TypeTCP && s.Access != AccessLogin:
		return fmt.Errorf("a tcp service always needs login")
	case s.Access != AccessPublic && s.Access != AccessLogin:
		return fmt.Errorf("the access must be public or login_required")
	}
	return nil
}

// Target is "ip:port", the form a confirmation is stored under: changing
// the target of a confirmed service asks again.
func (s *Service) Target() string {
	a, _ := netip.ParseAddr(s.TargetHost)
	return netip.AddrPortFrom(a.Unmap(), uint16(s.TargetPort)).String()
}

// localAddrs lists this router's own addresses.
func localAddrs() []netip.Addr {
	var out []netip.Addr
	as, _ := net.InterfaceAddrs()
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}

// pointsAtRouter reports a target on the router itself. The panel, SSH and
// the agent's own ports all live there, so every port needs the warning.
func pointsAtRouter(s *Service, own []netip.Addr) bool {
	a, err := netip.ParseAddr(s.TargetHost)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if a.IsLoopback() {
		return true
	}
	for _, o := range own {
		if o == a {
			return true
		}
	}
	return false
}
