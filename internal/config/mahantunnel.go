package config

import (
	"regexp"
	"strings"
)

// MahanTunnel is the part of Mahan Tunnel that belongs to the router's
// configuration: which service it talks to. The device's key, the services
// and the on/off switch are not here. They live with the agent
// (mahan-tunnel) and the server, so a backup never carries an identity.
type MahanTunnel struct {
	// Domain is TUNNEL_DOMAIN of docs/tunnel-contract.md; empty = the
	// domain the image was built with.
	Domain string `yaml:"domain,omitempty" json:"domain,omitempty"`
}

func (v *validator) mahanTunnel() {
	t := v.c.MahanTunnel
	if t == nil {
		return
	}
	if Hosted {
		v.add("mahan_tunnel: not available in hosted mode")
	}
	if t.Domain != "" && !FQDNOK(t.Domain) {
		v.add("mahan_tunnel.domain: %q is not a full lower-case domain name", t.Domain)
	}
}

var dnsLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// FQDNOK reports a full lower-case DNS name with at least two labels.
func FQDNOK(h string) bool {
	l := strings.Split(h, ".")
	if len(h) > 253 || len(l) < 2 {
		return false
	}
	for _, p := range l {
		if !dnsLabelRe.MatchString(p) {
			return false
		}
	}
	return strings.Trim(l[len(l)-1], "0123456789") != "" // not an IP address
}
