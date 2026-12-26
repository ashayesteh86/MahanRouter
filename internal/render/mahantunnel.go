package render

import (
	"encoding/json"
	"fmt"

	"github.com/ashayesteh86/MahanRouter/internal/config"
)

const (
	// MahanTunnelFile tells the agent which service to use.
	MahanTunnelFile = "/etc/mahan-router/tunnel.json"
	MahanTunnelUnit = "mahan-tunnel.service"
	// MahanTunnelUID is the agent's user (packaging/sysusers.d). The rule
	// uses the number: nft refuses a whole ruleset over an unknown name.
	MahanTunnelUID = 580
)

func renderMahanTunnel(c *config.Config, b Bundle) {
	if c.MahanTunnel == nil || c.MahanTunnel.Domain == "" {
		return
	}
	j, _ := json.Marshal(map[string]string{"domain": c.MahanTunnel.Domain})
	b.add(MahanTunnelFile, CompTunnel, 0o644, string(j)+"\n")
}

// mahanTunnelRules lets the agent out to its server, for routers whose
// output policy is drop. The router dials out only: nothing is opened on
// the WAN side.
func mahanTunnelRules(chain string) []string {
	if chain != "output" {
		return nil
	}
	return []string{fmt.Sprintf("meta skuid %d tcp dport 443 counter accept comment %s", MahanTunnelUID, quote("mahan tunnel agent"))}
}
