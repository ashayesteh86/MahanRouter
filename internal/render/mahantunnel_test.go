package render

import (
	"os"
	"strings"
	"testing"

	"github.com/ashayesteh86/MahanRouter/internal/config"
)

func TestMahanTunnel(t *testing.T) {
	c := config.FactoryDefault([]config.NIC{{Device: "enp1s0", MAC: "52:54:00:00:00:01"}, {Device: "enp2s0", MAC: "52:54:00:00:00:02"}})
	b, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	nft := b[NftablesFile].Content
	rule := `meta skuid 580 tcp dport 443 counter accept comment "mahan tunnel agent"`
	if strings.Count(nft, rule) != 1 {
		t.Errorf("rule for the agent:\n%s", nft)
	}
	out := nft[strings.Index(nft, "chain output"):]
	if out = out[:strings.Index(out, "}")]; !strings.Contains(out, rule) {
		t.Error("the rule is not in the output chain")
	}
	if _, ok := b[MahanTunnelFile]; ok {
		t.Error("a file without a setting")
	}
	nftCheck(t, nft)

	// The user number in the rule is the one the image creates.
	u, err := os.ReadFile("../../packaging/sysusers.d/mahan-tunnel.conf")
	if err != nil || !strings.Contains(string(u), "u mahan-tunnel 580 ") {
		t.Errorf("sysusers and MahanTunnelUID differ: %v", err)
	}

	c.MahanTunnel = &config.MahanTunnel{Domain: "tunnel.example.com"}
	if err := config.Validate(c); err != nil {
		t.Fatal(err)
	}
	if b, err = Render(c); err != nil {
		t.Fatal(err)
	}
	if got := b[MahanTunnelFile].Content; got != `{"domain":"tunnel.example.com"}`+"\n" {
		t.Errorf("file %q", got)
	}
	for _, d := range []string{"tunnel", "https://x.com", "Tunnel.example.com", "1.2.3.4", "a..b"} {
		c.MahanTunnel.Domain = d
		if config.Validate(c) == nil {
			t.Errorf("domain %q accepted", d)
		}
	}
}
