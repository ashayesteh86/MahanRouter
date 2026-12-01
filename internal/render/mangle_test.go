package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ashayesteh86/MahanRouter/internal/config"
)

// mangleConfig is a two-WAN router: PCC splits new LAN connections, the
// second half leaves through table isp2; VoIP gets DSCP 46 and a mark.
func mangleConfig(t *testing.T) *config.Config {
	c := loadExample(t, "factory-default.yaml")
	c.Interfaces = append(c.Interfaces, config.Interface{Name: "wan2", Type: config.IfVLAN, Parent: "ether1", VLANID: 20,
		Addressing: config.AddrStatic, Addresses: []string{"198.51.100.2/24"}})
	c.InterfaceLists["WAN"] = append(c.InterfaceLists["WAN"], "wan2")
	c.RoutingTables = []config.RoutingTable{{Name: "isp2"}}
	c.Routes = append(c.Routes, config.StaticRoute{Destination: "0.0.0.0/0", Gateway: "198.51.100.1", RoutingTable: "isp2"})
	no := false
	dscp := 46
	c.Firewall.Mangle = []config.Rule{
		{Chain: "prerouting", Action: config.ActMarkConnection, InInterfaceList: "LAN", DstAddressType: "!local", ConnectionMark: config.NoMark,
			ConnectionState: "new", PerConnectionClassifier: "both-addresses:2/1", NewConnectionMark: "via-isp2"},
		{Chain: "prerouting", Action: config.ActMarkRouting, InInterfaceList: "LAN", ConnectionMark: "via-isp2", NewRoutingMark: "isp2", Passthrough: &no},
		{Chain: "forward", Action: config.ActChangeMSS, Protocol: "tcp", NewMSS: "clamp-to-pmtu", OutInterface: "wan2"},
		{Chain: "prerouting", Action: config.ActMarkPacket, Protocol: "udp", DstPort: "5060", NewPacketMark: "voip"},
		{Chain: "postrouting", Action: config.ActChangeDSCP, PacketMark: "voip", NewDSCP: &dscp},
		{Chain: "output", Action: config.ActChangeTTL, NewTTL: 64, Protocol: "tcp", TCPFlags: "syn,!ack", PacketSize: "0-100"},
	}
	c.Firewall.Filter = append(c.Firewall.Filter, config.Rule{Chain: "forward", Action: config.ActAccept, PacketMark: "voip", Comment: "voip"})
	if err := config.Validate(c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMangleRender(t *testing.T) {
	c := mangleConfig(t)
	nft, err := Nftables(c)
	if err != nil {
		t.Fatal(err)
	}
	conn := connMark("via-isp2")
	for _, want := range []string{
		"chain mangle_prerouting {\n\t\ttype filter hook prerouting priority mangle - 1;",
		"chain mangle_output {\n\t\ttype route hook output priority mangle - 1;",
		"fib daddr type != local",
		"ct mark 0x0",
		"jhash ip saddr . ip daddr mod 2 seed 0x4d52 == 1",
		"ct mark set 0x" + strings.TrimLeft(hex(conn), "0"),
		"meta mark set meta mark & 0xfff00fff | 0x1000 accept",
		"tcp flags & (syn | rst) == syn counter tcp option maxseg size set rt mtu",
		"meta mark set meta mark & 0xfffff000 | 0x1",
		"meta mark & 0xfff == 0x1 counter ip dscp set 46",
		"ip6 dscp set 46",
		"tcp flags & (syn | ack) == syn meta length 0-100 counter ip ttl set 64",
		"ip6 hoplimit set 64",
		`comment "m0"`,
	} {
		if !strings.Contains(nft, want) {
			t.Errorf("missing %q in\n%s", want, nft)
		}
	}
	b, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	lo := b[networkPath("lo-routes")].Content
	for _, want := range []string{"FirewallMark=0x1000/0xff000\nTable=main\nSuppressPrefixLength=0", "FirewallMark=0x1000/0xff000\nTable=3001\nPriority=9003"} {
		if !strings.Contains(lo, want) {
			t.Errorf("lo-routes: missing %q in\n%s", want, lo)
		}
	}
	if n := b[networkPath("wan2")].Content; !strings.Contains(n, "Gateway=198.51.100.1\nTable=3001") {
		t.Errorf("wan2 route not in table 3001:\n%s", n)
	}
	nftCheck(t, nft)
}

func hex(v uint32) string {
	const d = "0123456789abcdef"
	s := ""
	for i := 0; i < 8; i++ {
		s = string(d[v&0xf]) + s
		v >>= 4
	}
	return s
}

// nftCheck loads the ruleset with nft -c in a throwaway network
// namespace when the test runs as root with nft installed.
func nftCheck(t *testing.T, ruleset string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("nft -c needs root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("no nft")
	}
	f := filepath.Join(t.TempDir(), "r.nft")
	if err := os.WriteFile(f, []byte(ruleset), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("unshare", "-n", "nft", "-c", "-f", f).CombinedOutput(); err != nil {
		t.Fatalf("nft -c: %v\n%s", err, out)
	}
}

func TestMangleValidate(t *testing.T) {
	bad := []func(c *config.Config){
		func(c *config.Config) { c.Firewall.Mangle[1].NewRoutingMark = "nope" },
		func(c *config.Config) { c.Firewall.Mangle[1].Chain = "forward" },
		func(c *config.Config) { c.Firewall.Mangle[0].PerConnectionClassifier = "both-addresses:2/2" },
		func(c *config.Config) { c.Firewall.Mangle[0].PerConnectionClassifier = "both-ports:2/0" },
		func(c *config.Config) { c.Firewall.Mangle[2].Protocol = "udp" },
		func(c *config.Config) {
			c.Firewall.Mangle[2].Chain = "prerouting"
			c.Firewall.Mangle[2].OutInterface = ""
		},
		func(c *config.Config) { v := 64; c.Firewall.Mangle[4].NewDSCP = &v },
		func(c *config.Config) { c.Firewall.Mangle[5].TCPFlags = "syn,bogus" },
		func(c *config.Config) {
			c.Firewall.Mangle[5].Chain = "input"
			c.Firewall.Mangle[5].OutInterface = "ether1"
		},
		func(c *config.Config) { c.Firewall.Mangle[3].NewPacketMark = "" },
		func(c *config.Config) { c.Firewall.Mangle[3].Action = config.ActMasquerade },
		func(c *config.Config) {
			c.Firewall.Filter = append(c.Firewall.Filter, config.Rule{Chain: "forward", Action: config.ActMarkPacket, NewPacketMark: "x"})
		},
		func(c *config.Config) { c.Routes[len(c.Routes)-1].RoutingTable = "isp9" },
		func(c *config.Config) { c.RoutingTables = append(c.RoutingTables, config.RoutingTable{Name: "main"}) },
		func(c *config.Config) { c.Firewall.Filter[len(c.Firewall.Filter)-1].RoutingMark = "isp9" },
		func(c *config.Config) {
			c.Firewall.Mangle[0].Passthrough = new(bool)
			c.Firewall.Mangle[0].Action = config.ActAccept
		},
	}
	for i, f := range bad {
		c := mangleConfig(t)
		f(c)
		if err := config.Validate(c); err == nil {
			t.Errorf("case %d: expected a validation error", i)
		}
	}
}

func TestPolicyKeepsPacketMark(t *testing.T) {
	c := mangleConfig(t)
	c.Interfaces = append(c.Interfaces, config.Interface{Name: "wg1", Type: config.IfWireGuard, Addressing: config.AddrStatic, Addresses: []string{"10.9.0.2/24"},
		WireGuard: &config.WireGuard{PrivateKey: keyA, Peers: []config.WireGuardPeer{{PublicKey: keyB, AllowedIPs: []string{"0.0.0.0/0"}, Endpoint: "203.0.113.9:51820"}}}})
	c.PolicyRoutes = []config.PolicyRoute{{Interface: "wg1", From: config.PolicyFromLAN}}
	if err := config.Validate(c); err != nil {
		t.Fatal(err)
	}
	nft, err := Nftables(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(nft, "meta mark & 0xfffff000 == 0x0 ip daddr != @pr_private_v4 meta mark set meta mark | 0x10000000") {
		t.Errorf("policy rule:\n%s", nft)
	}
	nftCheck(t, nft)
}
