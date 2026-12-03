package render

import (
	"strings"
	"testing"

	"github.com/ashayesteh86/MahanRouter/internal/config"
)

func hostedConfig() *config.Config {
	c := &config.Config{
		Version: config.SchemaVersion,
		System:  config.System{Hostname: "modem"},
		Interfaces: []config.Interface{
			{Name: "br0", Type: config.IfSystem},
			{Name: "eth1", Type: config.IfSystem},
			{Name: "ccmni+", Type: config.IfSystem},
		},
		InterfaceLists: map[string][]string{"LAN": {"br0"}, "WAN": {"eth1", "ccmni+"}, "NONE": {}},
	}
	c.Firewall.AddressLists = map[string][]string{"office": {"203.0.113.0/24", "2001:db8::/32"}}
	c.Firewall.Policy.Forward = config.ActDrop
	c.Firewall.Filter = []config.Rule{
		{Chain: "input", Action: config.ActAccept, ConnectionState: "established,related,untracked", Comment: `est "x"`},
		{Chain: "input", Action: config.ActDrop, InInterfaceList: "!LAN", Protocol: "tcp", DstPort: "22,443,8000-8010", Log: true, Comment: "mgmt"},
		{Chain: "input", Action: config.ActDrop, InInterfaceList: "!WAN", SrcAddressList: "office"},
		{Chain: "forward", Action: config.ActAccept, InInterfaceList: "LAN", OutInterfaceList: "WAN"},
		{Chain: "forward", Action: config.ActDrop, ConnectionState: "new", ConnectionNATState: "!dstnat", InInterfaceList: "WAN"},
		{Chain: "forward", Action: config.ActReject, Protocol: "tcp", DstAddress: "!192.0.2.10", DstPort: "!25"},
		{Chain: "input", Action: config.ActAddSrcList, AddressList: "knock", AddressListTimeout: "1m", Protocol: "udp", DstPort: "7000"},
		{Chain: "input", Action: config.ActAccept, Protocol: "icmpv6"},
		{Chain: "input", Action: config.ActDrop, InInterfaceList: "NONE"},
		{Chain: "output", Action: config.ActDrop, DstAddress: "198.51.100.1-198.51.100.9", Disabled: true},
	}
	c.Firewall.NAT = []config.Rule{
		{Chain: "srcnat", Action: config.ActMasquerade, OutInterfaceList: "WAN"},
		{Chain: "dstnat", Action: config.ActDstNAT, InInterface: "eth1", Protocol: "tcp", DstPort: "8080", ToAddress: "192.168.1.5", ToPort: "80"},
		{Chain: "dstnat", Action: config.ActDstNAT, Protocol: "tcp", DstPort: "8443", ToAddress: "2001:db8::5", ToPort: "443"},
	}
	return c
}

func TestIptablesHosted(t *testing.T) {
	config.Hosted = true
	defer func() { config.Hosted = false }()
	c := hostedConfig()
	if err := config.Validate(c); err != nil {
		t.Fatal(err)
	}
	b, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 3 {
		t.Fatalf("hosted bundle has %d files: %v", len(b), b.Paths())
	}
	v4, v6 := b[IptablesV4].Content, b[IptablesV6].Content
	for _, want := range []string{
		"*mangle\n:MR_MANGLE_PRE - [0:0]\n:MR_M_PRE - [0:0]\n:MR_M_IN - [0:0]\n:MR_M_FWD - [0:0]\n:MR_M_OUT - [0:0]\n:MR_M_POST - [0:0]\n-A MR_MANGLE_PRE -j MR_M_PRE\nCOMMIT\n*filter\n:MR_INPUT - [0:0]\n:MR_FORWARD - [0:0]\n:MR_OUTPUT - [0:0]\n:MR_X_v4_f2 - [0:0]\n",
		`-A MR_INPUT -m conntrack --ctstate ESTABLISHED,RELATED,UNTRACKED -m comment --comment "f0 est 'x'" -j ACCEPT`,
		`-A MR_INPUT ! -i br0 -p tcp -m multiport --dports 22,443,8000:8010 -j LOG --log-prefix "mr f1 mgmt "`,
		`-A MR_INPUT ! -i br0 -p tcp -m multiport --dports 22,443,8000:8010 -m comment --comment "f1 mgmt" -j DROP`,
		"-A MR_INPUT -m set --match-set mr_office_v4 src -j MR_X_v4_f2\n-A MR_X_v4_f2 -i eth1 -j RETURN\n-A MR_X_v4_f2 -i ccmni+ -j RETURN\n-A MR_X_v4_f2 -m comment --comment \"f2\" -j DROP\n",
		"-A MR_FORWARD -i br0 -o eth1 -m comment --comment \"f3\" -j ACCEPT\n-A MR_FORWARD -i br0 -o ccmni+ -m comment --comment \"f3\" -j ACCEPT\n",
		`-A MR_FORWARD -i eth1 -m conntrack --ctstate NEW -m conntrack ! --ctstate DNAT -m comment --comment "f4" -j DROP`,
		`-A MR_FORWARD ! -d 192.0.2.10 -p tcp ! --dport 25 -m comment --comment "f5" -j REJECT --reject-with tcp-reset`,
		`-A MR_INPUT -p udp --dport 7000 -m comment --comment "f6" -j SET --add-set mr_knock_v4 src --exist --timeout 60`,
		"-A MR_FORWARD -m comment --comment \"policy drop\" -j DROP\nCOMMIT\n*nat\n:MR_DSTNAT - [0:0]\n:MR_SRCNAT - [0:0]\n",
		`-A MR_DSTNAT -i eth1 -p tcp --dport 8080 -m comment --comment "n1" -j DNAT --to-destination 192.168.1.5:80`,
		"-A MR_SRCNAT -o eth1 -m comment --comment \"n0\" -j MASQUERADE\n-A MR_SRCNAT -o ccmni+ -m comment --comment \"n0\" -j MASQUERADE\nCOMMIT\n",
	} {
		if !strings.Contains(v4, want) {
			t.Errorf("iptables.v4 lacks %q", want)
		}
	}
	for _, bad := range []string{"f7", "f8", "f9", "n2", "-p 58", "MR_X_v6"} {
		if strings.Contains(v4, bad) {
			t.Errorf("iptables.v4 has %q", bad)
		}
	}
	for _, want := range []string{
		`-A MR_INPUT -p 58 -m comment --comment "f7" -j ACCEPT`,
		"--match-set mr_office_v6 src -j MR_X_v6_f2",
		`-j DNAT --to-destination [2001:db8::5]:443`,
		`-A MR_FORWARD -m comment --comment "policy drop" -j DROP`,
	} {
		if !strings.Contains(v6, want) {
			t.Errorf("iptables.v6 lacks %q", want)
		}
	}
	for _, bad := range []string{"192.0.2.10", "MASQUERADE", "n1"} {
		if strings.Contains(v6, bad) {
			t.Errorf("iptables.v6 has %q", bad)
		}
	}
	set := b[IpsetFile].Content
	for _, want := range []string{
		"create mr_office_v4 hash:net family inet timeout 0 -exist\nflush mr_office_v4\nadd mr_office_v4 203.0.113.0/24 -exist\n",
		"create mr_office_v6 hash:net family inet6 timeout 0 -exist\nflush mr_office_v6\nadd mr_office_v6 2001:db8::/32 -exist\n",
		"create mr_knock_v4 hash:net family inet timeout 0 -exist",
	} {
		if !strings.Contains(set, want) {
			t.Errorf("ipset file lacks %q:\n%s", want, set)
		}
	}
}

func TestHostedValidation(t *testing.T) {
	config.Hosted = true
	defer func() { config.Hosted = false }()
	bad := map[string]func(c *config.Config){
		"wireguard": func(c *config.Config) {
			c.Interfaces = append(c.Interfaces, config.Interface{Name: "wg0", Type: config.IfWireGuard, WireGuard: &config.WireGuard{PrivateKey: "x"}})
		},
		"ethernet": func(c *config.Config) {
			c.Interfaces[0] = config.Interface{Name: "ether1", Type: config.IfEthernet, MAC: "52:54:00:00:00:01"}
		},
		"dhcp server": func(c *config.Config) {
			c.DHCPServers = []config.DHCPServer{{Interface: "br0", Pools: []string{"192.168.1.10-192.168.1.20"}}}
		},
		"dns":          func(c *config.Config) { c.DNS.Enabled = true },
		"ipsec":        func(c *config.Config) { c.IPsec = &config.IPsec{} },
		"address":      func(c *config.Config) { c.Interfaces[0].Addressing = config.AddrDHCP },
		"wildcard mid": func(c *config.Config) { c.Interfaces[2].Name = "cc+mni" },
		"long list": func(c *config.Config) {
			c.Firewall.AddressLists["a-very-long-address-list-name"] = []string{"192.0.2.1"}
		},
	}
	for name, f := range bad {
		c := hostedConfig()
		f(c)
		if err := config.Validate(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a system interface is fine on a normal router too, and nft takes the wildcard
	config.Hosted = false
	c := loadExample(t, "factory-default.yaml")
	c.Interfaces = append(c.Interfaces, config.Interface{Name: "ccmni+", Type: config.IfSystem})
	c.InterfaceLists["WAN"] = append(c.InterfaceLists["WAN"], "ccmni+")
	if err := config.Validate(c); err != nil {
		t.Fatal(err)
	}
	b, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b[NftablesFile].Content, `"ccmni*"`) {
		t.Error("nft rules lack the wildcard interface")
	}
	for p := range b {
		if strings.Contains(p, "ccmni") {
			t.Errorf("a file was rendered for a system interface: %s", p)
		}
	}
}

func TestHostedPolicyRoutes(t *testing.T) {
	config.Hosted = true
	defer func() { config.Hosted = false }()
	c := hostedConfig()
	c.Firewall = config.Firewall{}
	c.Interfaces = append(c.Interfaces,
		config.Interface{Name: "v2", Type: config.IfV2Ray, V2Ray: &config.V2RayClient{Link: "ss://YWVzLTI1Ni1nY206cGFzcw@203.0.113.9:8388#x"}},
		config.Interface{Name: "v3", Type: config.IfV2Ray, V2Ray: &config.V2RayClient{Link: "ss://YWVzLTI1Ni1nY206cGFzcw@203.0.113.9:8388#x"}},
		config.Interface{Name: "off", Type: config.IfV2Ray, Disabled: true, V2Ray: &config.V2RayClient{Link: "ss://YWVzLTI1Ni1nY206cGFzcw@203.0.113.9:8388#x"}})
	c.PolicyRoutes = []config.PolicyRoute{
		{Interface: "v2", From: config.PolicyFromLAN, ExceptIran: true, DNSViaTunnel: true, BlockIfDown: true},
		{Interface: "v3", From: config.PolicyFromDevices, Devices: []string{"192.168.1.50", "192.168.1.64/28"}},
	}
	if err := config.Validate(c); err != nil {
		t.Fatal(err)
	}
	b, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := b[V2RayConfPath("v2")]; !ok {
		t.Fatalf("no sing-box config: %v", b.Paths())
	}
	if _, ok := b[V2RayConfPath("off")]; ok {
		t.Error("a disabled tunnel was rendered")
	}
	v4 := b[IptablesV4].Content
	for _, want := range []string{
		"*mangle\n:MR_MANGLE_PRE - [0:0]\n:MR_M_PRE - [0:0]\n:MR_M_IN - [0:0]\n:MR_M_FWD - [0:0]\n:MR_M_OUT - [0:0]\n:MR_M_POST - [0:0]\n:MR_X_p0 - [0:0]\n:MR_X_p0_dns - [0:0]\n:MR_X_p1 - [0:0]\n",
		"-A MR_MANGLE_PRE -i br0 -p udp --dport 53 -m mark --mark 0x0/0xfff00000 -j MR_X_p0_dns\n",
		"-A MR_MANGLE_PRE -i br0 -m mark --mark 0x0/0xfff00000 -m conntrack --ctdir ORIGINAL -j MR_X_p0\n",
		"-A MR_X_p0 -i eth1 -j RETURN\n-A MR_X_p0 -i ccmni+ -j RETURN\n-A MR_X_p0 -i v2 -j RETURN\n-A MR_X_p0 -i lo -j RETURN\n-A MR_X_p0 -m set --match-set mrp_private_v4 dst -j RETURN\n-A MR_X_p0 -m set --match-set mrp_iran_v4 dst -j RETURN\n-A MR_X_p0 -m comment --comment \"policy v2\" -j MARK --set-xmark 0x10000000/0xfff00000\n",
		"-A MR_X_p0_dns -m comment --comment \"policy v2\" -j MARK --set-xmark 0x10000000/0xfff00000\n",
		"-A MR_MANGLE_PRE -m set --match-set mrp_dev1_v4 src -m mark --mark 0x0/0xfff00000 -m conntrack --ctdir ORIGINAL -j MR_X_p1\n",
		"-A MR_X_p1 -i v3 -j RETURN\n",
		"-A MR_X_p1 -m comment --comment \"policy v3\" -j MARK --set-xmark 0x10100000/0xfff00000\n",
		"-A MR_FORWARD -o v2 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu\n",
		"-A MR_FORWARD -o v2 -m mark --mark 0x10000000/0xfff00000 -m comment --comment \"policy v2\" -j ACCEPT\n",
		"-A MR_FORWARD -i v2 -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment \"policy v2\" -j ACCEPT\n",
		"-A MR_FORWARD -o v3 -m mark --mark 0x10100000/0xfff00000",
		"-A MR_DSTNAT -p udp --dport 53 -m mark --mark 0x10000000/0xfff00000 -m comment --comment \"dns via v2\" -j DNAT --to-destination 1.1.1.1\n",
		"-A MR_SRCNAT -o v2 -m comment --comment \"policy v2\" -j MASQUERADE\n",
	} {
		if !strings.Contains(v4, want) {
			t.Errorf("iptables.v4 lacks %q", want)
		}
	}
	if strings.Count(v4, "-j MASQUERADE") != 2 || strings.Contains(v4, "MR_X_p1 -m set --match-set mrp_iran_v4") {
		t.Errorf("unexpected policy rules:\n%s", v4)
	}
	if v6 := b[IptablesV6].Content; strings.Contains(v6, "MR_X_p") || !strings.Contains(v6, "*mangle\n:MR_MANGLE_PRE - [0:0]\n:MR_M_PRE - [0:0]\n:MR_M_IN - [0:0]\n:MR_M_FWD - [0:0]\n:MR_M_OUT - [0:0]\n:MR_M_POST - [0:0]\n-A MR_MANGLE_PRE -j MR_M_PRE\nCOMMIT\n") {
		t.Errorf("iptables.v6:\n%s", v6)
	}
	set := b[IpsetFile].Content
	for _, want := range []string{"create mrp_private_v4 ", "add mrp_private_v4 10.0.0.0/8 -exist", "create mrp_iran_v4 ", "add mrp_dev1_v4 192.168.1.64/28 -exist"} {
		if !strings.Contains(set, want) {
			t.Errorf("ipset file lacks %q", want)
		}
	}
	if strings.Count(set, "add mrp_iran_v4 ") < 100 {
		t.Error("the Iran list looks empty")
	}
	pols := HostedPolicies(c)
	if len(pols) != 2 || pols[0] != (HostedPolicy{"v2", 0x10000000, 1000, true}) || pols[1].Table != 1001 || pols[1].BlockIfDown || pols[1].Interface != "v3" {
		t.Fatalf("%+v", pols)
	}
	procs := HostedProcs(c)
	if len(procs) != 2 || procs[0].Name != "v2" || procs[0].Bin != "sing-box" || procs[0].Conf != V2RayConfPath("v2") {
		t.Fatalf("%+v", procs)
	}
}
