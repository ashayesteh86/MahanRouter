package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const base = `
version: 1
system: { hostname: r1 }
interfaces:
  - { name: ether1, type: ethernet, mac: "52:54:00:00:00:01", addressing: dhcp }
  - { name: ether2, type: ethernet, mac: "52:54:00:00:00:02", addressing: static, addresses: [192.168.1.1/24] }
interface_lists: { WAN: [ether1], LAN: [ether2] }
`

func problems(t *testing.T, doc string) string {
	t.Helper()
	c, err := Parse([]byte(doc))
	if err != nil {
		return err.Error()
	}
	if err := Validate(c); err != nil {
		return err.Error()
	}
	return ""
}

func TestValidBase(t *testing.T) {
	if p := problems(t, base); p != "" {
		t.Fatal(p)
	}
}

func TestValidationErrors(t *testing.T) {
	cases := []struct{ name, extra, want string }{
		{"unknown key", "\nfirewal: {}\n", "field firewal not found"},
		{"bad vlan", "  - { name: v1, type: vlan, parent: ether2, vlan_id: 5000 }\n", "vlan_id must be 1-4094"},
		{"missing parent", "  - { name: v1, type: vlan, parent: nope, vlan_id: 5 }\n", `parent "nope" does not exist`},
		{"long name", "  - { name: averyveryverylongname, type: loopback }\n", "must be 1-15 chars"},
		{"dup mac", "  - { name: ether3, type: ethernet, mac: \"52:54:00:00:00:01\" }\n", "mac already used"},
		{"member with ip", "  - { name: br0, type: bridge, members: [ether2] }\n", "must not have its own IP"},
		{"bad wg key", "  - { name: wg0, type: wireguard, wireguard: { private_key: abc } }\n", "not a base64 32-byte key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc := base
			if strings.HasPrefix(c.extra, "  -") {
				doc = strings.Replace(base, "interface_lists:", c.extra+"interface_lists:", 1)
			} else {
				doc += c.extra
			}
			if p := problems(t, doc); !strings.Contains(p, c.want) {
				t.Errorf("want %q in:\n%s", c.want, p)
			}
		})
	}
}

func TestFirewallValidation(t *testing.T) {
	cases := []struct{ rule, want string }{
		{`{ chain: input, action: masquerade }`, "not allowed in filter"},
		{`{ chain: input, action: drop, dst_port: "22" }`, "ports need protocol"},
		{`{ chain: input, action: drop, src_address_list: nope }`, "neither declared nor filled"},
		{`{ chain: input, action: drop, in_interface_list: NOPE }`, `interface list "NOPE" does not exist`},
		{`{ chain: input, action: drop, connection_state: weird }`, "unknown connection_state"},
		{`{ chain: input, action: drop, src_address: 10.0.0.1, dst_address: "::1" }`, "different IP families"},
		{`{ chain: input, action: drop, protocol: tcp, dst_port: "80-" }`, "must look like"},
	}
	for _, c := range cases {
		doc := base + "firewall:\n  filter:\n    - " + c.rule + "\n"
		if p := problems(t, doc); !strings.Contains(p, c.want) {
			t.Errorf("%s: want %q in:\n%s", c.rule, c.want, p)
		}
	}
	nat := base + "firewall:\n  nat:\n    - { chain: dstnat, action: dst-nat, protocol: tcp, dst_port: \"80\" }\n"
	if p := problems(t, nat); !strings.Contains(p, "needs to_address") {
		t.Errorf("dst-nat without to_address: %s", p)
	}
}

func TestDHCPValidation(t *testing.T) {
	doc := base + "dhcp_servers:\n  - { interface: ether2, pools: [192.168.2.10-192.168.2.20] }\n"
	if p := problems(t, doc); !strings.Contains(p, "outside 192.168.1.0/24") {
		t.Errorf("pool outside subnet: %s", p)
	}
	doc = base + "dhcp_servers:\n  - { interface: ether1, pools: [192.168.1.10-192.168.1.20] }\n"
	if p := problems(t, doc); !strings.Contains(p, "no static IPv4") {
		t.Errorf("dhcp on dhcp-client iface: %s", p)
	}
}

func TestRouteNeedsReachableGateway(t *testing.T) {
	doc := base + "routes:\n  - { dst: 10.0.0.0/8, gateway: 172.16.0.1 }\n"
	if p := problems(t, doc); !strings.Contains(p, "not inside any static interface subnet") {
		t.Errorf("got %s", p)
	}
	doc = base + "routes:\n  - { dst: 10.0.0.0/8, gateway: 192.168.1.254 }\n"
	if p := problems(t, doc); p != "" {
		t.Error(p)
	}
}

func TestFactoryDefaultValid(t *testing.T) {
	for _, n := range []int{0, 1, 5} {
		var nics []NIC
		for i := 0; i < n; i++ {
			nics = append(nics, NIC{Device: "eth", MAC: "52:54:00:00:01:0" + string(rune('0'+i))})
		}
		data, err := Marshal(FactoryDefault(nics))
		if err != nil {
			t.Fatal(err)
		}
		if p := problems(t, string(data)); p != "" {
			t.Errorf("%d NICs: %s", n, p)
		}
	}
}

func TestHostedSystemAddresses(t *testing.T) {
	Hosted = true
	t.Cleanup(func() { Hosted = false })

	// Static IPv4 address on a system interface is allowed.
	doc := `
version: 1
system: { hostname: r1 }
interfaces:
  - { name: br0, type: system, addressing: static, addresses: [192.168.70.1/24] }
interface_lists: { LAN: [br0] }
`
	if p := problems(t, doc); p != "" {
		t.Fatalf("static IPv4 should be allowed on a system interface: %s", p)
	}

	// DHCP on a system interface is still refused.
	doc = `
version: 1
system: { hostname: r1 }
interfaces:
  - { name: br0, type: system, addressing: dhcp }
interface_lists: { LAN: [br0] }
`
	if p := problems(t, doc); !strings.Contains(p, "DHCP client") {
		t.Fatalf("DHCP on a system interface should be refused: %s", p)
	}

	// A wildcard system interface cannot carry addresses.
	doc = `
version: 1
system: { hostname: r1 }
interfaces:
  - { name: "ccmni+", type: system, addressing: static, addresses: [10.0.0.1/24] }
interface_lists: { WAN: ["ccmni+"] }
`
	if p := problems(t, doc); !strings.Contains(p, "wildcard system") {
		t.Fatalf("wildcard system with addresses should be refused: %s", p)
	}

	// Members, MTU, MAC etc. are still refused.
	doc = `
version: 1
system: { hostname: r1 }
interfaces:
  - { name: br0, type: system, mtu: 1500 }
interface_lists: { LAN: [br0] }
`
	if p := problems(t, doc); !strings.Contains(p, "only a name, addresses and a comment") {
		t.Fatalf("mtu on a system interface should be refused: %s", p)
	}
}
func TestWiFiValidation(t *testing.T) {
	doc := `
version: 1
system: { hostname: r1 }
interfaces:
  - { name: br0, type: system, addressing: static, addresses: [192.168.70.1/24] }
interface_lists: { LAN: [br0] }
wifi:
  radios:
    - { band: 2g, ssid: Mahan, password: "12345678" }
    - { band: 5g, ssid: Mahan-5G, password: "12345678", security: wpa2-wpa3, channel: 149 }
`
	if p := problems(t, doc); !strings.Contains(p, "only available in hosted mode") {
		t.Fatalf("not hosted: %s", p)
	}
	Hosted = true
	t.Cleanup(func() { Hosted = false })
	if p := problems(t, doc); p != "" {
		t.Fatalf("valid wifi refused: %s", p)
	}
	c, _ := Parse([]byte(doc))
	if c.WiFiBridge() != "br0" {
		t.Fatalf("bridge %q", c.WiFiBridge())
	}
	for _, tc := range []struct{ radio, want string }{
		{`{ band: 2g, ssid: M, password: short }`, "password must be 8-63"},
		{`{ band: 2g, ssid: M, security: open, password: "12345678" }`, "open network takes no password"},
		{`{ band: 2g, ssid: M, password: "12345678", channel: 36 }`, "1-13"},
		{`{ band: 5g, ssid: M, password: "12345678", channel: 7 }`, "not a 5 GHz channel"},
		{`{ band: 6g, ssid: M, password: "12345678" }`, "band must be 2g or 5g"},
		{`{ band: 2g, ssid: "", password: "12345678" }`, "ssid must be 1-32"},
		{`{ band: 2g, ssid: M, password: "12345678", security: wep }`, "security"},
	} {
		d := strings.Replace(doc, `- { band: 2g, ssid: Mahan, password: "12345678" }`, "- "+tc.radio, 1)
		if p := problems(t, d); !strings.Contains(p, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.radio, p, tc.want)
		}
	}
}

func TestCellularValidation(t *testing.T) {
	doc := `
version: 1
system: { hostname: r1 }
interfaces:
  - { name: br0, type: system }
interface_lists: { LAN: [br0] }
cellular: { network_mode: 5g-4g, apn: mtnirancell, auth: pap, username: u, password: p, pin: "1234" }
`
	if p := problems(t, doc); !strings.Contains(p, "only available in hosted mode") {
		t.Fatalf("not hosted: %s", p)
	}
	Hosted = true
	t.Cleanup(func() { Hosted = false })
	if p := problems(t, doc); p != "" {
		t.Fatalf("valid refused: %s", p)
	}
	for _, tc := range []struct{ c, want string }{
		{`{ network_mode: 6g }`, "network_mode"},
		{`{ apn: "bad apn" }`, "not a valid APN"},
		{`{ username: u }`, "need a manual apn"},
		{`{ apn: x, auth: ntlm }`, "cellular.auth"},
		{`{ apn: x, ip_type: v5 }`, "ip_type"},
		{`{ pin: "12a4" }`, "4-8 digits"},
	} {
		d := strings.Replace(doc, `{ network_mode: 5g-4g, apn: mtnirancell, auth: pap, username: u, password: p, pin: "1234" }`, tc.c, 1)
		if p := problems(t, d); !strings.Contains(p, tc.want) {
			t.Errorf("%s: got %q want %q", tc.c, p, tc.want)
		}
	}
}

func TestHostedDefaultNAT(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"br0/bridge", "ccmni0/device"} {
		os.MkdirAll(filepath.Join(dir, n), 0o755)
	}
	c := HostedDefault(dir, "m", 8443)
	if len(c.Firewall.NAT) != 1 || c.Firewall.NAT[0].Action != ActMasquerade || c.Firewall.NAT[0].OutInterfaceList != "WAN" {
		t.Fatalf("NAT: %+v", c.Firewall.NAT)
	}
	Hosted = true
	t.Cleanup(func() { Hosted = false })
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
}

func TestHostedPCCOnlyMarkConnection(t *testing.T) {
	Hosted = true
	t.Cleanup(func() { Hosted = false })
	doc := `
version: 1
system: { hostname: r1 }
interfaces:
  - { name: br0, type: system }
interface_lists: { LAN: [br0] }
routing_tables: [{ name: t1 }]
firewall:
  mangle:
    - { chain: prerouting, per_connection_classifier: "both-addresses:2/0", action: mark-routing, new_routing_mark: t1 }
`
	if p := problems(t, doc); !strings.Contains(p, "works only with mark-connection") {
		t.Fatalf("got %q", p)
	}
}
