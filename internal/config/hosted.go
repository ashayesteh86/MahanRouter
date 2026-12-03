package config

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Hosted mode: Mahan Router runs as an add-on on another firmware (a 5G
// modem's vendor system, for example). That firmware keeps its ports,
// addresses, DHCP, DNS and its own firewall; Mahan Router adds its rules
// next to them with iptables and does not touch the rest.
//
// Hosted is set once at start by the agent (-platform hosted).
var Hosted bool

// IfSystem is an interface that exists already and is managed by the
// host system. Mahan Router only refers to it (firewall rules, interface
// lists). The name may end with "+" to mean every interface that starts
// with it, like ccmni+ for the data interfaces of a cellular modem.
//
// Tunnel clients that run as a program with a TUN interface (Rozaneh,
// V2Ray/sing-box, SSH) work in hosted mode too: the agent starts them
// itself, and policy routes send LAN traffic into them.
const IfSystem = "system"

var sysIfNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,13}\+$`)

func (v *validator) systemIf(p string, ifc *Interface) {
	// A system interface is one the host firmware already brings up; the
	// agent only refers to it (firewall rules) and may set its IPv4
	// addresses so the panel owns the LAN address. Everything else is
	// still the host's.
	if ifc.Addressing == AddrDHCP {
		v.add("%s: a system interface cannot run a DHCP client in hosted mode (the host firmware does that)", p)
	}
	if ifc.MTU != 0 || ifc.MAC != "" || ifc.MatchDevice != "" || len(ifc.Members) > 0 || ifc.Parent != "" || ifc.Shaping != nil {
		v.add("%s: a system interface takes only a name, addresses and a comment", p)
	}
	if strings.HasSuffix(ifc.Name, "+") && len(ifc.Addresses) > 0 {
		v.add("%s: a wildcard system interface (name ends with +) cannot have addresses", p)
	}
}

// hosted refuses what hosted mode does not do yet, with one message per
// section so the panel can show it next to the right page.
func (v *validator) hosted() {
	c := v.c
	for i := range c.Interfaces {
		if t := c.Interfaces[i].Type; t != IfSystem && t != IfRozaneh && !IsSingBoxClient(t) {
			v.add("interfaces[%s]: type %q is not available in hosted mode; only \"system\" interfaces and the rozaneh, v2ray and ssh clients are", c.Interfaces[i].Name, t)
		}
	}
	no := func(set bool, what string) {
		if set {
			v.add("%s: not available in hosted mode (the host system does this)", what)
		}
	}
	// Static routes only inside routing tables (mangle mark-routing); the
	// main table is the host firmware's.
	for i, r := range c.Routes {
		if r.RoutingTable == "" || r.RoutingTable == "main" {
			v.add("routes[%d]: in hosted mode a static route goes in a routing table (routing_table); the main table is the host system's", i)
		}
	}
	no(!reflect.DeepEqual(c.Routing, Routing{}), "routing")
	// DHCP server and DNS forwarder work in hosted mode (dnsmasq run by the
	// agent), on system interfaces that have an address set in the panel.
	no(len(c.NTP.Servers) > 0, "ntp")
	no(c.V2RayServer != nil, "v2ray_server")
	no(c.PPPServer != nil, "ppp_server")
	no(c.IPsec != nil, "ipsec")
	for i, r := range c.Firewall.Mangle {
		if r.PerConnectionClassifier != "" && r.Action != ActMarkConnection {
			v.add("firewall.mangle[%d]: in hosted mode per_connection_classifier works only with mark-connection (then mark-routing by connection_mark); connections are dealt out to the classes in turn, not by a hash", i)
		}
	}
	for _, list := range [][]Rule{c.Firewall.Filter, c.Firewall.NAT} {
		for i, r := range list {
			if r.PerConnectionClassifier != "" {
				v.add("firewall rule %d (%s): per_connection_classifier only in mangle in hosted mode", i, r.Chain)
			}
		}
	}
	for name := range c.Firewall.AddressLists {
		if len(name) > 24 {
			v.add("firewall.address_lists[%s]: at most 24 characters in hosted mode", name)
		}
	}
}

// cellularPrefixes are kernel names of cellular data interfaces; each
// group becomes one wildcard WAN entry.
var cellularPrefixes = []string{"ccmni", "rmnet_data", "rmnet", "wwan", "usb"}

// HostedDefault builds the first config of a hosted install from the
// interfaces that exist: bridges are LAN, cellular data interfaces and
// free Ethernet ports are WAN. It closes SSH (port 22) and the panel's
// port from the WAN side (panelPort 0 = no panel, so only the SSH rule).
// Everything else is left to the host firmware's firewall until the
// operator adds rules.
func HostedDefault(sysClassNet, hostname string, panelPort int) *Config {
	if !hostnameRe.MatchString(hostname) {
		hostname = "mahan-router"
	}
	c := &Config{
		Version:        SchemaVersion,
		System:         System{Hostname: hostname},
		InterfaceLists: map[string][]string{"WAN": {}, "LAN": {}},
	}
	entries, _ := os.ReadDir(sysClassNet)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	hasVLANs := func(n string) bool {
		for _, o := range names {
			if strings.HasPrefix(o, n+".") {
				return true
			}
		}
		return false
	}
	add := func(name, list, comment string) {
		for _, i := range c.Interfaces {
			if i.Name == name {
				return
			}
		}
		c.Interfaces = append(c.Interfaces, Interface{Name: name, Type: IfSystem, Comment: comment})
		c.InterfaceLists[list] = append(c.InterfaceLists[list], name)
	}
next:
	for _, n := range names {
		base := filepath.Join(sysClassNet, n)
		if _, err := os.Stat(filepath.Join(base, "bridge")); err == nil {
			if ifNameRe.MatchString(n) {
				add(n, "LAN", "LAN")
			}
			continue
		}
		for _, p := range cellularPrefixes {
			if strings.HasPrefix(n, p) && len(n) > len(p) && n[len(p)] >= '0' && n[len(p)] <= '9' {
				add(p+"+", "WAN", "cellular data")
				continue next
			}
		}
		if _, err := os.Stat(filepath.Join(base, "device")); err != nil {
			continue // virtual
		}
		if _, err := os.Stat(filepath.Join(base, "wireless")); err == nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(base, "brport")); err == nil {
			continue // a bridge member: part of the LAN
		}
		typ, _ := os.ReadFile(filepath.Join(base, "type"))
		if strings.TrimSpace(string(typ)) != "1" || hasVLANs(n) || !ifNameRe.MatchString(n) {
			continue
		}
		if strings.HasPrefix(n, "eth") || strings.HasPrefix(n, "en") || strings.HasPrefix(n, "wan") {
			add(n, "WAN", "WAN port")
		}
	}
	if len(c.InterfaceLists["WAN"]) > 0 {
		// SSH (dropbear) and the panel are for LAN-side management only.
		c.Firewall.Filter = append(c.Firewall.Filter, Rule{Chain: "input", Action: ActDrop, InInterfaceList: "WAN", Protocol: "tcp",
			DstPort: "22", Comment: "SSH only from the LAN"})
		if panelPort > 0 {
			c.Firewall.Filter = append(c.Firewall.Filter, Rule{Chain: "input", Action: ActDrop, InInterfaceList: "WAN", Protocol: "tcp",
				DstPort: strconv.Itoa(panelPort), Comment: "panel only from the LAN"})
		}
	}
	// LAN devices out to the internet. The host firmware's own NAT is gone
	// once its WAN manager is stopped (Tozed boot teardown); on firmwares
	// that keep theirs, a second masquerade changes nothing.
	if len(c.InterfaceLists["WAN"]) > 0 {
		c.Firewall.NAT = []Rule{{Chain: "srcnat", Action: ActMasquerade, OutInterfaceList: "WAN", Comment: "LAN to the internet"}}
	}
	return c
}
