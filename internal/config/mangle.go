package config

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// RoutingTable is a named routing table, like RouterOS /routing table.
// Static routes go in it with routing_table, and mangle mark-routing
// rules send packets to it. A packet that finds no route in the table
// falls back to the main table.
type RoutingTable struct {
	Name    string `yaml:"name" json:"name"`
	Comment string `yaml:"comment,omitempty" json:"comment,omitempty"`
}

// MaxRoutingTables and MaxPacketMarks are what fits in the packet mark
// bits the router sets aside for them.
const (
	MaxRoutingTables = 255
	MaxPacketMarks   = 4095
)

// NoMark matches packets or connections without a mark.
const NoMark = "no-mark"

var (
	markNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,32}$`)
	pccRe      = regexp.MustCompile(`^(src-address|dst-address|both-addresses|src-port|dst-port|both-ports|src-address-and-port|dst-address-and-port|both-addresses-and-ports):([0-9]+)/([0-9]+)$`)
	sizeRe     = regexp.MustCompile(`^[0-9]+(-[0-9]+)?$`)
)

// TCPFlagNames are the flags tcp_flags accepts.
var TCPFlagNames = map[string]bool{"fin": true, "syn": true, "rst": true, "psh": true, "ack": true, "urg": true, "ece": true, "cwr": true}

// AddressTypes are the values src/dst_address_type accept.
var AddressTypes = map[string]bool{"local": true, "unicast": true, "broadcast": true, "multicast": true}

// MangleChains lists the mangle chains in packet order.
var MangleChains = []string{"prerouting", "input", "forward", "output", "postrouting"}

// TableNames returns the routing table names in order.
func (c *Config) TableNames() map[string]int {
	out := map[string]int{}
	for i, t := range c.RoutingTables {
		out[t.Name] = i + 1
	}
	return out
}

// PacketMarks returns every packet mark name used in the firewall.
func (f Firewall) PacketMarks() []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimPrefix(s, "!")
		if s != "" && s != NoMark && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, list := range [][]Rule{f.Filter, f.NAT, f.Mangle} {
		for _, r := range list {
			add(r.PacketMark)
			add(r.NewPacketMark)
		}
	}
	return out
}

// PCC splits a per_connection_classifier into its parts.
func PCC(s string) (mode string, every, rem int, ok bool) {
	m := pccRe.FindStringSubmatch(s)
	if m == nil {
		return "", 0, 0, false
	}
	every, _ = strconv.Atoi(m[2])
	rem, _ = strconv.Atoi(m[3])
	return m[1], every, rem, true
}

func (v *validator) routingTables() {
	seen := map[string]bool{}
	if len(v.c.RoutingTables) > MaxRoutingTables {
		v.add("routing_tables: at most %d tables", MaxRoutingTables)
	}
	for i, t := range v.c.RoutingTables {
		p := fmt.Sprintf("routing_tables[%d]", i)
		switch {
		case !markNameRe.MatchString(t.Name):
			v.add("%s: name %q must be 1-32 letters, digits, _ . -", p, t.Name)
		case t.Name == "main" || t.Name == NoMark:
			v.add("%s: %q is reserved", p, t.Name)
		case seen[t.Name]:
			v.add("%s: second table named %q", p, t.Name)
		}
		seen[t.Name] = true
	}
}

// mangle checks the mangle rules.
func (v *validator) mangle(names map[string]*Interface) {
	acts := map[string]bool{ActAccept: true, ActDrop: true, ActReturn: true, ActAddSrcList: true, ActAddDstList: true,
		ActMarkConnection: true, ActMarkPacket: true, ActMarkRouting: true, ActChangeDSCP: true, ActChangeTTL: true, ActChangeMSS: true}
	chains := map[string]bool{}
	for _, c := range MangleChains {
		chains[c] = true
	}
	tables := v.c.TableNames()
	for i, r := range v.c.Firewall.Mangle {
		p := fmt.Sprintf("firewall.mangle[%d]", i)
		if !chains[r.Chain] {
			v.add("%s: chain must be one of %s", p, strings.Join(MangleChains, ", "))
		}
		if !acts[r.Action] {
			v.add("%s: action %q not allowed in mangle", p, r.Action)
		}
		if r.ToAddress != "" || r.ToPort != "" {
			v.add("%s: to_address/to_port only apply to NAT rules", p)
		}
		if (r.Chain == "prerouting" || r.Chain == "input") && (r.OutInterface != "" || r.OutInterfaceList != "") {
			v.add("%s: %s cannot match out_interface", p, r.Chain)
		}
		if (r.Chain == "output" || r.Chain == "postrouting") && (r.InInterface != "" || r.InInterfaceList != "") {
			v.add("%s: %s cannot match in_interface", p, r.Chain)
		}
		name := func(field, val string) {
			if val == "" {
				v.add("%s: %s needs %s", p, r.Action, field)
			} else if !markNameRe.MatchString(val) || val == NoMark {
				v.add("%s: %s %q must be 1-32 letters, digits, _ . -", p, field, val)
			}
		}
		switch r.Action {
		case ActMarkConnection:
			name("new_connection_mark", r.NewConnectionMark)
		case ActMarkPacket:
			name("new_packet_mark", r.NewPacketMark)
		case ActMarkRouting:
			name("new_routing_mark", r.NewRoutingMark)
			if _, ok := tables[r.NewRoutingMark]; r.NewRoutingMark != "" && !ok {
				v.add("%s: routing table %q does not exist (add it under routing_tables)", p, r.NewRoutingMark)
			}
			if r.Chain != "prerouting" && r.Chain != "output" {
				v.add("%s: mark-routing works only in prerouting and output (routing is decided there)", p)
			}
		case ActChangeDSCP:
			if r.NewDSCP == nil || *r.NewDSCP < 0 || *r.NewDSCP > 63 {
				v.add("%s: change-dscp needs new_dscp 0-63", p)
			}
		case ActChangeTTL:
			if r.NewTTL < 1 || r.NewTTL > 255 {
				v.add("%s: change-ttl needs new_ttl 1-255", p)
			}
		case ActChangeMSS:
			if r.Protocol != "tcp" {
				v.add("%s: change-mss needs protocol tcp", p)
			}
			if r.NewMSS != "clamp-to-pmtu" {
				if n, err := strconv.Atoi(r.NewMSS); err != nil || n < 536 || n > 65495 {
					v.add("%s: new_mss must be 536-65495 or clamp-to-pmtu", p)
				}
			}
			if r.NewMSS == "clamp-to-pmtu" && r.Chain != "forward" && r.Chain != "postrouting" && r.Chain != "output" {
				v.add("%s: clamp-to-pmtu works in forward, output and postrouting (after routing)", p)
			}
		}
		if r.Passthrough != nil && !isMangleAction(r.Action) {
			v.add("%s: passthrough only applies to mark-* and change-* actions", p)
		}
		v.rule(p, r, names)
	}
	if n := len(v.c.Firewall.PacketMarks()); n > MaxPacketMarks {
		v.add("firewall: %d packet marks; at most %d", n, MaxPacketMarks)
	}
}

func isMangleAction(a string) bool {
	return strings.HasPrefix(a, "mark-") || strings.HasPrefix(a, "change-")
}

// ruleExtras checks the matchers shared by filter, NAT and mangle rules.
func (v *validator) ruleExtras(p string, r Rule) {
	if isMangleAction(r.Action) && !strings.HasPrefix(p, "firewall.mangle") {
		v.add("%s: %s belongs in mangle", p, r.Action)
	}
	markMatch := func(field, val string) {
		if val == "" {
			return
		}
		n := strings.TrimPrefix(val, "!")
		if !markNameRe.MatchString(n) {
			v.add("%s: %s %q must be a mark name, no-mark or !name", p, field, val)
		}
	}
	markMatch("connection_mark", r.ConnectionMark)
	markMatch("packet_mark", r.PacketMark)
	markMatch("routing_mark", r.RoutingMark)
	if r.RoutingMark != "" {
		n := strings.TrimPrefix(r.RoutingMark, "!")
		if _, ok := v.c.TableNames()[n]; !ok && n != NoMark {
			v.add("%s: routing table %q does not exist", p, n)
		}
	}
	if r.DSCP != "" {
		if n, err := strconv.Atoi(strings.TrimPrefix(r.DSCP, "!")); err != nil || n < 0 || n > 63 {
			v.add("%s: dscp must be 0-63", p)
		}
	}
	if r.TCPFlags != "" {
		if r.Protocol != "tcp" {
			v.add("%s: tcp_flags needs protocol tcp", p)
		}
		for _, f := range strings.Split(r.TCPFlags, ",") {
			if !TCPFlagNames[strings.TrimPrefix(strings.TrimSpace(f), "!")] {
				v.add("%s: unknown tcp flag %q", p, f)
			}
		}
	}
	if r.PacketSize != "" {
		a, b, rng := strings.Cut(r.PacketSize, "-")
		x, _ := strconv.Atoi(a)
		y, _ := strconv.Atoi(b)
		if !sizeRe.MatchString(r.PacketSize) || x > 65535 || (rng && (y > 65535 || y < x)) {
			v.add("%s: packet_size must be like 1400 or 0-500", p)
		}
	}
	for field, val := range map[string]string{"src_address_type": r.SrcAddressType, "dst_address_type": r.DstAddressType} {
		if val != "" && !AddressTypes[strings.TrimPrefix(val, "!")] {
			v.add("%s: %s must be local, unicast, broadcast or multicast", p, field)
		}
	}
	if r.PerConnectionClassifier != "" {
		mode, every, rem, ok := PCC(r.PerConnectionClassifier)
		switch {
		case !ok:
			v.add("%s: per_connection_classifier must look like both-addresses:2/0", p)
		case every < 1 || every > 1024 || rem >= every:
			v.add("%s: per_connection_classifier: need 1 <= every <= 1024 and remainder < every", p)
		case strings.Contains(mode, "port") && r.Protocol != "tcp" && r.Protocol != "udp":
			v.add("%s: a per_connection_classifier with ports needs protocol tcp or udp", p)
		}
	}
}

// hostedRule rejects the matchers the hosted (iptables) renderer lacks.
func (v *validator) hostedRule(p string, r Rule) {
	for field, val := range map[string]string{"connection_mark": r.ConnectionMark, "packet_mark": r.PacketMark, "routing_mark": r.RoutingMark,
		"dscp": r.DSCP, "tcp_flags": r.TCPFlags, "packet_size": r.PacketSize, "src_address_type": r.SrcAddressType,
		"dst_address_type": r.DstAddressType, "per_connection_classifier": r.PerConnectionClassifier} {
		if val != "" {
			v.add("%s: %s is not available in hosted mode", p, field)
		}
	}
}
