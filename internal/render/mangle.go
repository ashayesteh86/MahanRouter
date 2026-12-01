package render

import (
	"fmt"
	"hash/fnv"
	"sort"
	"strconv"
	"strings"

	"github.com/ashayesteh86/MahanRouter/internal/config"
)

// The 32-bit packet mark is shared out like this:
//
//	bits  0-11  packet mark (mangle mark-packet), 1..4095
//	bits 12-19  routing mark (mangle mark-routing), routing table 1..255
//	bits 20-31  policy routes (vpn.go)
//
// The connection mark (conntrack) belongs to mangle mark-connection alone.
const (
	PacketMarkMask  = 0x00000fff
	RoutingMarkMask = 0x000ff000
	PolicyMarkMask  = 0xfff00000
)

// RoutingTableID is the kernel table of routing_tables[n-1].
func RoutingTableID(n int) int { return 3000 + n }

// RoutingMarkValue is the packet mark bits of routing table n.
func RoutingMarkValue(n int) int { return n << 12 }

// marks maps mark names to numbers for one render.
type marks struct {
	packet map[string]int
	conn   map[string]uint32
	tables map[string]int
}

func newMarks(c *config.Config) (*marks, error) {
	m := &marks{packet: map[string]int{}, conn: map[string]uint32{}, tables: c.TableNames()}
	names := c.Firewall.PacketMarks()
	sort.Strings(names)
	for i, n := range names {
		m.packet[n] = i + 1
	}
	// Connection marks outlive a render in conntrack, so their numbers
	// come from the name and do not move when other marks are added.
	byVal := map[uint32]string{}
	for _, list := range [][]config.Rule{c.Firewall.Filter, c.Firewall.NAT, c.Firewall.Mangle} {
		for _, r := range list {
			for _, n := range []string{r.ConnectionMark, r.NewConnectionMark} {
				n = strings.TrimPrefix(n, "!")
				if n == "" || n == config.NoMark {
					continue
				}
				v := connMark(n)
				if o, ok := byVal[v]; ok && o != n {
					return nil, fmt.Errorf("connection marks %q and %q get the same number; rename one", o, n)
				}
				byVal[v] = n
				m.conn[n] = v
			}
		}
	}
	return m, nil
}

func connMark(name string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(name))
	v := h.Sum32()
	if v == 0 {
		v = 1
	}
	return v
}

// matches renders the mark / DSCP / flags / PCC matchers of a rule.
func (m *marks) matches(r config.Rule, fam string) []string {
	var out []string
	markMatch := func(val, expr string, mask int, num func(string) int) {
		if val == "" {
			return
		}
		n, ng := neg(val)
		v := 0
		if n != config.NoMark {
			v = num(n)
		}
		eq := "=="
		if ng {
			eq = "!="
		}
		out = append(out, fmt.Sprintf("%s & 0x%x %s 0x%x", expr, mask, eq, v))
	}
	markMatch(r.PacketMark, "meta mark", PacketMarkMask, func(n string) int { return m.packet[n] })
	markMatch(r.RoutingMark, "meta mark", RoutingMarkMask, func(n string) int { return RoutingMarkValue(m.tables[n]) })
	if r.ConnectionMark != "" {
		n, ng := neg(r.ConnectionMark)
		var v uint32
		if n != config.NoMark {
			v = m.conn[n]
		}
		out = append(out, fmt.Sprintf("ct mark %s0x%x", op(ng), v))
	}
	if r.DSCP != "" {
		n, ng := neg(r.DSCP)
		out = append(out, fmt.Sprintf("%s dscp %s%s", fam, op(ng), n))
	}
	if r.TCPFlags != "" {
		var all, set []string
		for _, f := range strings.Split(r.TCPFlags, ",") {
			f = strings.TrimSpace(f)
			n, ng := neg(f)
			all = append(all, n)
			if !ng {
				set = append(set, n)
			}
		}
		want := "0x0"
		if len(set) > 0 {
			want = strings.Join(set, " | ")
		}
		out = append(out, fmt.Sprintf("tcp flags & (%s) == %s", strings.Join(all, " | "), want))
	}
	if r.PacketSize != "" {
		out = append(out, "meta length "+r.PacketSize)
	}
	for _, a := range []struct{ dir, val string }{{"saddr", r.SrcAddressType}, {"daddr", r.DstAddressType}} {
		if a.val != "" {
			n, ng := neg(a.val)
			out = append(out, fmt.Sprintf("fib %s type %s%s", a.dir, op(ng), n))
		}
	}
	if r.PerConnectionClassifier != "" {
		mode, every, rem, _ := config.PCC(r.PerConnectionClassifier)
		var keys []string
		src, dst := fam+" saddr", fam+" daddr"
		switch mode {
		case "src-address":
			keys = []string{src}
		case "dst-address":
			keys = []string{dst}
		case "both-addresses":
			keys = []string{src, dst}
		case "src-port":
			keys = []string{"th sport"}
		case "dst-port":
			keys = []string{"th dport"}
		case "both-ports":
			keys = []string{"th sport", "th dport"}
		case "src-address-and-port":
			keys = []string{src, "th sport"}
		case "dst-address-and-port":
			keys = []string{dst, "th dport"}
		case "both-addresses-and-ports":
			keys = []string{src, dst, "th sport", "th dport"}
		}
		// jhash of the original direction: replies must land in the same
		// class, so the rule is meant for new connections + mark-connection.
		out = append(out, fmt.Sprintf("jhash %s mod %d seed 0x4d52 == %d", strings.Join(keys, " . "), every, rem))
	}
	return out
}

// action renders a mangle action; ok is false for other actions.
func (m *marks) action(r config.Rule, fam string) (string, bool) {
	var s string
	switch r.Action {
	case config.ActMarkConnection:
		s = fmt.Sprintf("ct mark set 0x%x", m.conn[r.NewConnectionMark])
	case config.ActMarkPacket:
		s = fmt.Sprintf("meta mark set meta mark & 0x%x | 0x%x", ^uint32(PacketMarkMask), m.packet[r.NewPacketMark])
	case config.ActMarkRouting:
		s = fmt.Sprintf("meta mark set meta mark & 0x%x | 0x%x", ^uint32(RoutingMarkMask), RoutingMarkValue(m.tables[r.NewRoutingMark]))
	case config.ActChangeDSCP:
		s = fmt.Sprintf("%s dscp set %d", fam, *r.NewDSCP)
	case config.ActChangeTTL:
		if fam == "ip6" {
			s = fmt.Sprintf("ip6 hoplimit set %d", r.NewTTL)
		} else {
			s = fmt.Sprintf("ip ttl set %d", r.NewTTL)
		}
	case config.ActChangeMSS:
		if r.NewMSS == "clamp-to-pmtu" {
			s = "tcp option maxseg size set rt mtu"
		} else {
			s = "tcp option maxseg size set " + r.NewMSS
		}
	default:
		return "", false
	}
	if r.Passthrough != nil && !*r.Passthrough {
		s += " accept"
	}
	return s, true
}

// needsFamily: these matchers and actions exist per IP family, so a rule
// without an address becomes one nft rule for IPv4 and one for IPv6.
func needsFamily(r config.Rule) bool {
	return r.DSCP != "" || r.PerConnectionClassifier != "" || r.Action == config.ActChangeDSCP || r.Action == config.ActChangeTTL
}

// mangleChains renders the user's mangle rules. They run just before the
// policy route chains (priority mangle - 1), so an explicit routing mark
// wins over a policy route.
func mangleChains(c *config.Config, m *marks, w *strings.Builder) error {
	if len(c.Firewall.Mangle) == 0 {
		return nil
	}
	hooks := map[string]string{
		"prerouting":  "filter hook prerouting",
		"input":       "filter hook input",
		"forward":     "filter hook forward",
		"output":      "route hook output", // re-route when the mark changes
		"postrouting": "filter hook postrouting",
	}
	for _, ch := range config.MangleChains {
		var lines []string
		for i, r := range c.Firewall.Mangle {
			if r.Chain != ch || r.Disabled {
				continue
			}
			l, err := nftRule(c, m, r, RuleTag("m", i))
			if err != nil {
				return fmt.Errorf("firewall mangle rule %d: %w", i, err)
			}
			lines = append(lines, l...)
		}
		if len(lines) == 0 {
			continue
		}
		fmt.Fprintf(w, "\tchain mangle_%s {\n\t\ttype %s priority mangle - 1; policy accept;\n", ch, hooks[ch])
		for _, l := range lines {
			fmt.Fprintf(w, "\t\t%s\n", l)
		}
		w.WriteString("\t}\n\n")
	}
	return nil
}

// routingTableRules adds the ip rules of the routing tables to the
// loopback .network: a packet with a routing mark first tries the main
// table without its default route (LAN and other specific routes win),
// then its own table, then falls through to main.
func routingTableRules(c *config.Config, w *ini) bool {
	any := false
	for i := range c.RoutingTables {
		n := i + 1
		mark := fmt.Sprintf("0x%x/0x%x", RoutingMarkValue(n), RoutingMarkMask)
		any = true
		w.section("RoutingPolicyRule")
		w.kv("FirewallMark", mark)
		w.kv("Table", "main")
		w.kv("SuppressPrefixLength", 0)
		w.kv("Priority", 9000+2*n)
		w.section("RoutingPolicyRule")
		w.kv("FirewallMark", mark)
		w.kv("Table", RoutingTableID(n))
		w.kv("Priority", 9001+2*n)
	}
	return any
}

// routeTable returns the kernel table of a static route ("" = main).
func routeTable(c *config.Config, r config.StaticRoute) string {
	if r.RoutingTable == "" || r.RoutingTable == "main" {
		return ""
	}
	return strconv.Itoa(RoutingTableID(c.TableNames()[r.RoutingTable]))
}
