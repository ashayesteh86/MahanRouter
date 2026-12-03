package render

import (
	"fmt"
	"strings"
	"time"

	"github.com/ashayesteh86/MahanRouter/internal/config"
)

// Hosted mode firewall: iptables rules in chains of our own, next to the
// host firmware's chains (which are never changed).
//
//	INPUT       -> MR_INPUT      PREROUTING  (nat) -> MR_DSTNAT
//	FORWARD     -> MR_FORWARD    POSTROUTING (nat) -> MR_SRCNAT
//	OUTPUT      -> MR_OUTPUT
//
// The jump from each built-in chain is put first, so these rules are seen
// before the firmware's. "accept" ends the packet's way through the
// table; a packet no rule decides goes on to the firmware's own rules
// (policy accept) or is dropped (policy drop).
const (
	HostedDir     = "/etc/mahan-router/hosted"
	IptablesV4    = HostedDir + "/iptables.v4"
	IptablesV6    = HostedDir + "/iptables.v6"
	IpsetFile     = HostedDir + "/ipset.rules"
	HostedPrefix  = "MR_"
	hostedHelpers = "MR_X_"
)

// HostedJump is one jump from a built-in chain into ours.
type HostedJump struct{ Table, From, To string }

// HostedJumps lists the jumps hosted mode keeps in place.
var HostedJumps = []HostedJump{
	{"mangle", "PREROUTING", "MR_MANGLE_PRE"},
	{"mangle", "INPUT", "MR_M_IN"},
	{"mangle", "FORWARD", "MR_M_FWD"},
	{"mangle", "OUTPUT", "MR_M_OUT"},
	{"mangle", "POSTROUTING", "MR_M_POST"},
	{"filter", "INPUT", "MR_INPUT"},
	{"filter", "FORWARD", "MR_FORWARD"},
	{"filter", "OUTPUT", "MR_OUTPUT"},
	{"nat", "PREROUTING", "MR_DSTNAT"},
	{"nat", "POSTROUTING", "MR_SRCNAT"},
}

var hostedChain = map[string]string{
	"input": "MR_INPUT", "forward": "MR_FORWARD", "output": "MR_OUTPUT",
	"dstnat": "MR_DSTNAT", "srcnat": "MR_SRCNAT",
}

// hostedMangleChain holds the user's mangle rules per hook. Prerouting
// is called from MR_MANGLE_PRE before the policy routes.
var hostedMangleChain = map[string]string{
	"prerouting": "MR_M_PRE", "input": "MR_M_IN", "forward": "MR_M_FWD",
	"output": "MR_M_OUT", "postrouting": "MR_M_POST",
}

// IpsetName is the ipset of an address list for one family ("v4"/"v6").
func IpsetName(list, suffix string) string { return "mr_" + setName(list) + "_" + suffix }

// RenderHosted is Render for hosted mode: only the firewall.
func RenderHosted(c *config.Config) (Bundle, error) {
	v4, err := Iptables(c, "ip")
	if err != nil {
		return nil, err
	}
	v6, err := Iptables(c, "ip6")
	if err != nil {
		return nil, err
	}
	b := Bundle{}
	b.add(IpsetFile, CompFirewall, 0o600, Ipset(c))
	b.add(IptablesV4, CompFirewall, 0o600, v4)
	b.add(IptablesV6, CompFirewall, 0o600, v6)
	// Tunnel clients: the same files as on a normal install; the agent
	// runs the programs itself instead of systemd.
	if err := renderRozaneh(c, b); err != nil {
		return nil, err
	}
	if err := renderV2Ray(c, b); err != nil {
		return nil, err
	}
	// DHCP server and DNS forwarder: one dnsmasq the agent runs.
	if conf, ok := Dnsmasq(c); ok {
		b.add(HostedDnsmasqConf, CompDHCP, 0o644, conf)
	}
	return b, nil
}

// Ipset renders the address lists for `ipset restore`. Every set takes
// timeouts, so a list can change between static and filled-by-rules
// without being made again.
func Ipset(c *config.Config) string {
	fw := c.Firewall
	lists := map[string]bool{}
	for n := range fw.AddressLists {
		lists[n] = true
	}
	for n := range fw.DynamicLists() {
		lists[n] = true
	}
	var w strings.Builder
	fmt.Fprintf(&w, "# %s\n", Header)
	for _, name := range sortedKeys(lists) {
		for _, fam := range []struct{ suffix, family string }{{"v4", "inet"}, {"v6", "inet6"}} {
			set := IpsetName(name, fam.suffix)
			fmt.Fprintf(&w, "create %s hash:net family %s timeout 0 -exist\nflush %s\n", set, fam.family, set)
			for _, e := range fw.AddressLists[name] {
				if strings.Contains(e, ":") == (fam.suffix == "v6") {
					fmt.Fprintf(&w, "add %s %s -exist\n", set, e)
				}
			}
		}
	}
	// Policy routing sets (IPv4, like the policy routes themselves).
	pset := func(name string, elems []string) {
		fmt.Fprintf(&w, "create %s hash:net family inet timeout 0 -exist\nflush %s\n", name, name)
		for _, e := range elems {
			fmt.Fprintf(&w, "add %s %s -exist\n", name, e)
		}
	}
	pols := activePolicies(c)
	if len(pols) > 0 {
		pset(policySetPrivate, privateV4)
	}
	iran := false
	for i := range c.PolicyRoutes {
		if r, ok := pols[i]; ok {
			iran = iran || r.ExceptIran
			if r.From == config.PolicyFromDevices {
				pset(policySetDevices(i), r.Devices)
			}
		}
	}
	if iran {
		pset(policySetIran, IranV4())
	}
	return w.String()
}

// IpsetNames lists the sets Ipset creates.
func IpsetNames(c *config.Config) map[string]bool {
	out := map[string]bool{}
	for n := range c.Firewall.AddressLists {
		out[IpsetName(n, "v4")], out[IpsetName(n, "v6")] = true, true
	}
	for n := range c.Firewall.DynamicLists() {
		out[IpsetName(n, "v4")], out[IpsetName(n, "v6")] = true, true
	}
	for i, r := range activePolicies(c) {
		out[policySetPrivate] = true
		if r.ExceptIran {
			out[policySetIran] = true
		}
		if r.From == config.PolicyFromDevices {
			out[policySetDevices(i)] = true
		}
	}
	return out
}

// Iptables renders the rules of one family ("ip" or "ip6") for
// iptables-restore --noflush: our chains are emptied and filled again in
// one step, everything else stays as it is.
func Iptables(c *config.Config, fam string) (string, error) {
	fw := c.Firewall
	type table struct {
		name   string
		chains []string
		rules  []config.Rule
		kind   string
	}
	tables := []table{
		{"filter", []string{"input", "forward", "output"}, fw.Filter, "f"},
		{"nat", []string{"dstnat", "srcnat"}, fw.NAT, "n"},
	}
	policy := map[string]string{"input": fw.Policy.Input, "forward": fw.Policy.Forward, "output": fw.Policy.Output}
	mk, err := newMarks(c)
	if err != nil {
		return "", err
	}
	var w strings.Builder
	fmt.Fprintf(&w, "# %s\n", Header)
	pol := hostedPolicy(c, fam)
	mdecl := []string{"MR_MANGLE_PRE"}
	for _, ch := range config.MangleChains {
		mdecl = append(mdecl, hostedMangleChain[ch])
	}
	mdecl = append(mdecl, pol.decl...)
	mbody := []string{"-A MR_MANGLE_PRE -j MR_M_PRE"}
	for _, ch := range config.MangleChains {
		for i, r := range fw.Mangle {
			if r.Chain != ch || r.Disabled {
				continue
			}
			if rf := ruleFamily(r); rf != "" && rf != fam {
				continue
			}
			lines, helper, err := iptRule(c, mk, r, RuleTag("m", i), fam, hostedMangleChain[ch])
			if err != nil {
				return "", fmt.Errorf("firewall mangle rule %d: %w", i, err)
			}
			if helper != "" {
				mdecl = append(mdecl, helper)
			}
			mbody = append(mbody, lines...)
		}
	}
	mbody = append(mbody, pol.mangle...)
	w.WriteString("*mangle\n")
	for _, d := range mdecl {
		fmt.Fprintf(&w, ":%s - [0:0]\n", d)
	}
	for _, l := range mbody {
		w.WriteString(l + "\n")
	}
	w.WriteString("COMMIT\n")
	for _, t := range tables {
		var decl, body []string
		for _, ch := range t.chains {
			decl = append(decl, hostedChain[ch])
		}
		for _, ch := range t.chains {
			body = append(body, pol.first[ch]...)
			for i, r := range t.rules {
				if r.Chain != ch || r.Disabled {
					continue
				}
				rf := ruleFamily(r)
				if rf != "" && rf != fam {
					continue
				}
				// NAT rules without a family are IPv4 only: IPv6 NAT is
				// not something a host firmware can be counted on to have.
				if t.name == "nat" && rf == "" && fam == "ip6" {
					continue
				}
				tag := RuleTag(t.kind, i)
				lines, helper, err := iptRule(c, mk, r, tag, fam, hostedChain[ch])
				if err != nil {
					return "", fmt.Errorf("firewall %s rule %d: %w", ch, i, err)
				}
				if helper != "" {
					decl = append(decl, helper)
				}
				body = append(body, lines...)
			}
			body = append(body, pol.last[ch]...)
			if policy[ch] == config.ActDrop {
				body = append(body, fmt.Sprintf("-A %s -m comment --comment %s -j DROP", hostedChain[ch], quote("policy drop")))
			}
		}
		fmt.Fprintf(&w, "*%s\n", t.name)
		for _, d := range decl {
			fmt.Fprintf(&w, ":%s - [0:0]\n", d)
		}
		for _, l := range body {
			w.WriteString(l + "\n")
		}
		w.WriteString("COMMIT\n")
	}
	return w.String(), nil
}

// iptProto gives the protocol for -p. Only tcp and udp are sure to be
// known by name on a small system.
func iptProto(p string) string {
	if n, ok := map[string]string{"icmp": "1", "icmpv6": "58", "gre": "47", "esp": "50", "ah": "51", "ospf": "89", "sctp": "132"}[p]; ok {
		return n
	}
	return p
}

func bang(negated bool) string {
	if negated {
		return "! "
	}
	return ""
}

// iptRule renders one rule as iptables-restore lines.
//
// An interface list is several names and iptables matches one name per
// rule. A list that must match becomes one rule per member. A list that
// must NOT match (several members) needs a helper chain: it returns for
// each member and does the action for everything else.
func iptRule(c *config.Config, mk *marks, r config.Rule, tag, fam, chain string) (lines []string, helper string, err error) {
	var m []string
	add := func(s string, a ...any) { m = append(m, fmt.Sprintf(s, a...)) }
	suffix := map[string]string{"ip": "v4", "ip6": "v6"}[fam]

	// PCC: iptables here has no hash, so the classes are dealt out in
	// turn to new connections. Only the first packet of a connection is
	// counted, and before any other matcher, so the rules of one
	// classifier see the same new connections and take every Nth one
	// each. The validator allows PCC only on mark-connection.
	if r.PerConnectionClassifier != "" {
		_, every, rem, _ := config.PCC(r.PerConnectionClassifier)
		add("-m conntrack --ctstate NEW -m statistic --mode nth --every %d --packet %d", every, rem)
	}

	// Interfaces: alternatives for positive lists, exclusions for negated ones.
	type alt struct{ flag, name string }
	alts := [][]alt{{}}
	var exclude []alt
	never := false
	ifOne := func(flag, name string) {
		if name == "" {
			return
		}
		n, ng := neg(name)
		add("%s%s %s", bang(ng), flag, n)
	}
	ifList := func(flag, list string) {
		if list == "" {
			return
		}
		n, ng := neg(list)
		members := c.InterfaceLists[n]
		switch {
		case len(members) == 0:
			never = never || !ng // an empty list never matches; "not in an empty list" always does
		case ng && len(members) == 1:
			add("! %s %s", flag, members[0])
		case ng:
			for _, mb := range members {
				exclude = append(exclude, alt{flag, mb})
			}
		default:
			var next [][]alt
			for _, a := range alts {
				for _, mb := range members {
					next = append(next, append(append([]alt{}, a...), alt{flag, mb}))
				}
			}
			alts = next
		}
	}
	ifOne("-i", r.InInterface)
	ifOne("-o", r.OutInterface)
	ifList("-i", r.InInterfaceList)
	ifList("-o", r.OutInterfaceList)
	if never {
		return nil, "", nil
	}
	if len(alts) > 64 {
		return nil, "", fmt.Errorf("the interface lists of this rule give %d combinations; at most 64 in hosted mode", len(alts))
	}

	addr := func(dir, a string) {
		if a == "" {
			return
		}
		v, ng := neg(a)
		if strings.Contains(v, "-") {
			add("-m iprange %s--%s-range %s", bang(ng), map[string]string{"s": "src", "d": "dst"}[dir], v)
			return
		}
		add("%s-%s %s", bang(ng), dir, v)
	}
	addr("s", r.SrcAddress)
	addr("d", r.DstAddress)
	set := func(dir, list string) {
		if list == "" {
			return
		}
		v, ng := neg(list)
		add("-m set %s--match-set %s %s", bang(ng), IpsetName(v, suffix), dir)
	}
	set("src", r.SrcAddressList)
	set("dst", r.DstAddressList)

	if r.Protocol != "" {
		add("-p %s", iptProto(r.Protocol))
		multi := strings.Contains(r.SrcPort, ",") || strings.Contains(r.DstPort, ",")
		if multi {
			// one multiport match carries at most 15 ports (a range is two)
			for _, p := range []string{r.SrcPort, r.DstPort} {
				p, _ = neg(p)
				if strings.Count(p, ",")+strings.Count(p, "-")+1 > 15 {
					return nil, "", fmt.Errorf("at most 15 ports in one rule in hosted mode")
				}
			}
		}
		port := func(dir, p string) {
			if p == "" {
				return
			}
			v, ng := neg(p)
			v = strings.ReplaceAll(v, "-", ":")
			if multi {
				add("-m multiport %s--%sports %s", bang(ng), dir, v)
			} else {
				add("%s--%sport %s", bang(ng), dir, v)
			}
		}
		port("s", r.SrcPort)
		port("d", r.DstPort)
	}
	if r.ConnectionState != "" {
		var st []string
		for _, s := range strings.Split(r.ConnectionState, ",") {
			st = append(st, strings.ToUpper(strings.TrimSpace(s)))
		}
		add("-m conntrack --ctstate %s", strings.Join(st, ","))
	}
	if s := r.ConnectionNATState; s != "" {
		v, ng := neg(s)
		add("-m conntrack %s--ctstate %s", bang(ng), map[string]string{"srcnat": "SNAT", "dstnat": "DNAT"}[v])
	}
	m = append(m, iptMatchExtras(mk, r)...)
	comment := tag
	if r.Comment != "" {
		comment += " " + r.Comment
	}
	if len(comment) > 120 {
		comment = comment[:120]
	}
	cm := "-m comment --comment " + quote(comment)

	var target string
	switch r.Action {
	case config.ActAccept:
		target = "-j ACCEPT"
	case config.ActDrop:
		target = "-j DROP"
	case config.ActReturn:
		target = "-j RETURN"
	case config.ActReject:
		target = "-j REJECT"
		if r.Protocol == "tcp" {
			target += " --reject-with tcp-reset"
		}
	case config.ActMasquerade:
		target = "-j MASQUERADE"
		if r.ToPort != "" {
			target += " --to-ports " + r.ToPort
		}
	case config.ActSrcNAT, config.ActDstNAT:
		to := r.ToAddress
		if strings.Contains(to, ":") != (fam == "ip6") {
			return nil, "", nil // the other family's file carries this rule
		}
		if fam == "ip6" && r.ToPort != "" {
			to = "[" + to + "]"
		}
		if r.ToPort != "" {
			to += ":" + r.ToPort
		}
		if r.Action == config.ActSrcNAT {
			target = "-j SNAT --to-source " + to
		} else {
			target = "-j DNAT --to-destination " + to
		}
	case config.ActRedirect:
		target = "-j REDIRECT --to-ports " + r.ToPort
	case config.ActMarkConnection, config.ActMarkPacket, config.ActMarkRouting,
		config.ActChangeDSCP, config.ActChangeTTL, config.ActChangeMSS:
		target = iptMangleTarget(mk, r, fam)
		if r.Action == config.ActChangeMSS && r.TCPFlags == "" {
			m = append(m, "--tcp-flags SYN,RST SYN") // TCPMSS takes SYN packets only
		}
	case config.ActAddSrcList, config.ActAddDstList:
		dir := "src"
		if r.Action == config.ActAddDstList {
			dir = "dst"
		}
		target = fmt.Sprintf("-j SET --add-set %s %s --exist", IpsetName(r.AddressList, suffix), dir)
		if r.AddressListTimeout != "" {
			d, _ := time.ParseDuration(r.AddressListTimeout)
			target += fmt.Sprintf(" --timeout %d", int(d.Seconds()))
		}
	default:
		return nil, "", fmt.Errorf("unsupported action %q", r.Action)
	}
	var targets []string
	if r.Log {
		prefix := "mr " + tag + " "
		if r.Comment != "" {
			prefix += r.Comment + " "
		}
		if len(prefix) > 29 { // the LOG target's limit
			prefix = prefix[:29]
		}
		targets = append(targets, "-j LOG --log-prefix "+quote(prefix))
	}
	targets = append(targets, target)

	// Only the line that does the action carries the tag, so the counters
	// of a rule are read from one place.
	matches := strings.Join(m, " ")
	line := func(parts ...string) string { return strings.Join(strings.Fields(strings.Join(parts, " ")), " ") }
	emit := func(ch, pre string) {
		for i, t := range targets {
			if i == len(targets)-1 {
				lines = append(lines, line("-A", ch, pre, matches, cm, t))
			} else {
				lines = append(lines, line("-A", ch, pre, matches, t))
			}
		}
	}
	stop := r.Passthrough != nil && !*r.Passthrough && strings.HasPrefix(chain, "MR_M_")
	if stop && len(exclude) > 0 {
		return nil, "", fmt.Errorf("passthrough off and a negated interface list with several members cannot go together in hosted mode")
	}
	if stop {
		// goto: when the helper ends, the packet leaves our mangle chain
		// for the chain that called it; the firmware's rules still run.
		helper = fmt.Sprintf("%s%s_%s", hostedHelpers, suffix, tag)
		for _, a := range alts {
			var pre []string
			for _, x := range a {
				pre = append(pre, x.flag+" "+x.name)
			}
			lines = append(lines, line("-A", chain, strings.Join(pre, " "), matches, "-g", helper))
		}
		for i, t := range targets {
			if i == len(targets)-1 {
				lines = append(lines, line("-A", helper, cm, t))
			} else {
				lines = append(lines, line("-A", helper, t))
			}
		}
		return lines, helper, nil
	}
	if len(exclude) == 0 {
		for _, a := range alts {
			var pre []string
			for _, x := range a {
				pre = append(pre, x.flag+" "+x.name)
			}
			emit(chain, strings.Join(pre, " "))
		}
		return lines, "", nil
	}
	// Helper chain: the main chain sends candidates there; it returns for
	// every excluded interface, and what is left gets the action.
	helper = fmt.Sprintf("%s%s_%s", hostedHelpers, suffix, tag)
	for _, a := range alts {
		var pre []string
		for _, x := range a {
			pre = append(pre, x.flag+" "+x.name)
		}
		lines = append(lines, line("-A", chain, strings.Join(pre, " "), matches, "-j", helper))
	}
	for _, x := range exclude {
		lines = append(lines, fmt.Sprintf("-A %s %s %s -j RETURN", helper, x.flag, x.name))
	}
	for i, t := range targets {
		if i == len(targets)-1 {
			lines = append(lines, line("-A", helper, cm, t))
		} else {
			lines = append(lines, line("-A", helper, t))
		}
	}
	return lines, helper, nil
}

// ---- policy routes in hosted mode ----
//
// A policy route sends traffic of the LAN (or of some devices) into a
// tunnel. The packets get a mark in the mangle table; the agent keeps an
// "ip rule" for the mark and a routing table whose default route is the
// tunnel (apply/hosted_run.go).
//
// Unlike on a normal install, the rules that let this traffic through are
// built in: the host firmware's firewall knows nothing about the tunnel
// and would drop it. They come after the operator's own rules, which can
// therefore still block things.

const (
	policySetPrivate = "mrp_private_v4"
	policySetIran    = "mrp_iran_v4"
	// HostedTunnelDNS answers the DNS queries of policy-routed devices
	// when dns_via_tunnel is on. They are sent there through the tunnel
	// instead of to the host firmware's resolver, which asks the
	// (possibly filtering) access network.
	HostedTunnelDNS = "1.1.1.1"
)

func policySetDevices(i int) string { return fmt.Sprintf("mrp_dev%d_v4", i) }

type hostedPolicyRules struct {
	decl   []string            // helper chains of the mangle table
	mangle []string            // mangle rules
	first  map[string][]string // per chain: before the operator's rules
	last   map[string][]string // per chain: after them
}

func hostedPolicy(c *config.Config, fam string) hostedPolicyRules {
	out := hostedPolicyRules{first: map[string][]string{}, last: map[string][]string{}}
	pols := activePolicies(c)
	if fam != "ip" || len(pols) == 0 {
		return out
	}
	wan, lan := c.InterfaceLists["WAN"], c.InterfaceLists["LAN"]
	seenIf := map[string]bool{}
	for i := range c.PolicyRoutes {
		r, ok := pols[i]
		if !ok {
			continue
		}
		// Policy routes own bits 20-31 of the mark (see mangle.go); the
		// match and the set leave the mangle bits alone.
		mark := fmt.Sprintf("0x%x/0x%x", PolicyMark(i), PolicyMarkMask)
		none := fmt.Sprintf("0x0/0x%x", PolicyMarkMask)
		helper := fmt.Sprintf("%sp%d", hostedHelpers, i)
		out.decl = append(out.decl, helper)
		cm := "-m comment --comment " + quote("policy "+r.Interface)
		// who: the packets this policy is about
		var who []string
		if r.From == config.PolicyFromLAN && len(lan) > 0 {
			for _, l := range without(lan, r.Interface) {
				who = append(who, "-i "+l)
			}
		} else {
			who = []string{""}
		}
		src := ""
		if r.From == config.PolicyFromDevices {
			src = " -m set --match-set " + policySetDevices(i) + " src"
		}
		for _, w := range who {
			pre := strings.TrimSpace(w + src)
			if r.DNSViaTunnel {
				// Their DNS goes into the tunnel whatever resolver they ask.
				for _, proto := range []string{"udp", "tcp"} {
					out.mangle = append(out.mangle, strings.Join(strings.Fields(fmt.Sprintf(
						"-A MR_MANGLE_PRE %s -p %s --dport 53 -m mark --mark %s -j %s_dns", pre, proto, none, helper)), " "))
				}
			}
			out.mangle = append(out.mangle, strings.Join(strings.Fields(fmt.Sprintf(
				"-A MR_MANGLE_PRE %s -m mark --mark %s -m conntrack --ctdir ORIGINAL -j %s", pre, none, helper)), " "))
		}
		// never from outside, from the tunnel itself or from the router
		skip := append(append([]string{}, wan...), r.Interface, "lo")
		for _, s := range skip {
			out.mangle = append(out.mangle, fmt.Sprintf("-A %s -i %s -j RETURN", helper, s))
		}
		out.mangle = append(out.mangle, fmt.Sprintf("-A %s -m set --match-set %s dst -j RETURN", helper, policySetPrivate))
		if r.ExceptIran {
			out.mangle = append(out.mangle, fmt.Sprintf("-A %s -m set --match-set %s dst -j RETURN", helper, policySetIran))
		}
		out.mangle = append(out.mangle, fmt.Sprintf("-A %s %s -j MARK --set-xmark %s", helper, cm, mark))
		if r.DNSViaTunnel {
			out.decl = append(out.decl, helper+"_dns")
			for _, s := range skip {
				out.mangle = append(out.mangle, fmt.Sprintf("-A %s_dns -i %s -j RETURN", helper, s))
			}
			out.mangle = append(out.mangle, fmt.Sprintf("-A %s_dns %s -j MARK --set-xmark %s", helper, cm, mark))
			for _, proto := range []string{"udp", "tcp"} {
				out.first["dstnat"] = append(out.first["dstnat"], fmt.Sprintf(
					"-A MR_DSTNAT -p %s --dport 53 -m mark --mark %s -m comment --comment %s -j DNAT --to-destination %s",
					proto, mark, quote("dns via "+r.Interface), HostedTunnelDNS))
			}
		}
		out.last["forward"] = append(out.last["forward"],
			fmt.Sprintf("-A MR_FORWARD -o %s -m mark --mark %s %s -j ACCEPT", r.Interface, mark, cm))
		if !seenIf[r.Interface] {
			seenIf[r.Interface] = true
			out.first["forward"] = append(out.first["forward"],
				fmt.Sprintf("-A MR_FORWARD -o %s -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu", r.Interface))
			out.last["forward"] = append(out.last["forward"],
				fmt.Sprintf("-A MR_FORWARD -i %s -m conntrack --ctstate RELATED,ESTABLISHED %s -j ACCEPT", r.Interface, cm))
			out.last["srcnat"] = append(out.last["srcnat"],
				fmt.Sprintf("-A MR_SRCNAT -o %s %s -j MASQUERADE", r.Interface, cm))
		}
	}
	return out
}

// HostedPolicy is what the agent needs to keep one policy route's rule
// and routing table in place.
type HostedPolicy struct {
	Interface   string
	Mark, Table int
	BlockIfDown bool
}

// HostedPolicies lists the active policy routes.
func HostedPolicies(c *config.Config) []HostedPolicy {
	var out []HostedPolicy
	pols := activePolicies(c)
	for i := range c.PolicyRoutes {
		if r, ok := pols[i]; ok {
			out = append(out, HostedPolicy{Interface: r.Interface, Mark: PolicyMark(i), Table: PolicyTable(i), BlockIfDown: r.BlockIfDown})
		}
	}
	return out
}

// HostedProc is one tunnel program the agent runs in hosted mode.
type HostedProc struct {
	Name string   // interface name
	Bin  string   // program name (looked up next to the agent, then in PATH)
	Args []string // arguments; the config file path is relative to the root
	Conf string   // rendered config file
}

// HostedProcs lists the tunnel programs of a config.
func HostedProcs(c *config.Config) []HostedProc {
	var out []HostedProc
	for i := range c.Interfaces {
		ifc := &c.Interfaces[i]
		if ifc.Disabled {
			continue
		}
		switch {
		case ifc.Type == config.IfRozaneh:
			out = append(out, HostedProc{ifc.Name, "rozaneh", []string{"client", "-c"}, RozanehConfPath(ifc.Name)})
		case config.IsSingBoxClient(ifc.Type):
			out = append(out, HostedProc{ifc.Name, "sing-box", []string{"run", "-c"}, V2RayConfPath(ifc.Name)})
		}
	}
	if hostedDnsmasqWanted(c) {
		// -k: stay in the foreground so the agent supervises it; no pid file.
		out = append(out, HostedProc{HostedDnsmasqName, "dnsmasq", []string{"-k", "--pid-file=", "-C"}, HostedDnsmasqConf})
	}
	return out
}

// iptMatchExtras renders the mark, DSCP, TCP flag, size and address type
// matchers (PCC is done first in iptRule).
func iptMatchExtras(mk *marks, r config.Rule) []string {
	var out []string
	mark := func(val string, mask int, num func(string) int) {
		if val == "" {
			return
		}
		n, ng := neg(val)
		v := 0
		if n != config.NoMark {
			v = num(n)
		}
		out = append(out, fmt.Sprintf("-m mark %s--mark 0x%x/0x%x", bang(ng), v, mask))
	}
	if r.ConnectionMark != "" {
		n, ng := neg(r.ConnectionMark)
		var v uint32
		if n != config.NoMark {
			v = mk.conn[n]
		}
		out = append(out, fmt.Sprintf("-m connmark %s--mark 0x%x", bang(ng), v))
	}
	mark(r.PacketMark, PacketMarkMask, func(n string) int { return mk.packet[n] })
	mark(r.RoutingMark, RoutingMarkMask, func(n string) int { return RoutingMarkValue(mk.tables[n]) })
	if r.DSCP != "" {
		n, ng := neg(r.DSCP)
		out = append(out, fmt.Sprintf("-m dscp %s--dscp %s", bang(ng), n))
	}
	if r.TCPFlags != "" {
		var all, set []string
		for _, f := range strings.Split(r.TCPFlags, ",") {
			n, ng := neg(strings.TrimSpace(f))
			all = append(all, strings.ToUpper(n))
			if !ng {
				set = append(set, strings.ToUpper(n))
			}
		}
		want := "NONE"
		if len(set) > 0 {
			want = strings.Join(set, ",")
		}
		out = append(out, fmt.Sprintf("--tcp-flags %s %s", strings.Join(all, ","), want))
	}
	if r.PacketSize != "" {
		out = append(out, "-m length --length "+strings.ReplaceAll(r.PacketSize, "-", ":"))
	}
	for _, a := range []struct{ flag, val string }{{"--src-type", r.SrcAddressType}, {"--dst-type", r.DstAddressType}} {
		if a.val != "" {
			n, ng := neg(a.val)
			out = append(out, fmt.Sprintf("-m addrtype %s%s %s", bang(ng), a.flag, strings.ToUpper(n)))
		}
	}
	return out
}

// iptMangleTarget renders a mangle action.
func iptMangleTarget(mk *marks, r config.Rule, fam string) string {
	switch r.Action {
	case config.ActMarkConnection:
		return fmt.Sprintf("-j CONNMARK --set-mark 0x%x", mk.conn[r.NewConnectionMark])
	case config.ActMarkPacket:
		return fmt.Sprintf("-j MARK --set-xmark 0x%x/0x%x", mk.packet[r.NewPacketMark], PacketMarkMask)
	case config.ActMarkRouting:
		return fmt.Sprintf("-j MARK --set-xmark 0x%x/0x%x", RoutingMarkValue(mk.tables[r.NewRoutingMark]), RoutingMarkMask)
	case config.ActChangeDSCP:
		return fmt.Sprintf("-j DSCP --set-dscp %d", *r.NewDSCP)
	case config.ActChangeTTL:
		if fam == "ip6" {
			return fmt.Sprintf("-j HL --hl-set %d", r.NewTTL)
		}
		return fmt.Sprintf("-j TTL --ttl-set %d", r.NewTTL)
	case config.ActChangeMSS:
		if r.NewMSS == "clamp-to-pmtu" {
			return "-j TCPMSS --clamp-mss-to-pmtu"
		}
		return "-j TCPMSS --set-mss " + r.NewMSS
	}
	return ""
}
