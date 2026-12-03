package apply

import (
	"encoding/csv"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ashayesteh86/MahanRouter/internal/config"
	"github.com/ashayesteh86/MahanRouter/internal/render"
)

// Hosted WAN keeper. On firmwares whose WAN manager is stopped (Tozed boot
// teardown), nothing else adds the default route when the cellular link
// comes up, or writes the operator's DNS servers. The agent does both
// from its 3 s watch loop:
//
//   - when the main table has no default route, it adds one through the
//     first WAN system interface (wildcards like ccmni+ included) that is
//     up and has an IPv4 address; a default route it added goes away when
//     its interface loses the address;
//   - the operator's DNS servers (AT+CGCONTRDP) go to the WAN resolv file
//     that dnsmasq reads when the panel names no DNS forwarders, and the
//     modem's own /tmp/resolv.conf points at the local DNS (or at the
//     operator's when the local DNS is off).
//
// Default routes it did not add (a firmware that keeps its WAN manager, a
// wired WAN) are left alone.

const hostedRouteMetric = "10"

// ResolvConf is the host's resolver file (a symlink target on OpenWrt).
var ResolvConf = "/tmp/resolv.conf"

type wanState struct {
	wan      []string // WAN list members (may end with +)
	localDNS bool     // our dnsmasq answers DNS
	cellOff  bool     // mobile data off in the panel: no route through it
}

var (
	wanMu    sync.Mutex
	wanCur   *wanState
	wanRoute string // interface of the default route we added
	wanDNSOn string // interface whose operator DNS was written last
)

// hostedSetWAN records what the watch loop keeps in place.
func hostedSetWAN(c *config.Config) {
	var wan []string
	for _, n := range c.InterfaceLists["WAN"] {
		if ifc := c.Interface(n); ifc != nil && ifc.Type == config.IfSystem {
			wan = append(wan, n)
		}
	}
	wanMu.Lock()
	wanCur = &wanState{wan: wan, localDNS: c.DNS.Enabled, cellOff: c.Cellular != nil && c.Cellular.DataOff}
	wanDNSOn = "" // write DNS again (the local DNS may have changed)
	wanMu.Unlock()
}

// wanKeep is called from the watch loop.
func wanKeep() {
	wanMu.Lock()
	defer wanMu.Unlock()
	st := wanCur
	if st == nil || len(st.wan) == 0 {
		return
	}
	up := wanUpInterface(st.wan, st.cellOff)
	// Default route. One with our metric is ours even when an earlier
	// agent process added it.
	// The kernel drops the route when the link goes down and up (the
	// dialer does that on a reconnect), so check that it is still there.
	wanRoute = ourDefaultRoute()
	if wanRoute != "" && wanRoute != up {
		_ = exec.Command("ip", "route", "del", "default", "dev", wanRoute, "metric", hostedRouteMetric).Run()
		wanRoute = ""
	}
	if up != "" && wanRoute == "" && !hasDefaultRoute() {
		if exec.Command("ip", "route", "replace", "default", "dev", up, "metric", hostedRouteMetric).Run() == nil {
			wanRoute = up
			if hostedRT.log != nil {
				hostedRT.log.Info("hosted: default route through the WAN link", "iface", up)
			}
		}
	}
	// DNS.
	if up != "" && up != wanDNSOn && isCellular(up) {
		dns := operatorDNS()
		if len(dns) > 0 {
			writeResolv(render.HostedDefaultResolv, dns)
			wanDNSOn = up
		}
	}
	local := []string{"127.0.0.1"}
	if !st.localDNS {
		local = readResolv(render.HostedDefaultResolv)
	}
	if len(local) > 0 && !equalStrings(readResolv(ResolvConf), local) {
		writeResolv(ResolvConf, local)
	}
}

// wanUpInterface is the first WAN interface that is up with an IPv4
// address; wildcards (ccmni+) cover every interface with that prefix.
func wanUpInterface(wan []string, cellOff bool) string {
	for _, w := range wan {
		names := []string{w}
		if strings.HasSuffix(w, "+") {
			m, _ := filepath.Glob(filepath.Join("/sys/class/net", strings.TrimSuffix(w, "+")+"*"))
			names = names[:0]
			for _, p := range m {
				names = append(names, filepath.Base(p))
			}
			sort.Strings(names)
		}
		var cands []string
		for _, n := range names {
			if linkUp(n) && len(readIPv4Addresses(n)) > 0 {
				cands = append(cands, n)
			}
		}
		if len(cands) == 0 {
			continue
		}
		if !isCellular(cands[0]) {
			return cands[0]
		}
		if cellOff {
			continue
		}
		// A cellular modem can leave a data interface up with an old
		// address after a reconnect or when data is turned off; only the
		// one whose address is the active data context's (AT+CGPADDR)
		// carries traffic. Without atcmd, trust the first.
		if _, err := exec.LookPath("atcmd"); err != nil {
			return cands[0]
		}
		if n := activeCellularIf(cands); n != "" {
			return n
		}
	}
	return ""
}

var cgpaddrCache struct {
	sig  string
	at   time.Time
	addr []string
}

// activeCellularIf returns the candidate whose IPv4 address is an active
// PDP context's address. The AT query runs only when the interfaces'
// addresses change.
func activeCellularIf(cands []string) string {
	var sig strings.Builder
	for _, n := range cands {
		sig.WriteString(n + "=" + strings.Join(readIPv4Addresses(n), ",") + ";")
	}
	// Ask again when the interfaces change, and every 30 s: the modem's
	// context address can change while the interfaces keep old ones.
	if cgpaddrCache.sig != sig.String() || time.Since(cgpaddrCache.at) > 30*time.Second {
		cgpaddrCache.sig, cgpaddrCache.at, cgpaddrCache.addr = sig.String(), time.Now(), activePDPAddrs()
	}
	for _, n := range cands {
		for _, a := range readIPv4Addresses(n) {
			ip, _, _ := net.ParseCIDR(a)
			for _, p := range cgpaddrCache.addr {
				if ip != nil && ip.String() == p {
					return n
				}
			}
		}
	}
	return ""
}

// activePDPAddrs asks the modem for the addresses of contexts 0-3.
func activePDPAddrs() []string {
	if _, err := exec.LookPath("atcmd"); err != nil {
		return nil
	}
	var out []string
	for cid := 0; cid < 4; cid++ {
		out = append(out, parseCGPADDR(atcmd("AT+CGPADDR="+strconv.Itoa(cid)))...)
	}
	return out
}

// parseCGPADDR takes the IPv4 addresses from +CGPADDR: cid,"addr","addr6".
func parseCGPADDR(out string) []string {
	var a []string
	for _, l := range atLines(out) {
		if !strings.HasPrefix(l, "+CGPADDR:") {
			continue
		}
		for _, m := range strings.Split(l, ",")[1:] {
			v := strings.Trim(strings.TrimSpace(m), `"`)
			if ip := net.ParseIP(v); ip != nil && ip.To4() != nil {
				a = append(a, v)
			}
		}
	}
	return a
}

// ourDefaultRoute is the interface of a default route with our metric.
func ourDefaultRoute() string {
	out, err := exec.Command("ip", "-4", "route", "show", "default").Output()
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(out), "\n") {
		f := strings.Fields(l)
		dev, metric := "", ""
		for i := 0; i+1 < len(f); i++ {
			switch f[i] {
			case "dev":
				dev = f[i+1]
			case "metric":
				metric = f[i+1]
			}
		}
		if dev != "" && metric == hostedRouteMetric {
			return dev
		}
	}
	return ""
}

func hasDefaultRoute() bool {
	out, err := exec.Command("ip", "-4", "route", "show", "default").Output()
	return err == nil && strings.TrimSpace(string(out)) != ""
}

func isCellular(n string) bool {
	for _, p := range []string{"ccmni", "rmnet", "wwan"} {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// operatorDNS reads the DNS servers of the active data context.
func operatorDNS() []string {
	if _, err := exec.LookPath("atcmd"); err != nil {
		return nil
	}
	return parseCGCONTRDP(atcmd("AT+CGCONTRDP"))
}

// parseCGCONTRDP takes the IPv4 DNS servers from +CGCONTRDP lines
// (3GPP 27.007: cid, bearer, apn, local address and mask, gateway,
// primary DNS, secondary DNS, ...).
func parseCGCONTRDP(out string) []string {
	var dns []string
	seen := map[string]bool{}
	for _, l := range atLines(out) {
		if !strings.HasPrefix(l, "+CGCONTRDP:") {
			continue
		}
		r := csv.NewReader(strings.NewReader(strings.TrimSpace(strings.TrimPrefix(l, "+CGCONTRDP:"))))
		r.LazyQuotes = true
		f, err := r.Read()
		if err != nil {
			continue
		}
		for _, k := range []int{5, 6} {
			if k >= len(f) {
				continue
			}
			v := strings.TrimSpace(f[k])
			if ip := net.ParseIP(v); ip != nil && ip.To4() != nil && !ip.IsUnspecified() && !seen[v] {
				seen[v] = true
				dns = append(dns, v)
			}
		}
	}
	return dns
}

func readResolv(p string) []string {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && f[0] == "nameserver" {
			out = append(out, f[1])
		}
	}
	return out
}

func writeResolv(p string, servers []string) {
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	var b strings.Builder
	for _, s := range servers {
		b.WriteString("nameserver " + s + "\n")
	}
	tmp := p + ".mr"
	if os.WriteFile(tmp, []byte(b.String()), 0o644) == nil {
		_ = os.Rename(tmp, p)
	}
}
