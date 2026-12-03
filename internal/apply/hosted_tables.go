package apply

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	"github.com/ashayesteh86/MahanRouter/internal/config"
	"github.com/ashayesteh86/MahanRouter/internal/render"
)

// Hosted routing tables (mangle mark-routing). Like on the router image:
// a packet with a routing mark first looks in the main table without its
// default route (LAN and other specific routes win), then in its own
// table, then falls through to main. Rules sit at priorities 9000-9999,
// before the policy routes (10000+), so an explicit routing mark wins.
// Routes in the tables are put back by the watch loop when a link going
// down and up has removed them.

const (
	tablePrioMin = 9000
	tablePrioMax = 9999
)

type tableRoute struct {
	table     int
	dst       string
	gw        string
	dev       string // may end with + (resolved to the live interface)
	metric    int
	blackhole bool
}

type tableState struct {
	tables []int // table numbers 1..n in use
	routes []tableRoute
}

var (
	tablesMu  sync.Mutex
	tablesCur *tableState
)

// HostedSyncTables puts the ip rules and routes of the routing tables in
// place.
func (a *Applier) HostedSyncTables(c *config.Config) {
	st := &tableState{}
	ids := c.TableNames()
	for _, n := range ids {
		st.tables = append(st.tables, n)
	}
	for _, r := range c.Routes {
		if r.Disabled || r.RoutingTable == "" || r.RoutingTable == "main" {
			continue
		}
		n, ok := ids[r.RoutingTable]
		if !ok {
			continue
		}
		st.routes = append(st.routes, tableRoute{table: render.RoutingTableID(n), dst: r.Destination, gw: r.Gateway,
			dev: r.Interface, metric: r.Distance, blackhole: r.Blackhole})
	}
	tablesMu.Lock()
	defer tablesMu.Unlock()
	old := tablesCur
	tablesCur = st
	// ip rules: clear our range, then add.
	clearPrioRange(tablePrioMin, tablePrioMax)
	for _, n := range st.tables {
		mark := fmt.Sprintf("0x%x/0x%x", render.RoutingMarkValue(n), render.RoutingMarkMask)
		_ = ipRun("-4", "rule", "add", "fwmark", mark, "lookup", "main", "suppress_prefixlength", "0", "priority", strconv.Itoa(tablePrioMin+2*n))
		_ = ipRun("-4", "rule", "add", "fwmark", mark, "lookup", strconv.Itoa(render.RoutingTableID(n)), "priority", strconv.Itoa(tablePrioMin+1+2*n))
	}
	// Tables no longer in use are emptied.
	if old != nil {
		for _, n := range old.tables {
			keep := false
			for _, m := range st.tables {
				keep = keep || m == n
			}
			if !keep {
				_ = ipRun("-4", "route", "flush", "table", strconv.Itoa(render.RoutingTableID(n)))
			}
		}
	}
	// Routes: start each table clean so removed routes go away.
	for _, n := range st.tables {
		_ = ipRun("-4", "route", "flush", "table", strconv.Itoa(render.RoutingTableID(n)))
	}
	tablesKeepLocked(st)
}

// tablesKeep re-adds routes that went missing (watch loop).
func tablesKeep() {
	tablesMu.Lock()
	defer tablesMu.Unlock()
	if tablesCur != nil && len(tablesCur.routes) > 0 {
		tablesKeepLocked(tablesCur)
	}
}

func tablesKeepLocked(st *tableState) {
	shown := map[int]string{}
	for _, r := range st.routes {
		if _, ok := shown[r.table]; !ok {
			out, _ := exec.Command("ip", "-4", "route", "show", "table", strconv.Itoa(r.table)).Output()
			shown[r.table] = string(out)
		}
		dst := r.dst
		if dst == "0.0.0.0/0" {
			dst = "default"
		}
		args := routeArgs(r)
		if args == nil {
			continue // its interface is not up
		}
		if routeShown(shown[r.table], dst, args) {
			continue
		}
		_ = ipRun(append([]string{"-4", "route", "replace"}, args...)...)
	}
}

// routeArgs builds "ip route replace" arguments; nil when the route's
// interface is down or missing.
func routeArgs(r tableRoute) []string {
	dst := r.dst
	if dst == "0.0.0.0/0" {
		dst = "default"
	}
	if r.blackhole {
		return []string{"blackhole", dst, "table", strconv.Itoa(r.table)}
	}
	args := []string{dst}
	if r.gw != "" {
		args = append(args, "via", r.gw)
	}
	if r.dev != "" {
		dev := r.dev
		if strings.HasSuffix(dev, "+") {
			dev = wanUpInterface([]string{dev}, false)
		}
		if dev == "" || !linkUp(dev) {
			return nil
		}
		args = append(args, "dev", dev)
	}
	args = append(args, "table", strconv.Itoa(r.table))
	if r.metric > 0 {
		args = append(args, "metric", strconv.Itoa(r.metric))
	}
	return args
}

// routeShown reports whether "ip route show table" output has the route
// with the same device (and gateway).
func routeShown(out, dst string, args []string) bool {
	want := map[string]string{}
	for i := 1; i+1 < len(args); i++ {
		if args[i] == "via" || args[i] == "dev" {
			want[args[i]] = args[i+1]
		}
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 {
			continue
		}
		if f[0] == "blackhole" && len(f) > 1 && f[1] == dst && args[0] == "blackhole" {
			return true
		}
		if f[0] != dst {
			continue
		}
		ok := true
		for k, v := range want {
			found := false
			for i := 0; i+1 < len(f); i++ {
				if f[i] == k && f[i+1] == v {
					found = true
				}
			}
			ok = ok && found
		}
		if ok {
			return true
		}
	}
	return false
}

func clearPrioRange(lo, hi int) {
	out, err := exec.Command("ip", "-4", "rule", "show").Output()
	if err != nil {
		return
	}
	for _, l := range strings.Split(string(out), "\n") {
		p, _, ok := strings.Cut(strings.TrimSpace(l), ":")
		if !ok {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < lo || n > hi {
			continue
		}
		_ = ipRun("-4", "rule", "del", "priority", strconv.Itoa(n))
	}
}
