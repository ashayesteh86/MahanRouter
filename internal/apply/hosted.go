package apply

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/ashayesteh86/MahanRouter/internal/config"
	"github.com/ashayesteh86/MahanRouter/internal/render"
)

// Hosted mode: the firewall is iptables chains of our own next to the
// host firmware's rules. See render/iptables.go.

var hostedMu sync.Mutex // one change of the jumps at a time

type iptFamily struct{ tool, restore, file string }

// hostedFamilies are the iptables programs present on this system.
func hostedFamilies() []iptFamily {
	var out []iptFamily
	for _, f := range []iptFamily{
		{"iptables", "iptables-restore", render.IptablesV4},
		{"ip6tables", "ip6tables-restore", render.IptablesV6},
	} {
		if _, err := exec.LookPath(f.restore); err == nil {
			out = append(out, f)
		}
	}
	return out
}

// precheckHosted lets iptables-restore read the new rules without loading
// them. Rules that use address lists are not checked this way: their sets
// only exist after the load.
func (a *Applier) precheckHosted(b render.Bundle, tmp string) (errs []error) {
	for _, f := range hostedFamilies() {
		file, ok := b[f.file]
		if !ok || strings.Contains(file.Content, "-set ") {
			continue
		}
		p := filepath.Join(tmp, filepath.Base(f.file))
		if err := os.WriteFile(p, []byte(file.Content), 0o600); err != nil {
			return []error{err}
		}
		if out, err := exec.Command(f.restore, "--test", "--noflush", p).CombinedOutput(); err != nil {
			errs = append(errs, fmt.Errorf("%s rejected the rules: %s", f.restore, strings.TrimSpace(string(out))))
		}
	}
	return errs
}

// reloadHosted loads address lists and rules, puts the jumps in place and
// removes helper chains and sets the new config no longer has.
func (a *Applier) reloadHosted(c *config.Config) error {
	var errs []error
	if _, err := exec.LookPath("ipset"); err == nil {
		errs = append(errs, a.run("ipset", "restore", "-f", a.full(render.IpsetFile)))
	} else if len(render.IpsetNames(c)) > 0 {
		errs = append(errs, errors.New("address lists need the ipset program, which this system does not have"))
	}
	for _, f := range hostedFamilies() {
		if err := a.run(f.restore, "--noflush", "-w", "5", a.full(f.file)); err != nil {
			errs = append(errs, err)
			continue
		}
		a.hostedCleanChains(f)
	}
	errs = append(errs, a.EnsureHostedJumps())
	a.hostedCleanSets(c)
	return errors.Join(errs...)
}

// EnsureHostedJumps makes each built-in chain start with the jump into
// ours. The host firmware may rebuild its chains at any time (a WAN that
// comes up, a setting changed in its own panel), so the agent calls this
// regularly as well as after every load.
func (a *Applier) EnsureHostedJumps() error {
	hostedMu.Lock()
	defer hostedMu.Unlock()
	var errs []error
	for _, f := range hostedFamilies() {
		for _, j := range render.HostedJumps {
			want := fmt.Sprintf("-A %s -j %s", j.From, j.To)
			out, err := exec.Command(f.tool, "-w", "5", "-t", j.Table, "-S", j.From).Output()
			if err != nil {
				continue // this table does not exist here (IPv6 NAT, for example)
			}
			first, count := "", 0
			for _, l := range strings.Split(string(out), "\n") {
				if !strings.HasPrefix(l, "-A ") {
					continue
				}
				if first == "" {
					first = strings.TrimSpace(l)
				}
				if strings.TrimSpace(l) == want {
					count++
				}
			}
			if first == want && count == 1 {
				continue
			}
			for ; count > 0; count-- {
				_ = a.run(f.tool, "-w", "5", "-t", j.Table, "-D", j.From, "-j", j.To)
			}
			if err := a.run(f.tool, "-w", "5", "-t", j.Table, "-I", j.From, "1", "-j", j.To); err != nil {
				errs = append(errs, err)
			} else if a.Log != nil {
				a.Log.Info("hosted firewall: jump put in place", "tool", f.tool, "table", j.Table, "chain", j.From)
			}
		}
	}
	return errors.Join(errs...)
}

// hostedCleanChains deletes helper chains the loaded file does not declare.
func (a *Applier) hostedCleanChains(f iptFamily) {
	data, err := os.ReadFile(a.full(f.file))
	if err != nil {
		return
	}
	declared := map[string]bool{}
	for _, l := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(l, ":") {
			declared[strings.Fields(l[1:])[0]] = true
		}
	}
	for _, table := range []string{"mangle", "filter", "nat"} {
		out, err := exec.Command(f.tool, "-w", "5", "-t", table, "-S").Output()
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(out), "\n") {
			name, ok := strings.CutPrefix(l, "-N ")
			name = strings.TrimSpace(name)
			if !ok || !strings.HasPrefix(name, render.HostedPrefix+"X_") || declared[name] {
				continue
			}
			_ = a.run(f.tool, "-w", "5", "-t", table, "-F", name)
			_ = a.run(f.tool, "-w", "5", "-t", table, "-X", name)
		}
	}
}

// hostedCleanSets destroys our sets of address lists that are gone.
func (a *Applier) hostedCleanSets(c *config.Config) {
	out, err := exec.Command("ipset", "list", "-n").Output()
	if err != nil {
		return
	}
	want := render.IpsetNames(c)
	for _, n := range strings.Fields(string(out)) {
		if (strings.HasPrefix(n, "mr_") || strings.HasPrefix(n, "mrp_")) && !want[n] {
			_ = a.run("ipset", "destroy", n)
		}
	}
}

// RemoveHosted takes everything hosted mode put into the firewall out
// again: jumps, chains and sets. Used by `mahan-agent -platform hosted
// -remove` before an uninstall.
func (a *Applier) RemoveHosted() {
	clearHostedRouting()
	clearPrioRange(tablePrioMin, tablePrioMax) // routing tables' rules
	for _, f := range hostedFamilies() {
		for _, j := range render.HostedJumps {
			for i := 0; i < 4; i++ {
				if exec.Command(f.tool, "-w", "5", "-t", j.Table, "-D", j.From, "-j", j.To).Run() != nil {
					break
				}
			}
		}
		for _, table := range []string{"mangle", "filter", "nat"} {
			out, err := exec.Command(f.tool, "-w", "5", "-t", table, "-S").Output()
			if err != nil {
				continue
			}
			var chains []string
			for _, l := range strings.Split(string(out), "\n") {
				if name, ok := strings.CutPrefix(l, "-N "); ok && strings.HasPrefix(name, render.HostedPrefix) {
					chains = append(chains, strings.TrimSpace(name))
				}
			}
			for _, n := range chains {
				_ = exec.Command(f.tool, "-w", "5", "-t", table, "-F", n).Run()
			}
			for _, n := range chains {
				_ = exec.Command(f.tool, "-w", "5", "-t", table, "-X", n).Run()
			}
		}
	}
	if out, err := exec.Command("ipset", "list", "-n").Output(); err == nil {
		for _, n := range strings.Fields(string(out)) {
			if strings.HasPrefix(n, "mr_") || strings.HasPrefix(n, "mrp_") {
				_ = exec.Command("ipset", "destroy", n).Run()
			}
		}
	}
}

// hostedFirewallMissing reports that our chains are not loaded although
// the rule files are in place: the device restarted but the files stayed,
// or something flushed the tables.
func hostedFirewallMissing() bool {
	for _, f := range hostedFamilies() {
		if exec.Command(f.tool, "-w", "5", "-t", "filter", "-S", "MR_INPUT").Run() != nil {
			return true
		}
	}
	return false
}
