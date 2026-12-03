package apply

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ashayesteh86/MahanRouter/internal/config"
	"github.com/ashayesteh86/MahanRouter/internal/render"
)

// In hosted mode there is no systemd and no networkd. The agent itself
// runs the tunnel programs and keeps the policy routing rules and tables
// in place.

type hostedProc struct {
	spec   render.HostedProc
	sig    string
	stop   chan struct{}
	done   chan struct{}
	mu     sync.Mutex
	state  string // "active", "activating", "failed"
	since  time.Time
	log    []string
	cmd    *exec.Cmd
	stopCh sync.Once
}

func (p *hostedProc) addLog(line string) {
	p.mu.Lock()
	p.log = append(p.log, time.Now().UTC().Format("2006-01-02T15:04:05Z ")+line)
	if len(p.log) > 200 {
		p.log = p.log[len(p.log)-200:]
	}
	p.mu.Unlock()
}

type hostedRuntime struct {
	mu       sync.Mutex
	procs    map[string]*hostedProc
	policies []render.HostedPolicy
	started  bool
	log      *slog.Logger
}

var hostedRT = &hostedRuntime{procs: map[string]*hostedProc{}}

// HostedBinDir is where tunnel programs are looked for first (the agent's
// own directory by default), before PATH.
var HostedBinDir = func() string {
	if exe, err := os.Executable(); err == nil {
		return filepath.Dir(exe)
	}
	return ""
}()

func hostedBin(name string) (string, error) {
	if HostedBinDir != "" {
		p := filepath.Join(HostedBinDir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return exec.LookPath(name)
}

// HostedSync makes the running tunnel programs, the policy routing and
// any addresses the panel owns on host interfaces match the config. It
// is safe to call again and again.
func (a *Applier) HostedSync(c *config.Config) {
	a.HostedSyncAddresses(c)
	a.HostedSyncWiFi(c)
	a.HostedSyncCellular(c)
	hostedSetWAN(c)
	a.HostedSyncTables(c)
	rt := hostedRT
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.log = a.Log
	want := map[string]bool{}
	for _, spec := range render.HostedProcs(c) {
		want[spec.Name] = true
		if spec.Name == render.HostedDnsmasqName {
			killForeignDnsmasq() // free ports 53/67 before ours starts
		}
		conf := a.full(spec.Conf)
		data, _ := os.ReadFile(conf)
		h := sha256.Sum256(append([]byte(spec.Bin+"\x00"), data...))
		sig := hex.EncodeToString(h[:])
		if p := rt.procs[spec.Name]; p != nil {
			if p.sig == sig {
				continue
			}
			p.halt()
		}
		p := &hostedProc{spec: spec, sig: sig, stop: make(chan struct{}), done: make(chan struct{}), state: "activating", since: time.Now()}
		rt.procs[spec.Name] = p
		go p.run(conf, a.Log)
	}
	for name, p := range rt.procs {
		if !want[name] {
			p.halt()
			delete(rt.procs, name)
		}
	}
	rt.setPolicies(render.HostedPolicies(c))
	if !rt.started {
		rt.started = true
		go rt.watch()
	}
}

// HostedStop stops every tunnel program and removes the policy routing
// (agent shutdown).
func HostedStop() {
	rt := hostedRT
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for name, p := range rt.procs {
		p.halt()
		delete(rt.procs, name)
	}
	rt.setPolicies(nil)
}

// HostedProcState is the state of a tunnel program for the status API:
// a systemd-like word and its last output lines.
func HostedProcState(name string) (state string, log []string) {
	rt := hostedRT
	rt.mu.Lock()
	p := rt.procs[name]
	rt.mu.Unlock()
	if p == nil {
		return "inactive", []string{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	n := len(p.log)
	if n > 30 {
		n = 30
	}
	return p.state, append([]string{}, p.log[len(p.log)-n:]...)
}

func (p *hostedProc) set(state string) {
	p.mu.Lock()
	p.state, p.since = state, time.Now()
	p.mu.Unlock()
}

// run keeps the program running until halt: a program that exits is
// started again after 5 seconds.
func (p *hostedProc) run(conf string, log *slog.Logger) {
	defer close(p.done)
	for {
		bin, err := hostedBin(p.spec.Bin)
		if err != nil {
			p.addLog(fmt.Sprintf("program %q not found next to the agent or in PATH", p.spec.Bin))
			p.set("failed")
		} else {
			cmd := exec.Command(bin, append(append([]string{}, p.spec.Args...), conf)...)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			pr, pw := io.Pipe()
			cmd.Stdout, cmd.Stderr = pw, pw
			go func() {
				sc := bufio.NewScanner(pr)
				sc.Buffer(make([]byte, 64*1024), 64*1024)
				for sc.Scan() {
					p.addLog(sc.Text())
				}
				_, _ = io.Copy(io.Discard, pr)
			}()
			if err := cmd.Start(); err != nil {
				p.addLog("start: " + err.Error())
				p.set("failed")
				pw.Close()
			} else {
				p.mu.Lock()
				p.cmd, p.state, p.since = cmd, "active", time.Now()
				p.mu.Unlock()
				if log != nil {
					log.Info("hosted: tunnel program started", "name", p.spec.Name, "program", bin, "pid", cmd.Process.Pid)
				}
				err := cmd.Wait()
				pw.Close()
				p.mu.Lock()
				p.cmd = nil
				p.mu.Unlock()
				select {
				case <-p.stop:
					p.set("inactive")
					return
				default:
				}
				p.addLog(fmt.Sprintf("exited (%v); starting again in 5 seconds", err))
				p.set("failed")
				if log != nil {
					log.Warn("hosted: tunnel program exited", "name", p.spec.Name, "err", err)
				}
			}
		}
		select {
		case <-p.stop:
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// halt stops the program: SIGTERM, then SIGKILL after 5 seconds.
func (p *hostedProc) halt() {
	p.stopCh.Do(func() { close(p.stop) })
	p.mu.Lock()
	cmd := p.cmd
	p.mu.Unlock()
	if cmd != nil && cmd.Process != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
	}
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
		if cmd != nil && cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		<-p.done
	}
}

// ---- policy routing ----

// Rule priorities and tables of hosted policy routes: priority 10000+i,
// table 1000+i (render.PolicyTable).
const (
	hostedRulePrioMin = 10000
	hostedRulePrioMax = 10999
)

func ipRun(args ...string) error {
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("ip %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// clearHostedRouting removes every rule in our priority range and empties
// the tables they pointed at.
func clearHostedRouting() {
	out, err := exec.Command("ip", "-4", "rule", "show").Output()
	if err != nil {
		return
	}
	for _, l := range strings.Split(string(out), "\n") {
		prio, rest, ok := strings.Cut(l, ":")
		n, err := strconv.Atoi(strings.TrimSpace(prio))
		if !ok || err != nil || n < hostedRulePrioMin || n > hostedRulePrioMax {
			continue
		}
		_ = ipRun("-4", "rule", "del", "priority", strconv.Itoa(n))
		f := strings.Fields(rest)
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "lookup" {
				_ = exec.Command("ip", "-4", "route", "flush", "table", f[i+1]).Run()
			}
		}
	}
}

// setPolicies replaces the rules and tables. Called with rt.mu held.
func (rt *hostedRuntime) setPolicies(pols []render.HostedPolicy) {
	same := len(pols) == len(rt.policies)
	for i := 0; same && i < len(pols); i++ {
		same = pols[i] == rt.policies[i]
	}
	if same && rt.started {
		return
	}
	clearHostedRouting()
	rt.policies = pols
	for i, p := range pols {
		if err := ipRun("-4", "rule", "add", "fwmark", fmt.Sprintf("0x%x/0x%x", p.Mark, render.PolicyMarkMask), "lookup", strconv.Itoa(p.Table), "priority", strconv.Itoa(hostedRulePrioMin+i)); err != nil && rt.log != nil {
			rt.log.Warn("hosted: policy rule", "err", err)
		}
		if p.BlockIfDown {
			// Kill switch: with the tunnel down this route is what is left.
			if err := ipRun("-4", "route", "replace", "unreachable", "default", "table", strconv.Itoa(p.Table), "metric", "4096"); err != nil && rt.log != nil {
				rt.log.Warn("hosted: kill switch route", "err", err)
			}
		}
	}
	rt.ensureRoutes()
}

// ensureRoutes points each policy table at its tunnel when the tunnel
// interface exists. A tunnel program that restarts makes a new interface,
// and the kernel drops the routes of the old one. Called with rt.mu held.
func (rt *hostedRuntime) ensureRoutes() {
	for _, p := range rt.policies {
		if _, err := os.Stat(filepath.Join("/sys/class/net", p.Interface)); err != nil {
			continue
		}
		// Replies come in through the tunnel from addresses whose route
		// back is the WAN: strict reverse-path filtering would drop them.
		_ = os.WriteFile(filepath.Join("/proc/sys/net/ipv4/conf", p.Interface, "rp_filter"), []byte("2\n"), 0o644)
		out, _ := exec.Command("ip", "-4", "route", "show", "table", strconv.Itoa(p.Table)).Output()
		if strings.Contains(string(out), "default dev "+p.Interface+" ") || strings.HasSuffix(strings.TrimSpace(string(out)), "default dev "+p.Interface) {
			continue
		}
		if err := ipRun("-4", "route", "replace", "default", "dev", p.Interface, "table", strconv.Itoa(p.Table)); err == nil && rt.log != nil {
			rt.log.Info("hosted: policy route in place", "interface", p.Interface, "table", p.Table)
		}
	}
}

func (rt *hostedRuntime) watch() {
	for range time.Tick(3 * time.Second) {
		rt.mu.Lock()
		rt.ensureRoutes()
		if rt.procs[render.HostedDnsmasqName] != nil {
			killForeignDnsmasq()
		}
		rt.mu.Unlock()
		wifiKeep()
		wanKeep()
		tablesKeep()
	}
}

// killForeignDnsmasq stops every dnsmasq that is not ours. The host
// firmware's LAN manager starts its own (with its own config file) and
// restarts it when it finds none running; while ours runs, the two would
// fight over the DHCP and DNS ports.
func killForeignDnsmasq() {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		comm, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		if err != nil || strings.TrimSpace(string(comm)) != "dnsmasq" {
			continue
		}
		cmdline, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if strings.Contains(string(cmdline), render.HostedDnsmasqConf) {
			continue
		}
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}
