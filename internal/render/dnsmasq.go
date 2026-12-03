package render

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ashayesteh86/MahanRouter/internal/config"
)

// Hosted mode DHCP server and DNS forwarder: one dnsmasq run by the agent.
// Host firmwares built on OpenWrt ship dnsmasq already, so nothing has to
// be added to them; the vendor's own copy (started by its LAN manager with
// another config file) is stopped by the agent while ours is wanted.
const (
	HostedDnsmasqConf   = HostedDir + "/dnsmasq.conf"
	HostedDnsmasqLeases = "/tmp/mahan-dhcp.leases"
	// HostedDnsmasqName is the name the agent gives the program in its
	// status list (next to the tunnel programs, which use interface names).
	HostedDnsmasqName = "dhcp-dns"
	// HostedDefaultResolv is where OpenWrt-based firmwares write the DNS
	// servers of the WAN link; used when the config names no forwarders.
	HostedDefaultResolv = "/tmp/resolv.conf.d/resolv.conf.auto"
)

// hostedDnsmasqWanted reports whether the config needs dnsmasq at all.
func hostedDnsmasqWanted(c *config.Config) bool {
	if c.DNS.Enabled {
		return true
	}
	for _, d := range c.DHCPServers {
		if !d.Disabled {
			return true
		}
	}
	return false
}

// Dnsmasq renders the hosted DHCP + DNS config. The second value is false
// when neither is configured.
func Dnsmasq(c *config.Config) (string, bool) {
	if !hostedDnsmasqWanted(c) {
		return "", false
	}
	var w strings.Builder
	fmt.Fprintf(&w, "# %s\n", Header)
	w.WriteString("user=root\n")
	w.WriteString("bind-dynamic\n")
	w.WriteString("no-hosts\n")
	w.WriteString("dhcp-leasefile=" + HostedDnsmasqLeases + "\n")

	// Interfaces: every interface that has a DHCP server or DNS listens.
	ifaces := map[string]bool{}
	for _, d := range c.DHCPServers {
		if !d.Disabled {
			ifaces[d.Interface] = true
		}
	}
	d := c.DNS
	if d.Enabled {
		for _, l := range d.ListenOn {
			ifaces[l] = true
		}
	}
	for _, n := range sortedKeys(ifaces) {
		w.WriteString("interface=" + n + "\n")
	}

	// DNS. dnsmasq cannot turn DNS off on one interface only, so with DNS
	// on it answers on every interface listed above (the DHCP ones too).
	if !d.Enabled {
		w.WriteString("port=0\n")
	} else {
		if len(d.Forwarders) > 0 {
			w.WriteString("no-resolv\n")
			for _, f := range d.Forwarders {
				w.WriteString("server=" + dnsmasqServer(f) + "\n")
			}
		} else {
			w.WriteString("resolv-file=" + HostedDefaultResolv + "\n")
		}
		size := 1000
		if d.CacheSizeMB > 0 {
			// dnsmasq counts names, not bytes; ~100 names per megabyte is
			// a rough fit for typical answers.
			size = d.CacheSizeMB * 100
			if size > 10000 {
				size = 10000
			}
		}
		fmt.Fprintf(&w, "cache-size=%d\n", size)
		w.WriteString("domain-needed\nbogus-priv\n")
		hosts := make([]string, 0, len(d.StaticHosts))
		for h := range d.StaticHosts {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		for _, h := range hosts {
			w.WriteString("address=/" + h + "/" + d.StaticHosts[h] + "\n")
		}
	}

	// DHCP.
	for i, s := range c.DHCPServers {
		if s.Disabled {
			continue
		}
		ifc := c.Interface(s.Interface)
		if ifc == nil {
			continue
		}
		subnet, err := config.InterfaceSubnet4(ifc)
		if err != nil {
			continue
		}
		self, _ := config.InterfaceAddr4(ifc)
		tag := fmt.Sprintf("mr%d", i)
		lease := "12h"
		if s.LeaseTime != "" {
			if dur, err := time.ParseDuration(s.LeaseTime); err == nil {
				lease = fmt.Sprintf("%ds", int(dur.Seconds()))
			}
		}
		mask := prefixMask4(subnet.Bits())
		for _, p := range s.Pools {
			a, z, _ := strings.Cut(p, "-")
			fmt.Fprintf(&w, "dhcp-range=set:%s,%s,%s,%s,%s\n", tag, strings.TrimSpace(a), strings.TrimSpace(z), mask, lease)
		}
		gw := s.Gateway
		if gw == "" {
			gw = self.String()
		}
		fmt.Fprintf(&w, "dhcp-option=tag:%s,option:router,%s\n", tag, gw)
		dns := s.DNSServers
		if len(dns) == 0 && d.Enabled && contains(d.ListenOn, s.Interface) {
			dns = []string{self.String()}
		}
		if len(dns) == 0 {
			dns = forwarderIPs(d.Forwarders)
		}
		if len(dns) > 0 {
			fmt.Fprintf(&w, "dhcp-option=tag:%s,option:dns-server,%s\n", tag, strings.Join(dns, ","))
		}
		if s.Domain != "" {
			fmt.Fprintf(&w, "dhcp-option=tag:%s,option:domain-name,%s\n", tag, s.Domain)
		}
		for _, l := range s.StaticLeases {
			line := "dhcp-host=" + strings.ToLower(l.MAC) + "," + l.Address
			if l.Hostname != "" {
				line += "," + l.Hostname
			}
			w.WriteString(line + "\n")
		}
	}
	for _, s := range c.DHCPServers {
		if !s.Disabled {
			w.WriteString("dhcp-authoritative\n")
			break
		}
	}
	return w.String(), true
}

// dnsmasqServer turns a forwarder (ip, ip:port, ip#port) into dnsmasq's
// server= form (ip or ip#port).
func dnsmasqServer(f string) string {
	f = strings.TrimSpace(f)
	if strings.Contains(f, "#") {
		return f
	}
	if strings.HasPrefix(f, "[") { // [v6]:port
		if host, port, ok := strings.Cut(strings.TrimPrefix(f, "["), "]:"); ok {
			return host + "#" + port
		}
		return strings.Trim(f, "[]")
	}
	if strings.Count(f, ":") == 1 { // v4:port
		host, port, _ := strings.Cut(f, ":")
		return host + "#" + port
	}
	return f
}

// forwarderIPs keeps only the addresses of the forwarders (for the DHCP
// DNS option, which cannot carry a port).
func forwarderIPs(fw []string) []string {
	var out []string
	for _, f := range fw {
		host := strings.Split(dnsmasqServer(f), "#")[0]
		if !strings.Contains(host, ":") { // IPv4 only in the DHCPv4 option
			out = append(out, host)
		}
	}
	return out
}

func prefixMask4(bits int) string {
	var m uint32
	if bits > 0 {
		m = ^uint32(0) << (32 - bits)
	}
	return fmt.Sprintf("%d.%d.%d.%d", m>>24, m>>16&0xff, m>>8&0xff, m&0xff)
}
