package apply

import (
	"net"
	"os/exec"
	"sort"
	"strconv"
	"strings"

	"github.com/ashayesteh86/MahanRouter/internal/config"
)

// HostedSyncAddresses makes the IPv4 addresses on each "system" interface
// match the config. A system interface with no addresses in the config is
// left to the host firmware; one with addresses becomes Mahan Router's
// (the host firmware's address on that interface is replaced with ours).
// IPv6 is not touched; the host still owns link-local and any ULA/global
// address it sets.
//
// When the Tozed/MediaTek `mdlcfg` tool is on PATH, the same addresses
// are also written there so the vendor's own LAN manager agrees with us
// across reboots. On platforms without `mdlcfg` the agent re-asserts the
// address at every HostedSync (and the replacement tzproc's fallback at
// boot puts the last known LAN address back if lan_mgr brings br0 up
// with the wrong one).
func (a *Applier) HostedSyncAddresses(c *config.Config) {
	lanIndex := 0
	for i := range c.Interfaces {
		ifc := &c.Interfaces[i]
		if ifc.Type != config.IfSystem {
			continue
		}
		if ifc.Addressing != config.AddrStatic || len(ifc.Addresses) == 0 {
			continue
		}
		if strings.HasSuffix(ifc.Name, "+") {
			continue // a wildcard family, not one interface
		}
		if !interfacePresent(ifc.Name) {
			continue
		}
		want := sortedIPv4CIDRs(ifc.Addresses)
		if len(want) == 0 {
			continue
		}
		have := sortedIPv4CIDRs(readIPv4Addresses(ifc.Name))
		if !equalStrings(want, have) {
			applyIPv4Addresses(ifc.Name, want)
			if a.Log != nil {
				a.Log.Info("hosted: addresses set", "iface", ifc.Name, "addresses", want)
			}
		}
		mdlcfgPersistLAN(lanIndex, want[0])
		lanIndex++
	}
}

func interfacePresent(name string) bool {
	return exec.Command("ip", "link", "show", "dev", name).Run() == nil
}

func readIPv4Addresses(iface string) []string {
	out, err := exec.Command("ip", "-4", "-o", "addr", "show", "dev", iface).Output()
	if err != nil {
		return nil
	}
	var addrs []string
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		fields := strings.Fields(line)
		for j, f := range fields {
			if f == "inet" && j+1 < len(fields) {
				addrs = append(addrs, fields[j+1])
			}
		}
	}
	return addrs
}

func applyIPv4Addresses(iface string, want []string) {
	// Flush existing IPv4 (leaves IPv6 alone), then add each requested
	// address. Doing this in one shot keeps the switch atomic from the
	// kernel's point of view — the interface briefly has no IPv4 between
	// flush and the first add, which is the same behaviour as a `netplan
	// apply` or `ifup -a` on a changed IP.
	_ = exec.Command("ip", "-4", "addr", "flush", "dev", iface).Run()
	for _, addr := range want {
		_ = exec.Command("ip", "addr", "add", addr, "dev", iface).Run()
	}
	_ = exec.Command("ip", "link", "set", iface, "up").Run()
}

func sortedIPv4CIDRs(in []string) []string {
	var out []string
	for _, s := range in {
		ip, _, err := net.ParseCIDR(strings.TrimSpace(s))
		if err != nil || ip.To4() == nil {
			continue
		}
		out = append(out, strings.TrimSpace(s))
	}
	sort.Strings(out)
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// mdlcfgPersistLAN writes the LAN address and mask into Tozed's config
// store so the vendor's lan_mgr reads them at the next boot. index is 0
// for the first LAN entry, 1 for the second, and so on; the vendor uses
// unindexed names for the first LAN and "_<n>" suffixes for extras
// (USR_DHCP_LAN_IP, USR_DHCP_LAN_IP_1, ...). It is a no-op on platforms
// where `mdlcfg` is not installed.
func mdlcfgPersistLAN(index int, cidr string) {
	bin, err := exec.LookPath("mdlcfg")
	if err != nil {
		return
	}
	ipStr, maskStr, ok := splitCIDR(cidr)
	if !ok {
		return
	}
	ipKey, maskKey := "USR_DHCP_LAN_IP", "USR_DHCP_SUBNET_MASK"
	if index > 0 {
		suffix := "_" + strconv.Itoa(index)
		ipKey += suffix
		maskKey += suffix
	}
	_ = exec.Command(bin, "-a", ipKey+"="+ipStr).Run()
	_ = exec.Command(bin, "-a", maskKey+"="+maskStr).Run()
	_ = exec.Command(bin, "-c").Run() // save to flash
}

func splitCIDR(cidr string) (ip, mask string, ok bool) {
	addr, netw, err := net.ParseCIDR(cidr)
	if err != nil || addr.To4() == nil {
		return "", "", false
	}
	return addr.String(), net.IP(netw.Mask).String(), true
}
