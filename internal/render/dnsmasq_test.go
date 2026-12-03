package render

import (
	"strings"
	"testing"

	"github.com/ashayesteh86/MahanRouter/internal/config"
)

func TestDnsmasqHosted(t *testing.T) {
	config.Hosted = true
	t.Cleanup(func() { config.Hosted = false })
	c, err := config.Parse([]byte(`
version: 1
system: { hostname: m }
interfaces:
  - { name: br0, type: system, addressing: static, addresses: [192.168.70.1/24] }
interface_lists: { LAN: [br0] }
dhcp_servers:
  - interface: br0
    pools: [192.168.70.100-192.168.70.200]
    lease_time: 2h
    domain: lan
    static_leases: [{ mac: "AA:BB:CC:DD:EE:FF", address: 192.168.70.50, hostname: nas }]
dns:
  enabled: true
  listen_on: [br0]
  forwarders: [1.1.1.1, "9.9.9.9:5353"]
  static_hosts: { router.lan: 192.168.70.1 }
`))
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(c); err != nil {
		t.Fatalf("hosted DHCP+DNS should validate: %v", err)
	}
	conf, ok := Dnsmasq(c)
	if !ok {
		t.Fatal("dnsmasq not wanted")
	}
	for _, want := range []string{
		"interface=br0",
		"no-resolv",
		"server=1.1.1.1",
		"server=9.9.9.9#5353",
		"address=/router.lan/192.168.70.1",
		"dhcp-range=set:mr0,192.168.70.100,192.168.70.200,255.255.255.0,7200s",
		"dhcp-option=tag:mr0,option:router,192.168.70.1",
		"dhcp-option=tag:mr0,option:dns-server,192.168.70.1",
		"dhcp-option=tag:mr0,option:domain-name,lan",
		"dhcp-host=aa:bb:cc:dd:ee:ff,192.168.70.50,nas",
		"dhcp-leasefile=" + HostedDnsmasqLeases,
	} {
		if !strings.Contains(conf, want+"\n") {
			t.Errorf("missing %q in:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, "port=0") {
		t.Error("DNS is on; port=0 must not be there")
	}
	procs := HostedProcs(c)
	if len(procs) != 1 || procs[0].Bin != "dnsmasq" || procs[0].Conf != HostedDnsmasqConf {
		t.Fatalf("procs = %+v", procs)
	}

	// DHCP only: DNS off, DNS option falls back to nothing (no forwarders).
	c.DNS = config.DNS{}
	conf, _ = Dnsmasq(c)
	if !strings.Contains(conf, "port=0\n") {
		t.Errorf("DHCP only must turn DNS off:\n%s", conf)
	}

	// Neither: no dnsmasq.
	c.DHCPServers = nil
	if _, ok := Dnsmasq(c); ok {
		t.Error("nothing configured, dnsmasq still wanted")
	}
	if len(HostedProcs(c)) != 0 {
		t.Error("nothing configured, still a program")
	}
}
