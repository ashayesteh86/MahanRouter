package render

import (
	"fmt"
	"strings"
	"testing"

	"github.com/ashayesteh86/MahanRouter/internal/config"
)

func TestHostedMangle(t *testing.T) {
	config.Hosted = true
	t.Cleanup(func() { config.Hosted = false })
	c, err := config.Parse([]byte(`
version: 1
system: { hostname: m }
interfaces:
  - { name: br0, type: system, addressing: static, addresses: [192.168.70.1/24] }
  - { name: "ccmni+", type: system }
interface_lists: { LAN: [br0], WAN: ["ccmni+"] }
routing_tables: [{ name: via-vpn }]
routes:
  - { dst: 0.0.0.0/0, interface: "ccmni+", routing_table: via-vpn }
firewall:
  mangle:
    - { chain: prerouting, in_interface: br0, connection_state: new, connection_mark: no-mark, per_connection_classifier: "both-addresses:2/0", action: mark-connection, new_connection_mark: line1 }
    - { chain: prerouting, in_interface: br0, connection_state: new, connection_mark: no-mark, per_connection_classifier: "both-addresses:2/1", action: mark-connection, new_connection_mark: line2 }
    - { chain: prerouting, connection_mark: line2, action: mark-routing, new_routing_mark: via-vpn, passthrough: false }
    - { chain: postrouting, protocol: udp, dst_port: "53", action: change-dscp, new_dscp: 46 }
    - { chain: postrouting, out_interface: "ccmni+", action: change-ttl, new_ttl: 65 }
    - { chain: forward, protocol: tcp, action: change-mss, new_mss: clamp-to-pmtu }
    - { chain: prerouting, protocol: tcp, tcp_flags: "syn,!ack", packet_size: "0-100", dst_address_type: "!local", action: mark-packet, new_packet_mark: small-syn }
`))
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(c); err != nil {
		t.Fatalf("hosted mangle should validate: %v", err)
	}
	v4, err := Iptables(c, "ip")
	if err != nil {
		t.Fatal(err)
	}
	mk, _ := newMarks(c)
	l1, l2 := mk.conn["line1"], mk.conn["line2"]
	want := []string{
		"-A MR_MANGLE_PRE -j MR_M_PRE\n",
		"-A MR_M_PRE -m conntrack --ctstate NEW -m statistic --mode nth --every 2 --packet 0 -i br0 -m conntrack --ctstate NEW -m connmark --mark 0x0 -m comment --comment \"m0\" -j CONNMARK --set-mark 0x" + fmt.Sprintf("%x", l1),
		"-A MR_M_PRE -m conntrack --ctstate NEW -m statistic --mode nth --every 2 --packet 1 -i br0 -m conntrack --ctstate NEW -m connmark --mark 0x0 -m comment --comment \"m1\" -j CONNMARK --set-mark 0x" + fmt.Sprintf("%x", l2),
		"-A MR_M_PRE -m connmark --mark 0x" + fmt.Sprintf("%x", l2) + " -g MR_X_v4_m2\n",
		"-A MR_X_v4_m2 -m comment --comment \"m2\" -j MARK --set-xmark 0x1000/0xff000\n",
		"-A MR_M_POST -p udp --dport 53 -m comment --comment \"m3\" -j DSCP --set-dscp 46\n",
		"-A MR_M_POST -o ccmni+ -m comment --comment \"m4\" -j TTL --ttl-set 65\n",
		"-A MR_M_FWD -p tcp --tcp-flags SYN,RST SYN -m comment --comment \"m5\" -j TCPMSS --clamp-mss-to-pmtu\n",
		"-A MR_M_PRE -p tcp --tcp-flags SYN,ACK SYN -m length --length 0:100 -m addrtype ! --dst-type LOCAL -m comment --comment \"m6\" -j MARK --set-xmark 0x1/0xfff\n",
		":MR_X_v4_m2 - [0:0]\n",
	}
	for _, w := range want {
		if !strings.Contains(v4, w) {
			t.Errorf("iptables.v4 lacks %q", w)
		}
	}
	if t.Failed() {
		t.Log(v4)
	}
	v6, _ := Iptables(c, "ip6")
	if !strings.Contains(v6, "-j HL --hl-set 65") || strings.Contains(v6, "TTL --ttl-set") {
		t.Errorf("IPv6 TTL rule:\n%s", v6)
	}
}
