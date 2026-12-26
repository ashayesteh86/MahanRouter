# Status (2026-12-26, version 0.9.0)

## Built and tested

| Area | What | Tested how |
|---|---|---|
| Config model | Strict YAML schema v1; full validation that reports every problem at once | unit tests |
| Interfaces | ethernet (rename by MAC), VLAN, bridge (STP), bond (802.3ad etc.), dummy loopback, PPPoE client (pppd), WireGuard (networkd), MTU, disable | render tests; networkd files **not yet loaded by a real networkd** |
| Addressing | static, DHCP client (route metric, use DNS) | render tests |
| Routing | static routes (gateway/interface/blackhole/metric); OSPFv2 and BGP via FRR | `frr.conf` accepted by FRR 9.1 `vtysh -C`; no live adjacency test |
| Firewall | input/forward/output with policy, address lists (v4+v6, static+dynamic with timeout), interface lists, conn state, NAT state, ports, log, counters | `nft -c` + live traffic in the netns lab |
| NAT | masquerade, src-nat, dst-nat (port forward), redirect | netns lab |
| Mangle | prerouting/input/forward/output/postrouting; mark-connection, mark-packet, mark-routing (passthrough), change-dscp, change-ttl, change-mss (size or clamp-to-pmtu), accept/drop/return/add-to-list; matchers connection/packet/routing mark (incl. no-mark, !name), DSCP, TCP flags, packet size, src/dst address type, PCC; marks also usable in filter/NAT | render tests + `nft -c` (nft 1.0.9); netns lab with two ISPs: PCC both-addresses-and-ports:2 split 20 connections 10/10, a port always via ISP 2, the router's own traffic re-routed by an output rule, DSCP 46 and MSS 1300 seen on the wire. Not in hosted mode |
| Routing tables | named tables (`routing_tables`), static routes with `routing_table`, ip rules per table | same netns lab |
| QoS | CAKE egress shaping per interface | render test only |
| DHCP server | Kea, pools, static leases, gateway/DNS/domain options | `kea-dhcp4 -t` |
| DNS | Unbound forwarder/cache, static hosts, access control | `unbound-checkconf` |
| NTP | chrony sources + serve to subnets | render only |
| Commit model | Git history, candidate/diff, commit-confirm with auto-rollback (also across restarts), manual rollback, restore on failed apply | unit tests + netns lab |
| API/CLI | REST over Unix socket / TCP+token, `mrctl` | netns lab |
| ISO | Debian 12 live + installer, BIOS + UEFI, open-vm-tools | QEMU (TCG): live boot, port rename to ether1/ether2 on e1000 + vmxnet3, WAN DHCP, Kea lease to a LAN client, NAT to the internet, Unbound; auto-install to disk, then boot from disk on BIOS and UEFI |
| Web panel | HTTPS on the LAN with login, sessions and lockout; dashboard, interfaces, firewall/NAT, DHCP, DNS, static routes, tools, diff/apply (safe mode)/history/rollback, YAML editor, backup download and restore (optional password, AES-256-GCM), panel users; Persian + English | Go unit tests; headless Chromium against a local agent: login, add a dst-nat rule, apply with confirm, confirm, history |
| VPN: WireGuard | Servers with QR client configs, site-to-site peers, live handshake/traffic | real router on VMware: client in a netns reached the LAN, DNS, panel and internet |
| VPN: Rozaneh | Client from a `rozaneh://` link, server with Let's Encrypt or own certificate | real router: client to a lab server; server reached from a lab client (LAN, panel, DNS, internet). Let's Encrypt issuance not tested. |
| VPN: V2Ray (sing-box 1.14.4) | Client from share links (vless/vmess/trojan/ss/hysteria2), server VLESS-Reality or Shadowsocks 2022 | real router: LAN device through a VLESS-Reality tunnel, DNS via tunnel, kill switch; lab client through the router's server |
| VPN: SSTP, L2TP/IPsec, PPTP (pppd, sstpc, xl2tpd, strongSwan; accel-ppp 1.15.0 server) | Clients routed by policy; one server for all three with shared users, sessions list and disconnect, self-signed SSTP certificate, internet-only or LAN access | lab with two routers in QEMU: all three clients against the router's own server in both directions (from LAN and WAN side), L2TP traffic seen only as ESP, LAN device through an SSTP tunnel, delete/disable/change; panel: client created and applied in headless Chromium. Not tried against Windows, iPhone or MikroTik. |
| VPN: OpenVPN (Debian openvpn 2.6) | Clients from a `.ovpn` file or MikroTik-style fields (CA or fingerprint), routed by policy; server for the PPP users on its own subnet, sessions list and disconnect, users' `.ovpn` file, internet-only or LAN access, split tunnel | two-router lab (QEMU): server on TCP and on UDP; three clients (CA, fingerprint, imported `.ovpn`) connect and ping; a disabled user is refused; sessions list and disconnect; internet-only blocks the router and lets internet through; disable/enable/delete, server off/on. Panel: server and both client forms created in headless Chromium. **Not tried against a real MikroTik or the phone apps**; not on a real router yet. |
| VPN: SSH tunnel (sing-box SSH outbound) | Client to any SSH server with password or key, host key pinning, key made in the panel; TCP only, DNS answered through the tunnel; routed by policy | sing-box against an OpenSSH server in containers: password, key, pinned host key, wrong host key refused, DNS through the tunnel, other UDP refused. ISO in QEMU: a LAN device routed through the tunnel (web, DNS), no traffic while the server is down, reconnects when it returns, other devices stay direct. Not tested on the real router or against a server on the internet. |
| VPN: IPsec site-to-site (strongSwan) | Policy-based tunnels with a shared key, IKEv1 and IKEv2, several subnets per side, PFS and proposals to match the other device, answer-only tunnels for peers without a fixed address; firewall, no-NAT and MSS rules made automatically; live state per subnet pair, reconnect, log | ISO in QEMU against strongSwan in a container: IKEv2 and IKEv1 started from either side, PFS, two remote subnets, traffic both ways seen on the wire only as ESP, source addresses kept (no NAT), TCP MSS lowered, nothing leaves unencrypted while the peer is down, reconnects when it returns, access to the router itself only with allow_router, disable and delete clean up. Panel tab in headless Chromium. Not tried against MikroTik, FortiGate or Cisco, or through NAT. |
| VPN: IKEv2 server for phones and laptops (strongSwan, EAP-MSCHAPv2) | Certificate made by the router (own authority) or the user's; PPP server users; own client subnet on the XFRM interface `ppps-ike`, so the internet-only and LAN-access rules apply; split tunnel; sessions list and disconnect; device instructions in the panel | ISO in QEMU with a strongSwan client in a container: login with user name and password against the router-made certificate, wrong password and disabled user refused, internet through the router with LAN and panel blocked, LAN access and split tunnel when allowed, TCP MSS 1360, traffic on the wire only as ESP, disconnect from the panel, server off cleans up; runs next to a site-to-site tunnel and the L2TP/IPsec server. Panel: server set up, user added and certificate downloaded in headless Chromium. Not tried with Windows, iPhone, Mac or Android. |
| VPN: L2TPv3 | Static tunnel (UDP or IP encapsulation), IP address or bridge member | same lab: ping across, port change rebuilds the tunnel |
| Tunnels: GRE, IPIP, 6to4, GREv6 (kernel); EoIP, EoIPv6 (`mahan-eoip`, MikroTik format) | IP addresses; EoIP also as a bridge member; GRE key, EoIP tunnel ID and keepalive; firewall accepts each tunnel from its remote | same two-router lab: all six types ping across (IPv4 and IPv6 underlay), EoIP in a bridge on both sides, 1500-byte frames through EoIP/EoIPv6, keepalive takes the link down and up, disable/enable, wrong tunnel ID or GRE key stops traffic, delete; panel: GRE tunnel created in headless Chromium. **Not tried against a real MikroTik** (header layout from bbonev/eoip, unit-tested only). |
| Mahan Tunnel (own agent + frpc 0.72.1) | Device token enrollment, Ed25519 sign-in, HTTP/HTTPS/TCP services, page with status, expiry and latency, warning for services on the router itself, CGNAT detection, DDNS | **mock server only**, with a real frps: enroll, connect, services, server restart, expired subscription, revoked device, bad, expired and reused tokens; the real unit file behind `output: drop` in a netns lab. The production server, TCP through the client app and a real CGNAT line are not tested |
| Policy routing | All LAN / chosen devices / all except Iranian addresses through a tunnel; DNS via tunnel; kill switch | real router, see above |
| arm64 ISO | `ARCH=arm64`: same system and installer for 64-bit ARM with UEFI (GRUB arm64-efi, accel-ppp and sing-box built for arm64) | QEMU `virt` + AAVMF, emulated: ISO boots through UEFI to the installer, live boot with a LAN client (DHCP, DNS, NAT, panel), install to disk, boot from disk. **Not tried on ARM hardware**; boards without UEFI are not covered. |
| Hosted mode | `mahan-agent -platform hosted`: add-on on a vendor firmware; firewall and NAT with iptables + ipset in chains of its own, `system` interfaces, Rozaneh / V2Ray / SSH tunnel clients run by the agent, policy routes with marks and its own routing tables, config history without git ([HOSTED.md](HOSTED.md)) | network namespace with iptables-legacy; ZLT X28 Pro modem with live traffic from a LAN client (forward accept, address-list block, redirect, port forward, masquerade, unconfirmed commit rolled back, clean removal); WAN-side input rules, cellular and IPv6 traffic not tested, no start at boot. A V2Ray tunnel with a LAN policy route carried web and DNS traffic on the modem and in a namespace lab (kill switch, restart). Rozaneh and SSH tunnels not tried on the modem. Installer for Tozed/ZLT modems (`packaging/hosted/tozed`): starts at boot, checked with two reboots of the modem. LAN address, DHCP and DNS (own dnsmasq), and on Tozed/ZLT modems Wi-Fi, cellular data settings, SMS and USSD; routes only inside routing tables. No other VPN types or dynamic routing in this mode. |
| Builds | static binaries for amd64/arm64/arm/mips/mipsle (~8 MB each) | built, not run on ARM/MIPS |

## Not built yet (phase 1 remainder)

- A/B partitions, read-only root and signed updates. The ISO installs a normal ext4 root.
- A test on real hardware. The ISO installs and boots on the user's VMware (BIOS); UEFI is tested in QEMU only.
- Web panel: forms for OSPF/BGP, bond/bridge VLAN filtering and per-user roles (today every panel user has full access).
- MikroTik-style interactive CLI (`/ip firewall filter add ...`) on top of the API.
- IPsec with certificates between sites, route-based site-to-site tunnels.
- Let's Encrypt for the SSTP server (today: self-signed or your own certificate).
- VPN apps on real phones, and Windows/iPhone/MikroTik built-in clients, have not been tried against the router yet.
- Per-IP "simple queues" (tc HTB/CAKE trees).
- DHCPv6 / IPv6 RA on LAN; IPv6 BGP has been rendered but never tested.
- Bridge VLAN filtering (trunk/access ports on one bridge).
- Users, RBAC, RADIUS/LDAP, MFA. Today the API has one token plus the root-only socket.
- Secrets are stored in plain text in the config repo (`/var/lib/mahan-router`, mode 0700).
  The API `render` preview masks them, but `show running` does not.
- Monitoring: Prometheus exporter, SNMP, NetFlow.
- RouterOS `export` → YAML converter.

## Known limits

- Installing a new ISO erases the Mahan Tunnel key: the router needs a new
  device token. A cloned disk or VM snapshot carries the key along; only one
  of the copies can be connected.
- Mahan Tunnel is not available in hosted mode (no systemd there).

- The binaries are ~8 MB, too large for 16 MB-flash OpenWrt devices. The light
  edition will need a slimmer agent or a UCI translator, as noted in the review
  of the architecture doc.
- Changing a `.link` (port rename) takes effect on the next boot or udev add
  event, not live.
