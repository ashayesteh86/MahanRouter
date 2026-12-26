# Mahan Router

A Linux-based router OS meant to replace MikroTik RouterOS on standard x86
hardware and virtual machines. Debian 12 underneath, one declarative YAML
config, Git history with commit-confirm, and a Persian/English web panel.

![Dashboard](docs/images/dashboard.png)

**Download:** [latest ISO](https://github.com/ashayesteh86/MahanRouter/releases/latest) ·
**Install it:** [docs/INSTALL.md](docs/INSTALL.md) (English) ·
[docs/INSTALL.fa.md](docs/INSTALL.fa.md) (فارسی)

## Features

- **Interfaces:** Ethernet ports renamed to `ether1…` by MAC, VLAN, bridge,
  bond, PPPoE client, loopback, CAKE shaping, and interface lists (`WAN`,
  `LAN`) like RouterOS.
- **Firewall and NAT:** nftables with RouterOS-style chains and matchers,
  address lists (static and dynamic with timeout), port forwarding, and live
  hit counters.
- **Mangle:** like `/ip firewall mangle`: connection, packet and routing
  marks, PCC (per connection classifier) for sharing load over several
  uplinks, DSCP, TTL and TCP MSS changes, and matchers for marks, DSCP, TCP
  flags, packet size and address type. Routing marks send traffic to named
  routing tables (`/routing table`) that hold their own static routes.
- **Services:** DHCP server (Kea) with reservations, DNS cache (Unbound),
  NTP (chrony), static routes, and OSPF/BGP (FRR).
- **VPN:**
  - WireGuard: server with QR client configs, site-to-site.
  - Rozaneh: our own anti-DPI VPN, client and server.
  - V2Ray via sing-box: VLESS/Reality, VMess, Trojan, Shadowsocks and
    Hysteria2 client; VLESS-Reality or Shadowsocks-2022 server.
  - SSTP, L2TP/IPsec and PPTP: clients (like MikroTik's sstp-client and
    l2tp-client) and one server for all three with shared users
    (accel-ppp), for Windows, Mac, iPhone and other routers.
  - OpenVPN: clients (a `.ovpn` file, or server address and certificate
    like MikroTik's ovpn-client) and a server that logs in the same users.
  - SSH tunnel: LAN traffic through any server you can log in to with
    SSH (password or key), with no VPN software on the server. TCP only.
  - IPsec site-to-site (IKEv1/IKEv2 with a shared key): joins the LAN to
    another site's subnets behind a MikroTik, FortiGate, Cisco or another
    Mahan Router; the firewall rules it needs are made automatically.
  - IKEv2 server for phones and laptops (the VPN built into Windows,
    iOS, macOS and Android): user name and password, the same users as
    the other servers, with a certificate the router makes.
  - L2TPv3: static layer-2 tunnels between routers (like EoIP), with an IP
    or as a bridge member.
  - GRE, IPIP, 6to4 and GREv6 tunnels, and MikroTik-compatible EoIP and
    EoIPv6 (layer 2, bridge member possible).
- **Mahan Tunnel:** publish a camera, a NAS or a web page of the LAN when the
  line has no public IP (CGNAT, 5G). The router dials out to the tunnel
  server; no port is opened. Visitors come over HTTPS, optionally with a
  login. DDNS for lines that do have a public IP.
- **Policy routing:** send all LAN traffic, chosen devices, or everything
  except Iranian addresses through a tunnel, optionally with DNS through the
  tunnel and a kill switch.
- **Safe changes:** every change is a candidate until applied. Applying in
  safe mode rolls back by itself unless confirmed. Every apply is a Git
  revision you can diff and roll back.
- **Web panel** (HTTPS, Persian and English), **CLI** (`mrctl`) and a
  **REST API**.
- **ISO** with an installer for BIOS and UEFI, VMware and QEMU guest tools.

| | |
|---|---|
| ![Interfaces](docs/images/interfaces.png) | ![Firewall](docs/images/firewall.png) |
| ![WireGuard](docs/images/vpn-wireguard.png) | ![V2Ray](docs/images/vpn-v2ray.png) |
| ![Rozaneh](docs/images/vpn-rozaneh.png) | ![OpenVPN](docs/images/vpn-openvpn.png) |
| ![SSTP / L2TP / PPTP](docs/images/vpn-ppp.png) | ![GRE / IPIP / EoIP](docs/images/vpn-tunnels.png) |
| ![SSH tunnel](docs/images/vpn-ssh.png) | ![DHCP](docs/images/dhcp.png) |
| ![IPsec site-to-site](docs/images/vpn-ipsec.png) | ![Changes](docs/images/changes.png) |
| ![Mangle](docs/images/firewall-mangle.png) | ![Routing tables](docs/images/routing-tables.png) |
| ![Mahan Tunnel](docs/images/tunnel.png) | ![Mahan Tunnel service](docs/images/tunnel-edit.png) |

> **Status:** early (0.9.0). The ISO is tested on VMware and in QEMU (BIOS and
> UEFI), not yet on physical hardware; the arm64 ISO is tested in QEMU only.
> There are no per-IP queues and no A/B update yet. [docs/STATUS.md](docs/STATUS.md) lists what
> is built and what is still missing. The design is in
> [docs/ARCHITECTURE.fa.md](docs/ARCHITECTURE.fa.md) (Persian).

## How it works

```
             ┌──────────── management plane ────────────┐
  mrctl ───► │ REST API (Unix socket, or TCP with token) │ ◄─── web panel
             └───────────────────┬──────────────────────┘
                                 │
             ┌─────────── control plane: mahan-agent ────────────┐
             │ YAML config ─► validate ─► render ─► precheck ─►   │
             │ write files ─► reload changed services ─► Git commit│
             │ commit-confirm timer ─► automatic rollback          │
             └───────────────────┬───────────────────────────────┘
                                 │ rendered files
  ┌──────────────┬──────────────┼──────────────┬────────────┬──────────┐
  nftables       systemd-networkd  FRR (OSPF/BGP) Kea DHCPv4   Unbound    chrony / pppd
  (filter, NAT)  (ports, VLAN,   
                 bridge, bond,
                 WireGuard, CAKE)
```

- **One declarative file** (`config.yaml`) describes the whole device. Every
  commit is a Git revision that you can diff and roll back.
- **Commit-confirm:** `mrctl commit --confirm 120` rolls back automatically
  unless you run `mrctl confirm` in time. A reboot during the window also
  rolls back, so a bad firewall rule cannot lock you out.
- **Safe apply:** every file is first checked by its own service checker
  (`nft -c`, `kea-dhcp4 -t`, `unbound-checkconf`, `vtysh -C`). If reloading
  a service fails, the previous files are put back.
- **RouterOS-style model:** interface names like `ether1`, interface lists
  (`WAN`/`LAN`), address lists (static and dynamic with timeout), filter
  chains `input`/`forward`/`output`, NAT chains `srcnat`/`dstnat`, mangle
  chains `prerouting`/`input`/`forward`/`output`/`postrouting`,
  `connection_state`, `connection_nat_state`, and per-rule counters.
- **Marks:** the connection mark is the conntrack mark (its number comes
  from a hash of the name, so it survives other changes). The 32-bit packet
  mark is shared: bits 0-11 packet mark, bits 12-19 routing mark (table
  3000+n, with `ip rule` priority 9000+), bits 20-31 policy routes. A
  routing-marked packet first tries the main table without its default
  route, so LAN and other specific routes still win, then its own table,
  then main. User mangle chains run at priority `mangle - 1`, before the
  policy route chains; the `output` chain is a `route` chain, so a new
  routing mark re-routes the router's own traffic.
- **The agent owns only its own nftables table** (`inet mahan`). Docker and
  other tables are left alone.

## Layout

| Path | Contents |
|---|---|
| `cmd/mahan-agent` | core-agent daemon |
| `cmd/mahan-tunnel` | Mahan Tunnel agent (own user, own service) |
| `cmd/mrctl` | CLI (talks to the agent; `validate`/`render` also work offline) |
| `internal/config` | schema, strict YAML parsing, validation, factory default |
| `internal/render` | pure renderers: nftables, networkd, Kea, Unbound, chrony, FRR, pppd |
| `internal/apply` | precheck, atomic writes, manifest of owned files, service reloads |
| `internal/store` | Git-backed running config + candidate |
| `internal/agent` | commit / confirm / rollback logic |
| `internal/api` | REST API |
| `internal/tunnel` | Mahan Tunnel agent: server API, key, frpc, DDNS; `mocktunnel/` is a stand-in server for tests |
| `internal/panel` | web panel server: login, sessions, HTTPS, embedded app (`dist/`) |
| `web/` | web panel source (React + TypeScript) |
| `examples/` | `factory-default.yaml`, `branch-office.yaml` |
| `tests/lab/` | network-namespace end-to-end tests, Mahan Tunnel lab, upgrade check |
| `packaging/systemd/` | `mahan-agent.service`, `mahan-pppoe@.service`, Rozaneh, V2Ray and PPP units |
| `packaging/accel-ppp/` | builds accel-ppp (PPTP/L2TP/SSTP server) for Debian 12 in a container |
| `image/` | ISO build (`build-iso.sh`), QEMU test (`test-vm.sh`), files baked into the image (`overlay/`) |

## Build and test

```bash
make build      # bin/mahan-agent, bin/mrctl, bin/mahan-tunnel
make frpc frps  # bin/frpc and, for the tests, bin/frps (pinned release, sha256-checked)
make sing-box   # bin/sing-box (pinned release, sha256-checked)
make rozaneh    # bin/rozaneh, only if ../mahan-vpn exists
make test       # unit tests; checks rendered files with nft/kea/unbound if installed
make lab        # end-to-end test in network namespaces (root)
sudo tests/lab/tunnel.sh   # Mahan Tunnel against a mock server, from its real unit file
tests/lab/upgrade.sh 0.8.0 # an older version's configuration survives the upgrade
make cross      # static binaries for amd64, arm64, arm, mips, mipsle
```

The lab (`tests/lab/run.sh`) builds three namespaces (upstream, router,
client) and starts the agent in lab mode. It commits `tests/lab/lab.yaml`
through the API, loads the rendered ruleset into the router namespace, and
then checks:

- masquerade
- port forwarding
- input firewall
- static and dynamic address lists
- rule counters
- confirm timeout rollback
- manual rollback

## ISO image (VMware / bare metal)

```bash
sudo image/build-iso.sh     # dist/iso/mahan-router-<version>-amd64.iso (~335 MB)
sudo image/test-vm.sh all   # QEMU: live boot, LAN client DHCP/DNS/NAT, auto-install, boot disk BIOS + UEFI
```

For 64-bit ARM machines with UEFI firmware (ARM servers and VMs) the same
scripts take `ARCH=arm64`; see [docs/INSTALL.md](docs/INSTALL.md#arm-arm64-iso).
Tested in QEMU only, not on ARM hardware.

- The ISO is Debian 12 with the services listed below, `open-vm-tools` and
  `qemu-guest-agent`. It boots a live system, or installs to disk with
  `mahan-install`, which is also a boot menu entry.
- Default login is `root` / `mahan`.
- Out of the box, ether1 is the WAN (DHCP client) and the other ports are
  bridge-lan at 192.168.88.1/24 with DHCP, DNS and NAT.
- Installation steps are in [docs/INSTALL.md](docs/INSTALL.md) and
  [docs/INSTALL.fa.md](docs/INSTALL.fa.md).

## On the ZLT X28 Pro 5G modem

The ZLT X28 Pro cannot take the image (its 5G and Wi-Fi drivers exist only
in the vendor firmware), so Mahan Router runs on top of that firmware and
takes over the networking: cellular, SMS, Wi-Fi, LAN/DHCP/DNS, firewall,
V2Ray/SSH tunnels with policy routes, and the web panel. Steps, files and
limits: [Install on ZLT X28 Pro](Install%20on%20ZLT%20X28%20Pro/README.md)
([فارسی](Install%20on%20ZLT%20X28%20Pro/README.fa.md)). How hosted mode works
on other Linux devices: [docs/HOSTED.md](docs/HOSTED.md).

## Web panel

`mahan-agent --panel-listen :443 --panel-http :80` (the default on the ISO)
serves the panel at `https://192.168.88.1` from the LAN side. The firewall
factory default does not let the WAN reach it.

- Sign in with `admin` / `mahan`. The panel asks you to change it. Panel users
  are kept in `/etc/mahan-router/panel-users.json` (PBKDF2 hashes) and are
  separate from Linux accounts.
- The certificate is self-signed and is created on first start in
  `/etc/mahan-router/panel.{crt,key}`. Replace the two files to use your own.
- **How edits work:** every form edits the candidate, the same as `mrctl edit`.
  Nothing changes on the device until you click Apply on the Changes page.
  - Apply shows the diff first.
  - By default it uses safe mode (commit-confirm, 120 s): if you lose access
    and do not confirm, the router rolls back.
- **Pages:**
  - Dashboard: CPU, memory, traffic per port, services
  - Interfaces: VLAN, bridge, bond, PPPoE, WireGuard, interface lists
  - Firewall filter/NAT/mangle with counters and address lists
  - DHCP: pools, reservations and current leases
  - DNS
  - Static routes and routing tables, with the live routing table
  - VPN:
    - WireGuard: servers with QR client configs, site-to-site peers, live
      handshake and traffic
    - Rozaneh: see [VPN: Rozaneh](#vpn-rozaneh)
  - Tools: ping, traceroute and DNS lookup
  - Changes: diff, apply, history, rollback and a raw YAML editor
  - Settings → Backup: download every setting as one file (optionally
    encrypted with a password) and load it back as unapplied changes
  - Settings: system, NTP and panel users
- **Security:**
  - The session cookie is HttpOnly and SameSite=Strict.
  - State-changing requests also need an `X-Requested-With` header.
  - After 5 failed logins from one IP, that IP is locked out (30 s, growing).
  - The panel sends CSP headers.
- **Source** is in `web/` (React + TypeScript + Tailwind with the shared
  Mahan theme).
  - `make web` builds it into `internal/panel/dist`, which is committed and
    embedded with `go:embed`.
  - For development, run `cd web && npm run dev` against an agent started with
    `--panel-listen 127.0.0.1:8443`.

## VPN: Rozaneh

Rozaneh is our own VPN (Veil protocol, repository `mahan-vpn`). The binary is
built from `../mahan-vpn` by `make rozaneh` and installed as `/usr/sbin/rozaneh`.

- **Client** (`type: rozaneh`, e.g. `rz1`): the router connects to a Rozaneh
  server with a `rozaneh://config/…` link. The panel puts the interface in the
  WAN list, so traffic out of it is masqueraded and new connections from it are
  dropped like from WAN.
  - The config is rendered to `/etc/mahan-router/rozaneh/<name>.json` with
    `full_tunnel: false`.
  - It runs as `mahan-rozaneh-client@<name>`.
  - The router itself decides what goes through the tunnel (policy routes,
    below).
- **Server** (`type: rozaneh_server`, `rzs0`): phones and laptops connect to
  the router from outside.
  - Needs a domain that points at the router's public IP.
  - The certificate comes from Let's Encrypt (TLS-ALPN-01 on port 443), or you
    paste your own.
  - Rozaneh listens on 8443 because the panel holds 443. The panel adds a WAN
    redirect 443→8443 and an input accept for 8443.
  - Anyone without a key sees a built-in "Welcome to nginx" page, unless
    `cover_url` points at a real site.
  - Peers live in the router config (`peers_from_config`). Their traffic and
    last-seen time come from `/var/lib/mahan-router/rozaneh/<name>/state.json`,
    which the server saves every minute.
  - It runs as `mahan-rozaneh-server@<name>`.
- **Policy routes** (`policy_routes`, any tunnel interface): send traffic out
  of a tunnel instead of the main table. Each route has:
  - `from`: `lan` (the LAN interface list) or `devices` (IPs or prefixes)
  - `except_iran`: Iranian destinations stay direct. The list is
    `internal/render/geoip/ir4.txt`, built from RIPE `delegated-ripencc-latest`
    and embedded in the agent.
  - `dns_via_tunnel`: Unbound's own queries go through the tunnel.
  - `block_if_down`: an unreachable default route in the tunnel table, so the
    traffic stops instead of leaking out the WAN.

  How it works:
  - nftables marks matching packets in `policy_pre` (prerouting, mangle). Only
    the original direction is marked, so port forwards keep working.
    Private, multicast and Iranian destinations are never marked.
  - `ip rule fwmark X lookup main suppress_prefixlength 0`, then
    `fwmark X lookup 1000+i`, where the tunnel's `.network` file puts its
    default route. Specific routes (LAN, static, site-to-site) still win.

## VPN: V2Ray

[sing-box](https://github.com/SagerNet/sing-box) (`/usr/sbin/sing-box`)
runs both sides. Configs go to `/etc/mahan-router/v2ray/`. They are checked
with `sing-box check` before apply, when the binary is installed.

- **Client** (`type: v2ray`, e.g. `v2r1`, unit `mahan-v2ray-client@<name>`):
  - `v2ray.link` is a share link: `vless://` (TLS or Reality), `vmess://`,
    `trojan://`, `ss://` (SIP002, including 2022 ciphers) or `hysteria2://`.
  - Transports: tcp, ws (including `?ed=` early data), grpc, httpupgrade, h2.
    XHTTP is not supported.
  - sing-box makes a TUN interface (`auto_route: false`, gvisor stack,
    172.19.N.1/30). The router routes into it with the same `policy_routes`
    as Rozaneh.
  - sing-box resolves server names with 1.1.1.1 directly, not with Unbound,
    so DNS-via-tunnel cannot loop.
- **Server** (top-level `v2ray_server`, unit `mahan-v2ray-server`):
  - Protocol is VLESS + Reality with xtls-rprx-vision (no domain or
    certificate; the TLS handshake of `reality_target`, default
    www.microsoft.com:443, is borrowed) or Shadowsocks 2022
    (2022-blake3-aes-128-gcm, multi-user).
  - It listens on 8444. The panel adds a WAN redirect from `public_port`
    (default 443) and an input accept rule. The public port must differ from
    the Rozaneh server's.
  - Unless `allow_lan` is set, clients cannot reach private addresses (the
    LAN and the router).
  - User secrets stay in the config, so the panel can show a user's link and
    QR again at any time.
- DNS via the tunnel uses its own mark and table (0x20000+i, table 2000+i),
  which has no kill-switch route. DNS keeps working while a tunnel is down,
  so the tunnel program can resolve its server and reconnect.

## VPN: SSTP, L2TP, PPTP and L2TPv3

- **Clients** (`type: sstp | l2tp | pptp`, section `ppp`):
  - pppd dials the server: `pptp` for PPTP, `sstpc` for SSTP (unit
    `mahan-ppp@<name>`), xl2tpd for L2TP. With `ipsec_secret`, strongSwan
    (swanctl, IKEv1, transport mode) protects the L2TP traffic.
  - The tunnel never takes the router's default route; LAN traffic goes
    through it with the same `policy_routes` as Rozaneh and V2Ray.
  - SSTP does not check the server certificate unless `verify_cert` is set,
    because most SSTP servers use self-signed ones.
  - PPTP needs GRE back from the server. Without the PPTP conntrack helper
    the replies look new, so an input rule accepts GRE while a PPTP client
    exists.
- **Server** (top-level `ppp_server`, unit `mahan-ppp-server`):
  - [accel-ppp](https://github.com/accel-ppp/accel-ppp) runs PPTP, L2TP and
    SSTP with one set of users and one address pool. It is not packaged for
    Debian, so `make accel-ppp` builds the pinned release in a `debian:12`
    container.
  - Sessions are interfaces `ppps0`, `ppps1`, … The name `ppps` works in
    interface lists and firewall rules as a wildcard for all of them.
  - Without `allow_lan`, built-in rules keep clients on the internet only.
    With an IPsec secret, L2TP outside IPsec is dropped.
  - SSTP listens on 8445; the panel redirects the public port (443) to it.
    `POST /api/v1/ppp/sstp-cert` makes a self-signed certificate that
    Windows can import as a trusted root.
- **L2TPv3** (`type: l2tpv3`): a static tunnel and session as a networkd
  `.netdev`. The interface can have addresses or be a bridge member. It is
  not encrypted.
- **Ports:** PPTP TCP 1723 + GRE; L2TP UDP 1701, with IPsec also UDP 500,
  4500 and ESP; SSTP TCP 443 (8445 inside); L2TPv3 UDP 1701 or IP 115. When
  the L2TP server holds UDP 1701, the L2TP client uses 1702.
- nftables rules and swanctl selectors use protocol numbers (GRE 47, ESP 50,
  UDP 17), so they do not depend on `/etc/protocols`.

## Tunnels: GRE, IPIP, EoIP, 6to4, EoIPv6, GREv6

- Types `gre`, `ipip`, `6to4`, `gre6`, `eoip` and `eoipv6`, each with a
  `tunnel` section (`local`, `remote`, `key` for GRE, `tunnel_id` and
  `keepalive` for EoIP, `ttl`). None is encrypted.
- GRE, IPIP, 6to4 (SIT) and GREv6 (ip6gre) are kernel tunnels, written as
  networkd `.netdev` files with `Independent=yes`. GREv6 needs `local`: the
  kernel does not send ip6gre packets without a source address. 6to4 may
  leave `remote` empty for a 2002::/16 relay.
- EoIP and EoIPv6 are MikroTik protocols the kernel does not have.
  `mahan-eoip` (unit `mahan-eoip@<name>`) creates a TAP interface and
  carries its frames over a raw socket: EoIP is GRE version 1 with protocol
  0x6400 and the tunnel ID little-endian in the key field; EoIPv6 is IPv6
  protocol 97 with a 12-bit tunnel ID. The formats follow the public
  [bbonev/eoip](https://github.com/bbonev/eoip) notes. Keepalive (default
  10 s, like RouterOS) takes the link down after 10 silent intervals.
  Full 1500-byte frames are fragmented on the outer IP.
- The firewall accepts each tunnel's protocol (GRE 47, IPIP 4, SIT 41,
  EtherIP 97) from its remote address before the user's rules. EoIP needs
  this: conntrack reads GRE version 1 only as PPTP and marks EoIP invalid.

## IPsec site-to-site

- Top-level `ipsec.tunnels`: `name`, `remote` (address or DNS name; empty
  = answer only), `psk`, `local_subnets`, `remote_subnets`, and optional
  `ike_version` (2, or 1), `local_id`, `remote_id`, `local`, `pfs`,
  `ike_proposals`, `esp_proposals`, `passive`, `aggressive` (IKEv1),
  `allow_router`, `disabled`.
- strongSwan runs it (`/etc/swanctl/conf.d/mahan.conf`, next to the
  L2TP/IPsec connections). It is policy based: no interface. Every
  local/remote subnet pair is its own child SA, which is what RouterOS and
  most firewalls expect. A tunnel that starts uses `trap|start`, so its
  policy is installed at once and no packet for the other site leaves
  unencrypted while the tunnel is down.
- Built-in firewall rules, before the user's: IKE (UDP 500/4500) and ESP
  from the peer; forwarded traffic between the subnet pairs when it is
  inside IPsec (`meta ipsec exists` in, `rt ipsec exists` out), with the
  TCP MSS lowered to the tunnel's MTU; no NAT between the pairs; and the
  remote subnets to the router itself only with `allow_router`.
- The key is stored for the peer's ID and its address. IKEv1 main mode
  finds the key by address, so an IKEv1 tunnel always names a local ID
  (`%any` = this router's address).
- `GET /api/v1/ipsec/status` reads `swanctl --list-sas --raw`;
  `POST /api/v1/ipsec/restart` closes a tunnel (`--force`) and starts it
  again.
- Not built: certificate authentication between sites, and route-based
  site-to-site tunnels.

## IKEv2 server (road warriors)

- `ppp_server.ikev2`: `enabled`, `domain` (what clients dial; the server's
  IKE identity, which the certificate must name), `cert_pem`, `key_pem`,
  `ca_pem` (handed to clients), `address` (router address and client
  subnet, default `10.82.0.1/24`) and `split_tunnel`. Users, client DNS and
  `allow_lan` are the PPP server's.
- strongSwan: the server proves itself with the certificate, clients with
  EAP-MSCHAPv2 (one `eap` secret per enabled user). Addresses come from a
  strongSwan pool. This needs `libcharon-extauth-plugins` and
  `libcharon-extra-plugins`; `/etc/strongswan.d/zz-mahan-router.conf`
  turns off the other plugins those packages bring.
- Every client SA carries XFRM interface ID 82, and the interface
  `ppps-ike` (systemd-networkd, `Kind=xfrm`) has that ID and the router's
  address in the client subnet. Client traffic therefore arrives on an
  interface whose name starts with `ppps`, so the `ppps` entry of
  interface lists and the "internet only" rules treat IKEv2 clients like
  PPP and OpenVPN clients. Site-to-site tunnels stay policy based.
- Built-in firewall rules: UDP 500/4500 and ESP in, and TCP MSS 1360 on
  `ppps-ike` (its MTU is 1400).
- `POST /api/v1/ppp/ikev2-cert` makes a certificate authority and a server
  certificate (the authority's key is not kept). Sessions are part of
  `GET /api/v1/ppp/status` (type `ikev2`) and are closed with
  `POST /api/v1/ppp/disconnect`.

## SSH tunnel

- Interface type `ssh` with an `ssh` section: `server`, `port` (22),
  `username`, `password` and/or `private_key` (OpenSSH or PEM, with
  `passphrase`), and optional `host_keys` (`"ssh-ed25519 AAAA..."` lines).
- sing-box runs it, like the V2Ray client: a TUN interface with an SSH
  outbound, so policy routing decides what goes through the tunnel. Each
  connection becomes a `direct-tcpip` channel on the server, which needs
  `AllowTcpForwarding` (OpenSSH's default) and nothing else.
- SSH carries TCP only. DNS queries routed into the tunnel are answered
  over TCP through it; every other UDP packet is refused at once, so apps
  fall back to TCP (browsers leave QUIC). Voice and video calls and other
  UDP-only traffic do not pass.
- With `host_keys` the router asks the server only for those key types and
  refuses any other key. Without them any host key is accepted.
- The panel makes an Ed25519 key (`POST /api/v1/ssh/keypair`, ssh-keygen)
  and reads a server's host keys to pin (`POST /api/v1/ssh/hostkey`,
  ssh-keyscan). The unit is `mahan-v2ray-client@<interface>`, the file
  `/etc/mahan-router/v2ray/<interface>.json`.

## Mahan Tunnel

- `mahan-tunnel` is a service of its own (user `mahan-tunnel`, UID 580, no
  capabilities, sandboxed unit). It follows
  [docs/tunnel-contract.md](docs/tunnel-contract.md): it enrolls the device,
  signs in with its Ed25519 key, runs a pinned `frpc`, applies the server's
  service list and reports status.
- The key and the device ID are in `/var/lib/mahan-tunnel` (0600), outside
  the configuration, so backups and history never hold them. The device
  token is used for one request and not stored. A backup restored on other
  hardware needs a new token.
- The configuration has one key, `mahan_tunnel.domain`, which overrides the
  domain of the build (`make build TUNNEL_DOMAIN=...`). Services belong to
  the server; edits are live at once, not part of the candidate.
- The certificate of the server is always verified, for the API and for
  frpc. The agent reconnects by itself (1 s to 60 s, with jitter) and signs
  in again each time.
- A service whose target is the router itself, or lies out of the WAN port
  (a modem, the provider's network), needs an explicit confirmation, also
  when it was added in the server's panel. Until then it is not published.
  The confirmation covers that target, type and access; changing one asks
  again. Targets must be internal IP addresses.
- Built-in firewall rule: outgoing TCP 443 of the agent's user. Nothing is
  opened on the WAN side. With an output policy of `drop`, the internal
  targets need a rule of their own.
- DDNS: when the router's WAN address is the one the internet sees, a name
  under the service's domain can follow it. Behind CGNAT or another router
  the page recommends the tunnel instead.
- mahan-agent forwards `/api/v1/tunnel/*` to the agent's Unix socket. Not
  available in hosted mode yet.

## OpenVPN

- Client: interface type `openvpn` with an `openvpn` section. Either
  `config` (a whole `.ovpn` file) or `server`, `port`, `protocol`
  (`tcp`/`udp`), `ca_pem` or `fingerprint` (SHA-256 of the server
  certificate), optional `cert_pem`/`key_pem`, `cipher`, `auth`; plus
  `username`/`password`. Routed (tun) mode only.
- From an imported `.ovpn` the router refuses options that run programs or
  open a management port (`up`, `down`, `plugin`, `management`, ...) and
  TAP mode, and replaces device, logging and routing options. Pushed
  routes and `redirect-gateway` are ignored: policy routing decides what
  goes through the tunnel, as for the other client tunnels.
- Server: `ppp_server.openvpn` (`port` 1194, `protocol` tcp, `address`
  10.81.0.1/24, `cert_pem`/`key_pem`, `cipher`, `auth`, `split_tunnel`). It
  logs in the PPP server's users (openvpn calls `mrctl ovpn-auth`), has its
  own subnet, and its interface `ppps-ovpn` is covered by the `ppps`
  pseudo interface, so `allow_lan` and the "internet only" rules apply.
  A user's fixed `ip` is only for SSTP/L2TP/PPTP.
- New clients negotiate AES-GCM; `cipher` (default AES-256-CBC) and `auth`
  (default SHA1) are for clients without negotiation, like RouterOS 6.
- One unit template runs both: `mahan-openvpn@<interface>`; files are in
  `/etc/mahan-router/openvpn`. Connected clients come from the server's
  status file; "Disconnect" goes through its management socket.

## CLI

```bash
mrctl show                     # running config
mrctl edit                     # edit the candidate in $EDITOR
mrctl load my.yaml             # or load a file
mrctl diff                     # running vs candidate
mrctl commit -m "guest vlan" --confirm 120
mrctl confirm
mrctl history
mrctl rollback HEAD~1
mrctl counters                 # hits per rule: f<N> = firewall.filter[N], n<N> = firewall.nat[N]
mrctl render my.yaml --out /tmp/preview   # offline: see the generated files
```

## API (v1)

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/v1/config/running` | running YAML |
| GET/PUT/DELETE | `/api/v1/config/candidate` | candidate YAML |
| POST | `/api/v1/config/validate` | validate body (or candidate) |
| GET | `/api/v1/config/diff` | unified diff |
| GET | `/api/v1/config/render` | files the candidate would produce (secrets masked) |
| POST | `/api/v1/commit` | `{"message","confirm_seconds"}` |
| POST | `/api/v1/confirm` | keep a pending commit |
| GET | `/api/v1/history`, `/api/v1/history/{rev}` | revisions |
| POST | `/api/v1/rollback` | `{"revision": "HEAD~1"}` |
| GET | `/api/v1/status` | revision, pending confirm, `ip -j addr` |
| GET | `/api/v1/firewall/counters` | packets/bytes per rule tag |
| POST | `/api/v1/wireguard/keypair`, `/api/v1/wireguard/pubkey` | X25519 keys (also used for Rozaneh) |
| GET | `/api/v1/wireguard/status` | `wg show all dump`, parsed |
| GET | `/api/v1/v2ray/status` | client tunnels and server unit state, log |
| GET | `/api/v1/rozaneh/status` | unit state, tunnel address, traffic, log, server peers |
| GET | `/api/v1/tunnel/status` | Mahan Tunnel: connection, subscription, services, DDNS |
| POST | `/api/v1/tunnel/enroll`, `/connect`, `/disconnect`, `/remove` | link this router (`{"token"}`), switch the tunnel, forget the device |
| POST/DELETE | `/api/v1/tunnel/services`, `/services/{id}` | add or change (`{"service","confirm"}`), delete |
| POST | `/api/v1/tunnel/services/{id}/confirm`, `/test`, `/ddns` | accept a service on the router itself, test a target, DDNS on/off |

The Unix socket needs no token, because it is root-only. The TCP listener
(`--listen`) requires `Authorization: Bearer <token>` from
`/etc/mahan-router/api-token`.

## Runtime dependencies on the device

Debian 12 packages:

- `systemd` (networkd)
- `nftables`
- `kea-dhcp4-server`
- `unbound`
- `chrony`
- `frr`
- `ppp`
- `wireguard-tools`
- `rozaneh` (from `../mahan-vpn`, not a Debian package)
- `sing-box` 1.14.4 (for V2Ray; `make sing-box` fetches the pinned official release)
- `frpc` 0.72.1 (for Mahan Tunnel; `make frpc` fetches the pinned official release)
- `git`

## License

GPL-3.0. See [LICENSE](LICENSE). sing-box, frp (Apache-2.0), Debian and the other bundled
programs keep their own licenses.
