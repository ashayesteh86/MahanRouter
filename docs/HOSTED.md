# Hosted mode: Mahan Router on another firmware

Some devices cannot take the Mahan Router image: a 5G modem, for example,
whose cellular and Wi-Fi drivers only exist in the vendor's own firmware.
If such a device gives root access and runs Linux, the agent can run **on
top of the vendor firmware** instead. This is hosted mode.

It is early. Today hosted mode manages **the firewall, tunnel clients
(Rozaneh, V2Ray/sing-box, SSH) and policy routes** into them, the LAN
address, DHCP and DNS (its own dnsmasq), and on Tozed/ZLT modems also
Wi-Fi, the cellular data settings, SMS and USSD. For the ZLT X28 Pro, see
[Install on ZLT X28 Pro](../Install%20on%20ZLT%20X28%20Pro/README.md).

## What it does

- By default the vendor firmware keeps its ports, addresses, DHCP, DNS,
  Wi-Fi, the cellular connection and its own firewall. What you set in the
  panel (a LAN address, DHCP, DNS, Wi-Fi, cellular) becomes Mahan Router's.
  On Tozed/ZLT modems the installer goes further and turns the vendor's
  network services off (see the installer section below).
- Firewall and NAT rules from the Mahan Router config are loaded with
  `iptables` into chains of their own (`MR_INPUT`, `MR_FORWARD`,
  `MR_OUTPUT`, `MR_DSTNAT`, `MR_SRCNAT`), with one jump at the top of each
  built-in chain.
- These rules are seen **before** the vendor's. `accept` ends a packet's
  way through the table; a packet no rule decides goes on to the vendor's
  rules (policy `accept`) or is dropped (policy `drop`).
- The vendor firmware rebuilds its chains now and then. The agent checks
  every 20 seconds that its jumps are still first and puts them back.
- Address lists are `ipset` sets (`mr_<list>_v4`, `mr_<list>_v6`).
- **Tunnel clients** of type `rozaneh`, `v2ray` and `ssh` are started by
  the agent itself (there is no systemd), started again when they exit,
  and stopped with the agent.
- **Policy routes** send the LAN, or chosen devices, into a tunnel:
  packets are marked in the mangle table and an `ip rule` sends the mark
  to a table whose default route is the tunnel. The rules this traffic
  needs (accept towards the tunnel, replies back, masquerade, TCP MSS)
  are built in, after your own rules.
  - `dns_via_tunnel`: DNS queries of those devices, whatever resolver they
    ask, are sent through the tunnel to 1.1.1.1.
  - `block_if_down`: while the tunnel interface is gone, the traffic is
    refused instead of leaving by the normal route.
  - `except_iran`: Iranian addresses keep the normal route.
- The web panel, `mrctl`, candidate/commit/confirm/rollback, history and
  rule counters work as on a normal install. Without the `git` program the
  history is kept as plain files.

## What it needs

- Linux on arm64 or amd64, root access.
- `iptables-restore` (and `ip6tables-restore` for IPv6 rules), with the
  `comment`, `conntrack` and `multiport` matches. `ipset` for address lists
  and for policy routes.
- For tunnels: `/dev/net/tun`, the `mark` match and `MARK`/`TCPMSS`
  targets, and the tunnel program next to `mahan-agent` (or in `PATH`):
  `rozaneh`, or `sing-box` for `v2ray` and `ssh`. The official sing-box
  build needs glibc; for a musl system (OpenWrt-based firmwares) take the
  official musl build with `make ARCH=arm64 sing-box-musl`
  (`bin/arm64/musl/sing-box`, about 86 MB).
- No nftables, systemd or Git needed.

## Config

Interfaces are of type `system`: they exist already and are only referred
to. A name may end with `+` to mean every interface that starts with it.

```yaml
version: 1
system:
  hostname: modem
interfaces:
  - {name: br0, type: system, comment: LAN}
  - {name: eth1, type: system, comment: WAN port}
  - {name: ccmni+, type: system, comment: cellular data}
interface_lists:
  LAN: [br0]
  WAN: [eth1, ccmni+]
firewall:
  filter:
    - {chain: input, action: accept, connection_state: "established,related"}
    - {chain: input, action: accept, in_interface_list: LAN}
    - {chain: input, action: drop, in_interface_list: WAN, comment: nothing new from outside}
```

The first start writes a config like this from the interfaces it finds
(bridges are LAN, cellular data interfaces and free Ethernet ports are
WAN) with **one rule**: the panel's port is closed from the WAN side.
Nothing else changes until you add rules.

A tunnel with a policy route for the whole LAN:

```yaml
interfaces:
  - {name: br0, type: system}
  - {name: eth1, type: system}
  - {name: v2, type: v2ray, v2ray: {link: "vless://..."}}
interface_lists:
  LAN: [br0]
  WAN: [eth1]
policy_routes:
  - {interface: v2, from: lan, dns_via_tunnel: true, block_if_down: true}
```

Not available in hosted mode, and refused with a clear message: every
other interface type (WireGuard, OpenVPN, PPTP/L2TP/SSTP, GRE and the
rest), static routes outside a routing table, OSPF/BGP, NTP, all VPN
servers, IPsec, shaping.

## Run

```sh
make ARCH=arm64 build        # bin/arm64/mahan-agent, bin/arm64/mrctl
```

Copy the two files to the device, then:

```sh
./mahan-agent -platform hosted -state /data/mahan-router \
  -socket /tmp/mahan-agent.sock -panel-listen :8443 \
  -panel-cert /data/mahan-router/panel.crt -panel-key /data/mahan-router/panel.key \
  -panel-users /data/mahan-router/panel-users.json -token-file /data/mahan-router/api-token
./mrctl --socket /tmp/mahan-agent.sock status
```

Pick a state directory that survives a reboot on your device and a panel
port the vendor's own web page does not use. Use `commit --confirm` when a
rule could lock you out: it rolls back by itself unless you confirm.

To take everything out of the firewall again (jumps, chains, sets), stop
the agent and run:

```sh
./mahan-agent -platform hosted -remove
```

## Start at boot: Tozed / ZLT modems

For Tozed-built modems (ZLT X28 Pro and relatives) there is an installer
in `packaging/hosted/tozed`. Copy `mahan-agent`, `mrctl`, `install.sh`
and `uninstall.sh` (and `rozaneh` and/or the musl `sing-box` for
tunnels) into one directory on the modem and run:

```sh
sh install.sh                 # PANEL_PORT=8443 by default
```

Everything goes to `/data/mahan-router` (flash storage): programs,
config history, panel users and certificate. No file of the firmware is
changed.

How it starts at boot: this firmware keeps its root file system in memory,
so nothing put under `/etc` stays. But at boot it unpacks
`/data/sysupgrade.tgz` over `/` and deletes it. The installer puts a
347-byte archive there with one hotplug script; the script starts
`/data/mahan-router/boot.sh`, which puts the archive back for the next
boot and keeps the agent running.

- **Changes to the modem's own web page** (colours, a logo, a link to
  this panel) can be kept across reboots too: put the changed files under
  `/data/mahan-router/web` with the same paths they have under `/tzwww`,
  and a file `.orig-md5` there with one line `md5 path` for each firmware
  file you replace (the md5 of the original in `/rom/tzwww`). `boot.sh`
  copies them over the page at every boot, and skips a file whose
  original changed with a firmware upgrade. `uninstall.sh` puts the
  originals back.
- Other files of the firmware's root file system work the same way from
  `/data/mahan-router/rootfs` (paths as under `/`, originals in `/rom`):
  the SSH banner `/etc/banner`, for example.
- If the modem loses power in the first half minute of a boot, before the
  archive is put back, the next boot comes up without Mahan Router (the
  modem itself works as usual). Run `/data/mahan-router/boot.sh` once to
  get it back.
- A firmware upgrade or factory reset may remove it; install again.
- Logs: `/tmp/mahan-agent.log`, `/tmp/mahan-router-boot.log`.
- Remove: `sh /data/mahan-router/uninstall.sh` (add `--purge` to delete
  the configuration too).

## Limits

- **Other firmwares:** starting at boot is up to you; vendor firmwares
  differ, and the installer above only knows Tozed's.
- **Memory.** sing-box is a large program. On the modem we tried (640 MB
  of RAM, about 190 MB free) the binary in memory-backed storage plus the
  running tunnel left about 75 MB free. Keep the binary on flash storage
  when you can.
- Policy routes are IPv4 only, as on a normal install.
- NAT rules without an address family are loaded for IPv4 only.
- One rule can list at most 15 ports.
- A rule whose interface lists expand to more than 64 combinations is
  refused.
- IPv6 address ranges (`a-b`) in address lists are not supported by ipset.
- **Mangle** works with iptables (chains `MR_M_PRE/IN/FWD/OUT/POST`, marks
  share the mark bits as on a normal install). PCC is different: these
  kernels have no hash for it, so new connections are dealt out to the
  classes in turn (`statistic`). The same client can therefore use
  different classes for different connections. PCC is allowed only on
  `mark-connection` (then `mark-routing` by `connection_mark`).
- **Static routes** only inside routing tables; the main table is the
  host firmware's. Interface wildcards like `ccmni+` in a table route
  follow the live data link.
- The panel still shows the pages of features hosted mode does not have;
  saving on them is refused.

## Tested

- iptables (legacy) in a network namespace next to a stand-in vendor
  firewall: every rule shape, counters, the vendor flushing its chains,
  helper-chain cleanup, rollback, `-remove`.
- A ZLT X28 Pro 5G modem (MediaTek MT6890, vendor OpenWrt 19.07, kernel
  4.19, iptables 1.8.3), agent running from memory only, internet through
  the modem's Ethernet WAN port, a LAN client behind it:
  - LAN / cellular / WAN port found by itself.
  - The vendor firmware was dropping all forwarded traffic; one `accept`
    rule from LAN to WAN gave the LAN client internet.
  - An address list blocked one destination (ping dropped, HTTP rejected
    at once) while other ports and other destinations kept working.
  - Redirect and port forward (dst-nat) from the LAN side, masquerade,
    rule counters.
  - A rule that cut off the panel, committed with `--confirm` and not
    confirmed, was rolled back by itself.
  - After `-remove` the vendor firewall was exactly as before.
  - A V2Ray (Shadowsocks) tunnel with a policy route for the LAN: web
    traffic and DNS of the LAN client went through the tunnel (seen on
    the tunnel server); stopping the agent took the tunnel, the rules
    and the routing table with it.
  - **Not tested:** rules on traffic coming in from the WAN side, the
    cellular connection, IPv6 traffic, Rozaneh and SSH
    tunnels on the modem, a tunnel to a server across a filtered network.
  - Installed with `install.sh` and rebooted twice: the agent came up by
    itself both times with the saved config and rules, and the boot
    archive was back in place for the next boot. Not tested: a power cut
    during boot, a firmware upgrade, the uninstaller's `--purge`.
- Tunnels in a lab of network namespaces (stand-in vendor firewall that
  drops forwarding): traffic and DNS through a V2Ray tunnel, private
  destinations kept out of it, kill switch while the tunnel program was
  down, automatic restart, removal of tunnel and policy, agent stop.
