# Installing and deploying Mahan Router

This guide takes you from an empty machine to a working router with a web
panel, internet sharing and, optionally, VPN. The Persian version is in
[INSTALL.fa.md](INSTALL.fa.md).

- [1. What you need](#1-what-you-need)
- [2. Get the ISO](#2-get-the-iso)
- [3. Create the machine](#3-create-the-machine)
- [4. Install to disk](#4-install-to-disk)
- [5. First boot](#5-first-boot)
- [6. Open the web panel](#6-open-the-web-panel)
- [7. How changes are applied](#7-how-changes-are-applied)
- [8. Set up the internet connection (WAN)](#8-set-up-the-internet-connection-wan)
- [9. LAN, DHCP and DNS](#9-lan-dhcp-and-dns)
- [10. Firewall and port forwarding](#10-firewall-and-port-forwarding)
- [11. VPN](#11-vpn)
  - [Mahan Tunnel](#mahan-tunnel)
- [12. Command line and SSH](#12-command-line-and-ssh)
- [13. Backup, history and rollback](#13-backup-history-and-rollback)
- [14. Upgrading](#14-upgrading)
- [15. Troubleshooting](#15-troubleshooting)

## 1. What you need

| | Minimum | Recommended |
|---|---|---|
| CPU | 1 x86-64 core | 2 cores or more (VPN encryption uses CPU) |
| RAM | 1 GB | 2 GB |
| Disk | 8 GB | 16 GB |
| Network ports | 2 (WAN + LAN) | as many as you need; every extra port joins the LAN |
| Firmware | BIOS or UEFI | Secure Boot off |

Tested on:
- VMware Workstation/ESXi (BIOS)
- QEMU/KVM (BIOS and UEFI)

It is a Debian 12 system, so Proxmox, Hyper-V and most x86-64 PCs with
Debian-supported NICs should work as well, but they have not been tested yet.

For 64-bit ARM machines with UEFI there is a separate ISO (`-arm64.iso`), see below. ARM boards without UEFI and MIPS have no image yet.

## 2. Get the ISO

**Download** it from the [Releases page](https://github.com/ashayesteh86/MahanRouter/releases/latest)
(`mahan-router-<version>-amd64.iso`). Check it against the `.sha256` file
next to it:

```bash
sha256sum -c mahan-router-0.9.0-amd64.iso.sha256
```

**Or build it yourself** on a Debian 12 or Ubuntu 22.04+ machine:

```bash
sudo apt install -y golang-go mmdebstrap squashfs-tools xorriso grub-common grub-pc-bin grub-efi-amd64-bin mtools dosfstools git curl make
```

```bash
git clone https://github.com/ashayesteh86/MahanRouter.git
```

```bash
cd MahanRouter && sudo image/build-iso.sh
```

- You need Go 1.27 or newer; take it from https://go.dev/dl if your
  distribution's package is older.
- The ISO ends up in `dist/iso/mahan-router-<version>-amd64.iso` (about 360 MB).
- The build downloads Debian packages and the pinned sing-box release
  (checked by sha256), so it needs internet.
- **Rozaneh:** Rozaneh, our own VPN protocol, is built only when its source is
  next to this repository (`../mahan-vpn`). Without it the ISO is built
  without Rozaneh. WireGuard and V2Ray are always included.

### ARM (arm64) ISO

The same system can be built for 64-bit ARM machines **with UEFI firmware**:
ARM servers (Ampere and the like), ARM virtual machines (QEMU/KVM `virt`,
VMware Fusion on Apple silicon, cloud ARM instances) and boards whose
firmware is UEFI. Boards that start from U-Boot without UEFI (most small
routers and modems) need their own image and are not covered. Releases from
0.7.0 on include `mahan-router-<version>-arm64.iso`; to build it yourself:

```bash
sudo apt install -y qemu-user-static binfmt-support docker.io
make ARCH=arm64 build
sudo ARCH=arm64 image/build-iso.sh     # dist/iso/mahan-router-<version>-arm64.iso
sudo apt install -y qemu-system-arm qemu-efi-aarch64
sudo ARCH=arm64 image/test-vm.sh all
```

On an x86 build host the arm64 packages are set up under emulation, so the
build takes about an hour instead of a few minutes. The arm64 ISO boots
with UEFI only; the installer writes the same disk layout as on x86. So far
it is tested only in QEMU (emulated `virt` machine), not on ARM hardware.

To test the ISO in QEMU before using it (live boot, LAN client, install, and
boot from disk with BIOS and UEFI):

```bash
sudo image/test-vm.sh all
```

## 3. Create the machine

The order of the network cards matters:

- **The first card is `ether1`, the WAN.** It gets its address by DHCP. Connect
  it to the modem, the upstream network or the internet port group.
- **Every other card (`ether2`, `ether3`, …) is the LAN.** They are bridged
  together as `bridge-lan` with 192.168.88.1/24, a DHCP server, DNS and NAT.

### VMware ESXi / Workstation

| Setting | Value |
|---|---|
| Guest OS | Linux → Debian GNU/Linux 12 (64-bit) |
| CPU / RAM | 2 vCPU, 2 GB |
| Disk | 8–16 GB, SCSI or SATA |
| Firmware | BIOS or EFI, Secure Boot off |
| Network adapters | at least 2, type **VMXNET3** (E1000 also works) |
| CD/DVD | the ISO, with *Connect at power on* |

On ESXi, if a LAN port group has VLANs or more than one client behind the
router, set **Promiscuous mode**, **MAC address changes** and **Forged
transmits** to *Accept* on that port group so the bridge works.

### Proxmox / KVM

Create a VM with OVMF or SeaBIOS and VirtIO disk and network. Add a second
network device for the LAN on its own bridge (`vmbr1`, for example).

### Physical PC

Write the ISO to a USB stick:

```bash
sudo dd if=mahan-router-0.9.0-amd64.iso of=/dev/sdX bs=4M status=progress oflag=sync
```

Boot from the stick. On a PC, ports are numbered in PCI order: the on-board
port is usually `ether1`.

## 4. Install to disk

1. Boot from the ISO. The boot menu starts **Install Mahan Router to disk**
   after 5 seconds.
2. The installer lists the disks. Press **Enter** to take the first one, or
   type its number.
3. Type `YES` to confirm. **Everything on that disk is erased.**
4. When it says so, remove the ISO and press Enter to reboot.

The installer writes an MBR disk with an active partition. It boots with BIOS
and with UEFI.

## 5. First boot

The console shows the addresses you need:

```
  Mahan Router  mahan-router  (tty1)

  Login: root / mahan   (change it with: passwd)
  WAN  ether1     : 203.0.113.10
  LAN  bridge-lan : 192.168.88.1   web panel: https://192.168.88.1
```

- **Console login:** `root` / `mahan`. Change it right away with `passwd`.
- **SSH host keys:** each installation creates its own on first boot.
- **Clock:** it is set from NTP during boot, even if the machine's clock is far
  off, which is common on VMs.

Out of the box the router:
- takes a DHCP address on `ether1`
- serves 192.168.88.10–254 on the LAN
- caches DNS
- masquerades the LAN to the WAN
- blocks every new connection from the WAN, like RouterOS's default firewall

## 6. Open the web panel

Connect a computer to a LAN port. It gets an address from 192.168.88.x. Then
open **https://192.168.88.1**.

1. Accept the browser's certificate warning. The certificate is self-signed
   and created on first start. You can replace it in
   `/etc/mahan-router/panel.{crt,key}`.
2. Sign in with **`admin` / `mahan`**.
3. The yellow bar asks you to change the password. Do it before anything else.
4. The panel is in Persian; the **EN** button at the top switches it to English.

![Sign in](images/login.png)

![Dashboard](images/dashboard.png)

The dashboard shows CPU, memory, uptime and DHCP clients. It also shows every
interface with its address and live traffic, and the state of each service.

## 7. How changes are applied

This is the most important thing to understand:

1. **Every form only edits a *candidate* configuration.** Nothing on the
   router changes yet. A bar at the bottom says there are unapplied changes.
2. **Changes & history → Pending changes** shows the exact difference.
3. **Apply** in *safe mode* (on by default) applies the change. The router
   then waits 120 seconds.
4. **Confirm** in the bar at the top keeps the change. If you lost access and
   cannot confirm, the router goes back to the previous configuration by
   itself. A reboot during those 120 seconds also rolls back.

![Changes](images/changes.png)

Every apply is a Git revision. **History** shows them all, with who made each
change. **Roll back** returns to any of them, and **Edit YAML** gives you the
whole configuration as text.

## 8. Set up the internet connection (WAN)

**Interfaces** lists every port. Click the edit icon on `ether1`:

- **DHCP:** the default; nothing to do.
- **Static:** choose *static*, enter the address (for example
  `203.0.113.10/24`), then add a default route under **Routing**:
  `0.0.0.0/0` via your gateway.
- **PPPoE (DSL/fibre):** add an interface of type *PPPoE*, set its parent to
  `ether1`, and enter the username and password. Turn on *add default route*
  and *use peer DNS*. Then put the PPPoE interface in the **WAN** list instead
  of `ether1`.

![Interfaces](images/interfaces.png)

Interface lists work like RouterOS: firewall and NAT rules use **WAN** and
**LAN**, so you only move an interface between lists.

## 9. LAN, DHCP and DNS

- **Change the LAN address:** edit `bridge-lan`, then fix the pool under
  **DHCP server**.
- **Add more LAN ports:** add them as members of `bridge-lan`.
- **VLANs:** add a *VLAN* interface on a port, give it an address, then add a
  DHCP server for it.
- **DHCP server:** shows the pools and the current leases. **Reserve** turns a
  lease into a fixed address for that device.
- **DNS:** Unbound caches for the LAN and forwards to the servers you choose
  (1.1.1.1 and 8.8.8.8 by default). You can add static host names.

![DHCP](images/dhcp.png)

## 10. Firewall and port forwarding

**Firewall & NAT** has the filter chains (`input`, `forward`, `output`) and NAT
(`srcnat`, `dstnat`), each with live hit counters.

- **Port forward:** add a NAT rule with chain `dstnat`, in-interface-list
  `WAN`, protocol, port, action `dst-nat` and the inner address and port.
- **Open a port to the router itself:** add a filter rule with chain `input`
  and action `accept`, and place it *above* "drop all not coming from LAN".
- **Address lists:** use them for allow-lists and block-lists. Rules can also
  fill them dynamically, with a timeout.

![Firewall](images/firewall.png)

### Mangle and routing tables

The **Mangle** tab works like `/ip firewall mangle` in RouterOS:

- **Marks:**
  - `mark-connection` marks the whole connection.
  - `mark-packet` marks single packets (for example for queues, or to match them in filter rules).
  - `mark-routing` sends packets to a routing table.
- **Changes:**
  - `change-dscp` sets the DSCP value (46 = EF, for voice).
  - `change-ttl` sets the TTL.
  - `change-mss` sets the TCP MSS, to a size or `clamp-to-pmtu`.
- **Passthrough** is on by default: the next rules are checked too. Turn it off to stop the chain after this rule.
- **Matchers:** under "More matchers", a rule can match:
  - connection, packet and routing marks (`no-mark`, `!name`);
  - DSCP;
  - TCP flags;
  - packet size;
  - address type (`!local` = not to the router itself);
  - PCC (per connection classifier).

  Filter and NAT rules can match the marks too.

Routing tables live on the **Routing** page. Add a table (for example
`isp2`), then a static route with that table (for example `0.0.0.0/0` via
the second ISP's gateway).

A packet with a routing mark looks up its route in this order:
1. the main table without its default route, so LAN and other specific routes still win;
2. its own table;
3. the main table.

**Example: two internet connections, half the connections on each.**

1. `prerouting`, `mark-connection`, in-interface-list `LAN`,
   dst-address-type `!local`, connection-state `new`, connection-mark
   `no-mark`, PCC `both-addresses:2/1`, new connection mark `via-isp2`.
2. `prerouting`, `mark-routing`, in-interface-list `LAN`, connection-mark
   `via-isp2`, new routing mark `isp2`, passthrough off.
3. A `srcnat` `masquerade` rule for each WAN (out-interface-list `WAN` covers both).

For the router's own traffic, use chain `output` with `mark-routing`.

![Mangle](images/firewall-mangle.png)

## 11. VPN

The **VPN** page has nine tabs. WireGuard, Rozaneh, V2Ray, SSTP / L2TP /
PPTP and OpenVPN can each work as a server (phones and laptops connect to the router) and
as a client (the router connects to a server elsewhere and routes your LAN
through it). SSH is a client only: it uses any server you can log in to with
SSH. IPsec joins your network to another site's network (site-to-site)
and holds the IKEv2 server for phones and laptops.
L2TPv3 connects two routers at layer 2, and the last tab holds
GRE, IPIP, EoIP, 6to4, EoIPv6 and GREv6 tunnels.

> **If your router is behind another router or a modem,** forward the VPN
> port from that device to the router's WAN address. Without it, server mode
> works only from inside that upstream network.

### WireGuard

![WireGuard](images/vpn-wireguard.png)

1. **New WireGuard server** sets the port (51820), the tunnel range and the
   public address (the current WAN IP by default). Keep these two options on:
   - *Open the port in the firewall*
   - *Treat VPN clients like the LAN*
2. **Apply and confirm** on the Changes page.
3. **Client (phone / laptop)** creates a client and shows a **QR code** for
   the WireGuard app and a `.conf` file for Windows/macOS. You choose all
   internet or only the internal network. The client's private key is shown
   once and is not stored on the router.
4. **Site-to-site** connects two routers. Enter the other side's public key,
   endpoint and the networks behind it.

The client table shows who is online, their last handshake, where they connect
from, and traffic.

### Rozaneh

Rozaneh is our own VPN. It looks like ordinary HTTPS to a filtering network,
and falls back to a DNS tunnel during heavy shutdowns.

![Rozaneh](images/vpn-rozaneh.png)

- **Client:** paste the `rozaneh://config/…` link you got from a Rozaneh
  server. Then choose what goes through the tunnel (see
  [Choosing what goes through a tunnel](#choosing-what-goes-through-a-tunnel)).
- **Server:**
  - You need a domain whose A record points at the router's public IP.
  - The certificate comes from Let's Encrypt automatically; you can paste your
    own instead.
  - TCP 443 is redirected from the WAN to Rozaneh. The web panel stays on 443
    for the LAN.
  - Each client gets a QR code for the Rozaneh app.
  - Anyone who connects without a key sees an ordinary web page.

### V2Ray

The engine is [sing-box](https://github.com/SagerNet/sing-box).

![V2Ray](images/vpn-v2ray.png)

**Client:** paste a share link. These work:
- `vless://`, with TLS or Reality
- `vmess://`
- `trojan://`
- `ss://`, including Shadowsocks 2022
- `hysteria2://`

Transports can be TCP, WebSocket, gRPC, HTTPUpgrade or HTTP/2. XHTTP is not
supported yet.

![V2Ray client](images/vpn-v2ray-client.png)

**Server:**
- **VLESS + Reality** (recommended) needs no domain or certificate. Without a
  key, the port shows the real site you pick as cover, `www.microsoft.com` by
  default.
- **Shadowsocks 2022** is the other option.
- **New user**, then **Link & QR**, gives a link for v2rayNG, v2rayN, Hiddify
  or Streisand. You can show a user's link again at any time.
- Clients only get the internet unless you allow LAN access.

### SSTP, L2TP and PPTP

![SSTP / L2TP / PPTP](images/vpn-ppp.png)

**Client** (like `sstp-client` and `l2tp-client` in MikroTik):
1. **New connection** → pick the protocol, enter the server address, user
   name and password.
   - **SSTP** runs over TLS on port 443 and passes most firewalls. Write a
     port other than 443 as `host:port`. Leave *Verify the server
     certificate* off for servers with a self-signed certificate (MikroTik,
     Windows).
   - **L2TP/IPsec** needs the server's IPsec pre-shared key.
   - **PPTP** is only for old servers: its encryption is broken.
2. Choose what goes through the tunnel (see
   [Choosing what goes through a tunnel](#choosing-what-goes-through-a-tunnel)),
   then apply.

**Server:** one server runs all three protocols with the same users.
1. **Set up the server** → tick the protocols. SSTP and L2TP/IPsec are on by
   default; PPTP is off.
2. For SSTP, enter the address clients dial (a domain or the public IP).
   The router makes a self-signed certificate, or you can paste your own.
3. *Clients may reach the LAN and this router* is off by default: clients
   then only get the internet. Turn it on for branch offices or working from
   home.
4. **New user** adds a user name and password, optionally with a fixed IP.
5. Apply. The card then shows who is connected, from where, and their
   traffic, with a **Disconnect** button.

Connecting devices (also under *How to connect devices* in the panel):
- **Windows:** Settings → Network → VPN → Add, type SSTP or *L2TP/IPsec with
  pre-shared key*. For SSTP with the self-signed certificate, download it
  with **SSTP certificate** and install it under *Local Machine → Trusted
  Root Certification Authorities*. If Windows reports a revocation check
  error, create the DWORD `NoCertRevocationCheck=1` in
  `HKLM\SYSTEM\CurrentControlSet\Services\SstpSvc\Parameters`.
- **iPhone and Mac:** VPN → Add → L2TP, with the IPsec key as the secret.
- **Android:** recent versions have no built-in PPTP or L2TP. Use an SSTP
  app, or WireGuard or Rozaneh.
- **MikroTik:** `/interface sstp-client add connect-to=… user=… password=…`

Ports opened from WAN: SSTP TCP 443, L2TP/IPsec UDP 500, 4500 and 1701 plus
ESP, PPTP TCP 1723 plus GRE. Most modems cannot forward GRE and ESP, so
behind a modem SSTP is the one that works.

### L2TPv3

An L2TPv3 tunnel is a virtual network cable between two routers, like EoIP
in MikroTik. It is not encrypted; over the internet, run it inside WireGuard
or IPsec.

1. **New tunnel** → the other router's IP, UDP or IP encapsulation, and the
   tunnel and session IDs. The other side uses the same IDs mirrored: its
   tunnel ID is your peer tunnel ID. The dialog shows the values (and the
   Linux `ip l2tp` commands) for the other side.
2. Give the tunnel an IP address (e.g. `172.30.0.1/30`), or make it a member
   of a bridge so both sites share one LAN. With a shared LAN, keep only one
   DHCP server.

### OpenVPN

![OpenVPN](images/vpn-openvpn.png)

**Connect the router to an OpenVPN server** (like MikroTik's `ovpn-client`):

1. **New connection**, then one of two ways:
   - **Import a .ovpn file** from your provider or server admin. The
     certificates must be inside the file. Add the user name and password
     if the server asks for them.
   - **Server address and certificate**: address, port, TCP or UDP, and
     either the server's CA certificate or the SHA-256 fingerprint of its
     certificate (MikroTik: `/certificate print detail`). Then a user name
     and password, or a client certificate.
2. Choose what goes through the tunnel (see below). The router ignores a
   default route the server sends; your choice here decides.

Options in a `.ovpn` file that run programs (`up`, `down`, `plugin`, ...)
are refused, and TAP (ethernet) mode is not supported: use EoIP for layer 2.

**OpenVPN server on the router:**

1. **Set up the server** → port (1194), TCP or UDP, and the address clients
   dial. A self-signed certificate is made for you.
2. Add users with **New user**. They are the same users as on the SSTP /
   L2TP / PPTP tab.
3. Download **Users' .ovpn file** and import it in OpenVPN Connect (Windows,
   Android, iPhone, Mac) or OpenVPN GUI. Each person enters their own user
   name and password. One file serves all users.
4. By default all of the client's internet goes through the router. Turn on
   **split tunnel** to send only LAN traffic (this needs "Clients may reach
   the LAN").

A MikroTik connects with the `ovpn-client` command shown under
**How to connect devices**. On RouterOS 6 use TCP.

### SSH tunnel

![SSH tunnel](images/vpn-ssh.png)

The router logs in to a Linux server with SSH and sends your LAN's traffic
through it. The server needs no VPN software: a cheap VPS with SSH is enough.

1. **VPN → SSH → New connection**. Enter the server address, port and user
   name.
2. Sign in with the **password**, or choose **SSH key**: paste your private
   key, or press **Make a new key** and add the public key the panel shows
   to `~/.ssh/authorized_keys` of that user on the server.
3. Press **Read from the server** under *Server host key*. The router then
   connects only to a server with that key. Do this on a network you trust,
   because the key is read over the same path as the tunnel.
4. Choose what goes through the tunnel (see below), then **Create** and
   apply.

Limits:

- SSH carries **TCP only**. Web, mail and most apps work, and DNS is
  answered through the tunnel. Voice and video calls, some games and other
  UDP traffic do not pass; use WireGuard, Rozaneh or V2Ray for those.
- The server must allow TCP forwarding (`AllowTcpForwarding yes` in
  `sshd_config`; this is OpenSSH's default, but some hosts turn it off).
- The card shows "up" when the tunnel program runs. The SSH login happens
  on the first connection; a wrong password or host key shows in **Show log**.

### IPsec site-to-site

![IPsec](images/vpn-ipsec.png)

Joins the network behind this router to the network behind another router
or firewall: a MikroTik, FortiGate, Cisco, pfSense or another Mahan Router.
There is no tunnel interface. Packets between the two networks are
encrypted on their way out, and everything else goes to the internet as
before.

1. **VPN → IPsec → New tunnel**. Give it a name and enter the other
   router's public address. Leave the address empty when the other side has
   no fixed address; this router then only answers, and the other side
   needs a *Remote ID* (advanced settings).
2. Type the **shared key**, or press **Make**, and set the same key on the
   other router.
3. **Local subnets** are the networks on this side (your LAN is filled in).
   **Remote subnets** are the networks on the other side. The other router
   needs the same two lists, swapped. The two sides must not use the same
   address range.
4. **Create** and apply.

The router makes the firewall rules itself: IKE (UDP 500 and 4500) and ESP
from the other router, traffic between the two networks, and no NAT on it.
You do not need to add rules. Devices on the other side can reach devices
in your local subnets; they reach the router itself (panel, DNS) only when
you tick **The remote site may reach the router itself**.

The card shows the tunnel's state and, for every pair of subnets, whether
keys are installed and how much traffic passed. **Reconnect** closes the
tunnel and starts it again. **IPsec log** shows what the two routers said
to each other, which is where a wrong key or a mismatch shows up.

Settings that must match the other side (advanced settings):

- **IKE version.** IKEv2 unless the other device only does IKEv1.
- **PFS.** Left alone, the router accepts either choice of the other side.
  With IKEv1, when this router starts the tunnel, pick the same group as
  the other side (MikroTik's default is `modp1024`).
- **Proposals.** The built-in lists cover AES-128/256 with SHA-1/SHA-256
  and the common DH groups, which matches most devices as they come. Fill
  the fields only when the other side insists on something else.

When the card says "connecting" for long: the key is wrong, the subnets are
not mirrored, or the other side cannot reach UDP 500/4500 on this router
(forward them if the router is behind another router).

### IKEv2 for phones and laptops

![IKEv2 server](images/vpn-ikev2.png)

IKEv2 is the VPN type built into Windows, iPhone, Mac and Android, so
nothing is installed on the device. Users sign in with a user name and
password, the same ones as for the SSTP / L2TP / PPTP and OpenVPN servers.

1. **VPN → IPsec → Set up the server** (the lower part of the tab). Enter
   the address the devices will dial: your public domain or IP. Devices
   must type exactly this.
2. Leave **I have my own certificate** off and the router makes one. With a
   certificate from a public authority (Let's Encrypt, for example) paste
   it instead, and devices need no extra step.
3. **Create**, add users with **New user**, and apply.
4. With the router's own certificate, press **Certificate for devices**
   and install that file once on every device:
   - **Windows:** double-click → *Install Certificate* → *Local Machine* →
     *Trusted Root Certification Authorities*.
   - **iPhone and Mac:** open the file, install the profile, then turn on
     full trust under *Settings → General → About → Certificate Trust
     Settings*.
   - **Android:** *Settings → Security → Install a certificate → CA
     certificate*.
5. Add the VPN on the device:
   - **Windows:** *Settings → Network → VPN → Add*, type **IKEv2**, sign-in
     with user name and password.
   - **iPhone and Mac:** *Settings → VPN → Add → IKEv2*; *Server* and
     *Remote ID* are both the address from step 1, *Local ID* stays empty.
   - **Android:** type **IKEv2/IPSec MSCHAPv2**; server address and *IPSec
     identifier* are both the address from step 1.

The router opens UDP 500 and 4500 itself. Clients get an address from
`10.82.0.0/24` and, unless you allow more, reach only the internet through
the router. **Clients may reach the LAN and this router** is the same
switch as for the other servers. The card lists who is connected and can
disconnect a user.

A new address in step 1 means a new certificate, which every device must
install again.

### GRE, IPIP, EoIP, 6to4, EoIPv6, GREv6

![GRE / IPIP / EoIP](images/vpn-tunnels.png)

Point-to-point tunnels to another router, as in MikroTik's
`/interface gre | ipip | eoip | 6to4 | eoipv6 | gre6`. None of them is
encrypted, and most modems and NATs do not pass them, so both routers need a
public IP (or run the tunnel inside WireGuard).

| Type | Carries | Over |
|---|---|---|
| GRE | IP (layer 3) | IPv4 |
| IPIP | IPv4 | IPv4 |
| 6to4 | IPv6 | IPv4 (e.g. a Hurricane Electric tunnel broker) |
| GREv6 | IP (layer 3) | IPv6 (needs this router's IPv6 address) |
| EoIP | Ethernet (layer 2), works with MikroTik EoIP | IPv4 |
| EoIPv6 | Ethernet (layer 2), works with MikroTik EoIPv6 | IPv6 |

1. **New tunnel** → type, the other router's IP and, for EoIP, the tunnel ID
   (the same on both ends). GRE can have a key, which must match.
2. Give the tunnel an IP address (e.g. `172.31.0.1/30`, the other side
   `172.31.0.2/30`). An EoIP tunnel can instead join a bridge, so both
   sites share one LAN.
3. The router accepts the tunnel's packets from the other side's IP by
   itself; you do not need a firewall rule. The dialog shows the matching
   MikroTik command.
4. EoIP keepalive is 10 seconds by default, like MikroTik: the tunnel shows
   "no reply from the other end" when the other side is silent. If the other
   side sends no keepalives (for example a Linux box), set it to 0.

### Choosing what goes through a tunnel

For Rozaneh, V2Ray, SSTP, L2TP, PPTP, OpenVPN and SSH client tunnels, you choose:

| Option | Meaning |
|---|---|
| All of the LAN | every device on the LAN uses the tunnel |
| Only chosen devices | pick devices from the DHCP list, or type IPs or ranges |
| Everything except Iranian addresses | Iranian sites and services (banks, government, …) go direct; everything else goes through the tunnel. The list of Iranian ranges comes from RIPE and ships with the router. |
| Nothing | the tunnel stays connected but carries no LAN traffic |

Two more options:
- **Send the router's DNS through the tunnel.** A filtering network cannot
  answer with fake addresses this way.
- **Block this traffic while the tunnel is down.** Without it, the traffic
  goes out the normal internet during an outage.

Local, private and multicast addresses, and your static routes, always stay
on their normal path.

### Mahan Tunnel

Use this when the line has no public IP (4G/5G, CGNAT) and you want to reach
something inside the network: a camera, a NAS, an internal web page. The
router connects out to the tunnel server. You do not open or forward a port.

![Mahan Tunnel](images/tunnel.png)

1. In the Mahan Tunnel panel, add a device and copy its **device token**. It
   is shown once and starts with `mht_`.
2. On the router open *Mahan Tunnel*, paste the token and press *Connect*.
   Never enter your panel password on the router. If the page asks for a
   *Service domain*, enter the one from your provider and apply it first.
3. Press *New service*: a name, the type of the internal service, the public
   hostname, and the internal IP and port. *Test the internal address* tells
   you whether the router can reach it.
   - **HTTP / HTTPS:** opens in a browser, always over HTTPS from outside.
   - **TCP** (RDP, RTSP, SSH): opens only in the Mahan app, after a login.
   - **Access:** *Login required* unless everyone may see it.

Services take effect at once; there is no *Review and apply*. They also show
in the Mahan Tunnel panel, and changes made there reach the router within a
minute.

- **A service on the router itself** (its own panel or SSH) shows a warning
  first. Only accept it if you really need it, and use a strong password.
  An address on the WAN side, such as the modem in front, asks too.
- **When the subscription ends**, the services stop after the grace period.
  They come back by themselves after you renew.
- **New hardware:** the key of the router is not in backups. Make a new token
  for the device in the panel; the services move along.
- **DDNS** on the same page is for lines that do have a public IP: a fixed
  name that follows the address. Behind CGNAT the page tells you to use the
  tunnel instead.

## 12. Command line and SSH

SSH works from the LAN; the firewall blocks it from the WAN. Everything the
panel does is also available with `mrctl`:

```bash
mrctl show                       # running configuration
```

```bash
mrctl edit                       # edit the candidate in $EDITOR
```

```bash
mrctl diff
```

```bash
mrctl commit -m "guest vlan" --confirm 120
```

```bash
mrctl confirm
```

```bash
mrctl history
```

```bash
mrctl rollback HEAD~1
```

```bash
mahan-selftest                   # health report of every service
```

To allow SSH from an office network on the WAN, add this rule above "drop all
not coming from LAN" (with `mrctl edit`, or with the firewall page):

```yaml
- { chain: input, action: accept, in_interface_list: WAN, src_address: 192.168.1.0/24, protocol: tcp, dst_port: "22", comment: "SSH from office" }
```

`examples/branch-office.yaml` is a full example with VLANs, PPPoE, WireGuard,
OSPF and port forwards.

## 13. Backup, history and rollback

- The whole configuration is one YAML file, kept in a Git repository in
  `/var/lib/mahan-router`. Every apply is a commit.
- **Backup:** open *Settings → Backup* and press *Download backup*. The file
  holds every active setting. Give it a password and the file is encrypted
  (AES-256); without one it is plain YAML that you can read and edit.
  On the console, `mrctl show > backup.yaml` gives the same plain file.
- **Restore:** in *Settings → Backup* choose the file (and type its password
  if it has one) and press *Load backup*. The file becomes unapplied
  changes: look at the diff under *Changes & history* and apply it there,
  in safe mode like any other change. On the console, run
  `mrctl load backup.yaml && mrctl commit --confirm 120` (plain files only).
- **Roll back:** pick any revision under *History*, or run
  `mrctl rollback <hash>`.

![Backup](images/settings-backup.png)

Secrets, such as PPPoE passwords and VPN keys, are part of that file. Use a
file password, or keep plain backups somewhere safe. Panel users and the
panel's HTTPS certificate are not in the backup. On a device whose network
ports have other names, fix the interface names before you apply.

## 14. Upgrading

There is no A/B update yet. To move to a new version:

1. Back up the configuration (see above).
2. Install the new ISO.
3. Load the backup.

Installing an ISO erases the disk. If the router uses Mahan Tunnel, it also
needs a new device token afterwards.

On a router you can reach over SSH, replacing `/usr/sbin/mahan-agent` and
`/usr/sbin/mrctl` and restarting `mahan-agent` also works between minor
versions. The IKEv2 server also needs two packages that
older installs do not have:
`apt install --no-install-recommends libcharon-extauth-plugins libcharon-extra-plugins`.

Mahan Tunnel (new in 0.9.0) needs four more files, from the new ISO or from
`make build frpc`: `/usr/sbin/mahan-tunnel`, `/usr/sbin/frpc`,
`/etc/systemd/system/mahan-tunnel.service` and
`/usr/lib/sysusers.d/mahan-tunnel.conf`. Then run:

```bash
systemd-sysusers && systemctl daemon-reload && systemctl enable --now mahan-tunnel
```

Later upgrades done this way keep the device; no new token is needed.

## 15. Troubleshooting

| Symptom | What to check |
|---|---|
| LAN clients get no address | On VMware, the bridge takes the MAC of its first port. Check that the LAN port group allows it, or set *Forged transmits* to Accept. Run `ip -br link` on the console. |
| The panel does not open | Use **https://**, from a LAN port. The console shows the LAN address. |
| No internet on the router | Run `mahan-selftest`. Check the clock (`date`): a very wrong clock breaks DNSSEC. It is fixed automatically once NTP answers. |
| A change locked you out | Do nothing. After the confirm timeout the router rolls back by itself. |
| VPN server unreachable from outside | Forward the port on the upstream modem or router. Check the rule counters on the firewall page. |
| Mahan Tunnel does not connect | The page says why. For more, run `journalctl -u mahan-tunnel`. |
| A tunnel does not connect | Open its card and click *Show log*. |

Run `mahan-selftest` on the console for a full report of interfaces, services,
the firewall, DNS and the clock.
