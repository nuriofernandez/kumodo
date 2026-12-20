# Home setup

This guide sets up the **home side** of wgforward: a Linux machine on your LAN
(Raspberry Pi, NAS, mini PC, ...) that keeps a WireGuard tunnel open to the gateway server and
runs `wgf-home`, which forwards tunnel traffic to devices on your LAN and discovers
those devices for the portal.

Set up the gateway server first or in parallel: [GATEWAY-SETUP.md](GATEWAY-SETUP.md).

```
Gateway server (10.8.0.1) ──(wg0)──► this machine 10.8.0.2:4xxxx ──► LAN device 192.168.x.y:PORT
                          wgf-home, API on 10.8.0.2:7070
```

This machine **connects out** to the gateway server, so it works behind CGNAT and needs **no
port forwarding on your router**. Port forwards need no iptables rules and no
`ip_forward` sysctl; only the optional [VPN access to the LAN](#vpn-access-to-the-lan-optional)
uses kernel routing.

## Requirements

- An always-on Linux machine with systemd on the LAN you want to expose
  (Debian / Ubuntu / Raspberry Pi OS commands shown).
- Root / sudo access.
- The gateway server public IP and its WireGuard public key (`GATEWAY_PUBLIC_KEY`).
- The shared `WGF_TOKEN` generated during the gateway server setup.

Give this machine a **static LAN IP or DHCP reservation**, and do the same for any
LAN device you plan to forward to — forwards point at fixed IPs.

---

## 1. Build and copy the binary

On your development machine, from the repo root, build for this machine's CPU:

```sh
make build                    # x86_64 mini PC / NAS
make build GOARCH=arm64       # Raspberry Pi 3/4/5 with 64-bit OS
make build GOARCH=arm         # 32-bit Raspberry Pi OS (set GOARM=7 if needed)
```

```sh
scp bin/wgf-home deploy/wgf-home.service deploy/home.env.example user@HOME_LAN_IP:/tmp/
```

## 2. Install WireGuard

Debian / Ubuntu / Raspberry Pi OS:

```sh
sudo apt update
sudo apt install -y wireguard
```

Arch Linux (the kernel module is built in; `wireguard-tools` provides `wg`,
`wg-quick` and the `wg-quick@.service` unit):

```sh
sudo pacman -S --needed wireguard-tools
```

On Arch, `wg-quick` needs a `resolvconf` implementation **only** if `wg0.conf` has a
`DNS =` line. This setup does not need one (only gateway server traffic goes through the
tunnel), so leave `DNS` out. If you really want it, install `systemd-resolvconf`
(when using systemd-resolved) or `openresolv`.

## 3. Generate the home WireGuard keys

```sh
sudo -i
umask 077
mkdir -p /etc/wireguard
wg genkey | tee /etc/wireguard/home.key | wg pubkey > /etc/wireguard/home.pub
cat /etc/wireguard/home.pub     # <- HOME_PUBLIC_KEY, put it in the gateway server wg0.conf
```

## 4. Configure `wg0`

> **Gateway server uses wg-easy?** This machine is still a plain `wg-quick` client. Skip step 3:
> create a client for this machine in the wg-easy UI, download its config and save
> it as `/etc/wireguard/wg0.conf` (the file name decides the unit name,
> `wg-quick@wg0`). Apply the edits below: `AllowedIPs`, `PersistentKeepalive`, and
> **remove the `DNS =` line**. wg-easy always adds it, and on a system without
> `resolvconf` (stock Arch) it makes `wg-quick@wg0` fail. Use the IP wg-easy
> assigned as `Address` / `WGF_LISTEN`.

Create `/etc/wireguard/wg0.conf`:

```ini
[Interface]
Address    = 10.8.0.2/24
PrivateKey = <contents of /etc/wireguard/home.key>

[Peer]
PublicKey  = <GATEWAY_PUBLIC_KEY>
Endpoint   = GATEWAY_PUBLIC_IP:51820
AllowedIPs = 10.8.0.1/32
PersistentKeepalive = 25
```

Notes:

- `AllowedIPs = 10.8.0.1/32` routes **only** gateway server traffic through the tunnel. Do not
  use `0.0.0.0/0` — your home internet traffic must not go through the gateway server.
- `PersistentKeepalive = 25` keeps the CGNAT/NAT mapping open so the gateway server can reach
  this machine at any time. It is required.
- No `ListenPort` is needed.

Enable and start:

```sh
chmod 600 /etc/wireguard/wg0.conf
systemctl enable --now wg-quick@wg0
wg show                 # "latest handshake" should appear within a few seconds
ping -c3 10.8.0.1       # the gateway server
```

If there is no handshake, check that the gateway server has your `HOME_PUBLIC_KEY` in its
`wg0.conf` and that `51820/udp` is open on the gateway server firewall.

> `wgf-home` is ordered after `wg-quick@wg0` but does not require it: if the tunnel
> is not up yet the bind fails and systemd retries every 3 s.

## 5. Install `wgf-home`

```sh
install -m 755 /tmp/wgf-home /usr/local/bin/wgf-home
install -m 644 /tmp/wgf-home.service /etc/systemd/system/wgf-home.service
mkdir -p /etc/wgforward
install -m 600 /tmp/home.env.example /etc/wgforward/home.env
groupadd -r wgf-dns    # wgf-home.service needs it (Local DNS, see below)
```

## 6. Configure `/etc/wgforward/home.env`

```sh
WGF_TOKEN=<same token as in the gateway server gateway.env>

WGF_LISTEN=10.8.0.2:7070          # agent API on this machine's WireGuard IP
WGF_GATEWAY_IP=10.8.0.1               # only the gateway server may use the API / tunnel ports
WGF_STATE=/var/lib/wgforward/home.json

# LAN subnets that may be scanned and used as forward targets.
# Leave unset to auto-detect from the network interfaces.
#WGF_SUBNETS=192.168.1.0/24

# Name shown in the portal (default: hostname up to the first dot).
#WGF_NAME=home
```

About the settings:

- **`WGF_GATEWAY_IP`** — always set it. Without it the agent warns that tunnel ports
  accept connections from any source that can reach them.
- **`WGF_LISTEN`** — must be the WireGuard IP, not `0.0.0.0`, so the API and tunnel
  ports (`40000-40999` by default) are never exposed on your LAN. Tunnel listeners
  bind to the same IP.
- **`WGF_SUBNETS`** — forwards to IPs outside these subnets are rejected (only
  loopback and these subnets are allowed). Auto-detection picks private IPv4 subnets
  (`/16` to `/30`) on physical interfaces and ignores `wg*`, `docker*`, `br-*`,
  `veth*`, `tailscale*`, etc. Set it explicitly if you have multiple LANs/VLANs or
  if detection picks the wrong one. Subnets larger than 4096 addresses are allowed
  as targets but not swept.

## 7. Start the service

```sh
systemctl daemon-reload
systemctl enable --now wgf-home
journalctl -u wgf-home -f
```

Expected log lines:

```
LAN subnet: 192.168.1.0/24 (iface eth0)
wgf-home 0.1.0 listening on 10.8.0.2:7070 (tunnels bind "10.8.0.2")
forward <id> up: tcp 10.8.0.2:40000 -> 192.168.1.50:443
```

Within ~15 seconds the gateway server log should report `agent <hostname> (0.1.0) online`.

The service runs as an unprivileged dynamic user with only `CAP_NET_ADMIN`, which
it uses for [VPN access to the LAN](#vpn-access-to-the-lan-optional). Routes received from the gateway server are
saved to `/var/lib/wgforward/home.json` and restored on boot, so forwards come back
even before the gateway server reconnects.

## 8. Verify

On this machine:

```sh
ss -lntup | grep 10.8.0.2         # API on :7070 plus one listener per forward
```

From the gateway server:

```sh
curl -s -H "Authorization: Bearer <WGF_TOKEN>" http://10.8.0.2:7070/api/status
```

In the portal (see GATEWAY-SETUP step 9), the **Devices** list should show machines on
your LAN; use **Scan** to force a fresh sweep. Device discovery reads the ARP table
after a quick TCP connect sweep of each subnet, and runs every 5 minutes.

---

## Updating

If the repo is cloned on this machine and Go 1.25+ is installed
(`sudo pacman -S go` on Arch), build and install in place. This builds for this
machine's CPU, installs the binary and unit, and restarts `wgf-home`. Your
`home.env` is never overwritten. On a fresh machine it creates `home.env` from the
example and asks you to edit it before starting.

```sh
git pull
make install        # or make home-install
```

`make install` reinstalls whichever service this machine has an env file for
(`/etc/wgforward/home.env` and/or `gateway.env`). `make home-install` also installs
`/etc/sysctl.d/99-wgforward.conf` (`net.ipv4.ip_forward = 1`) and applies it, for
[VPN access to the LAN](#vpn-access-to-the-lan-optional).

Or build elsewhere and copy the binary:

```sh
scp bin/wgf-home user@HOME_LAN_IP:/tmp/
ssh user@HOME_LAN_IP 'sudo install -m 755 /tmp/wgf-home /usr/local/bin/wgf-home && sudo systemctl restart wgf-home'
```

## VPN access to the LAN (optional)

Port forwards publish one port to the internet. **VPN access** is for you instead:
your laptop or phone, connected to the gateway server's WireGuard as a peer, reaches
the LAN devices you pick in the portal (**VPN access** tab) directly, on every port,
with nothing exposed to the internet.

```
VPN client 10.8.0.3 ──(wg)──► gateway server ──(wg)──► home server ──► LAN device 192.168.1.10
                                                 kernel routing + masquerade
```

This one uses kernel routing, not the userspace proxy. The agent owns a single
nftables table, `inet wgforward`, and rewrites it on every change: VPN traffic
(arriving on `wg0`) may go to the enabled device IPs, and all other forwarded VPN
traffic is dropped. Traffic to enabled devices is masqueraded, so LAN devices answer
the home server and see it as the client. The agent never touches other tables.
The table stays loaded even with no device enabled, and after the agent stops:
`ip_forward` is on for good, so without the drop every VPN client could reach the
whole LAN. The agent loads it again at start.

One-time setup:

1. **This machine:** `make install` (or `make home-install`). It turns on
   `net.ipv4.ip_forward` and gives `wgf-home` `CAP_NET_ADMIN` so it can run `nft`.
   Install nftables if it says `nft` is missing:

   ```sh
   sudo apt install nftables        # Debian / Ubuntu / Raspberry Pi OS
   sudo pacman -S nftables          # Arch
   ```

2. **This machine's `wg0.conf`:** route the whole VPN subnet back through the tunnel,
   so replies reach the VPN clients. It is still not `0.0.0.0/0`.

   ```ini
   [Peer]
   AllowedIPs = 10.8.0.0/24
   ```

   Then `sudo systemctl restart wg-quick@wg0`.

3. **Gateway server:** add the LAN subnet to the home peer, so the gateway server sends
   LAN-bound traffic to this machine. See
   [GATEWAY-SETUP.md](GATEWAY-SETUP.md#vpn-access-to-the-lan-optional).

4. **Each VPN client:** add the LAN subnet to `AllowedIPs` (not needed if it already
   uses `0.0.0.0/0`). To reach LAN devices by name, also set `DNS` to this machine's
   LAN IP (see the dnsmasq note below):

   ```ini
   [Interface]
   DNS = 192.168.1.2

   [Peer]
   AllowedIPs = 10.8.0.0/24, 192.168.1.0/24
   ```

5. **Portal:** open **VPN access** and switch on the devices. The tab shows each
   device's state, plus anything the agent finds missing (`ip_forward`, `nft`,
   `CAP_NET_ADMIN`) or an agent too old for the feature.

Check it on this machine with `sudo nft list table inet wgforward`, and from a VPN
client with `ping 192.168.1.10`.

**DNS with dnsmasq on this machine.** DNS queries to this machine's own LAN IP are
local traffic, not forwarded, so the agent's table never blocks them, and the home
server itself always shows as reachable. dnsmasq must still answer them:

- With `interface=eth0` lines, add `interface=wg0`. With `bind-interfaces`, switch to
  `bind-dynamic`, so dnsmasq still binds `wg0` when it comes up after dnsmasq.
- `local-service` only answers clients on a directly connected subnet. That includes
  `10.8.0.0/24` only while this machine's `wg0` has `Address = 10.8.0.2/24` (not `/32`).
- A host firewall must allow `53/udp` and `53/tcp` in on `wg0`.

**Other firewalls on this machine.** Each nftables/iptables table decides on its own,
so an accept in ours doesn't override a drop in another one. Docker sets the iptables
`FORWARD` policy to `DROP`. If Docker or ufw runs here, also allow `wg0` ↔ LAN
forwarding there, for example:

```sh
sudo iptables -I DOCKER-USER -i wg0 -j ACCEPT
sudo iptables -I DOCKER-USER -o wg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
sudo ufw route allow in on wg0 out on eth0     # ufw
```

Our table still drops VPN traffic to anything you didn't enable.

## Local DNS (optional)

If dnsmasq runs on this machine (for example as the LAN's DNS server, or as the
Wi-Fi access point's), the portal's **Local DNS** tab manages local names like
`nas.home`. Each `.conf` file in `/etc/dnsmasq.d` is a card, and each entry is an
`address=/nas.home/192.168.1.10` line, which also answers for every subdomain
(`photos.nas.home`).

`make install` (or `make home-install`) sets it up when dnsmasq is installed:

- `/etc/dnsmasq.d` becomes `root:wgf-dns`, mode `2775`, and `wgf-home` runs with
  the `wgf-dns` group. That lets it add, replace and remove files there, and write
  nowhere else on the system (see the comments in `deploy/wgf-home.service`). New
  files are `0644`, owned by root; an edited file keeps its owner and mode.
- `wgf-dnsmasq-reload.path` watches the directory. On every change,
  `wgf-dnsmasq-reload.service` checks the config and restarts dnsmasq only if the
  check passes, so a broken file never takes DNS down. The agent itself can't
  restart anything. See what happened with `journalctl -u wgf-dnsmasq-reload`.

dnsmasq must read the directory. Debian and Ubuntu do it by default. On Arch,
uncomment this in `/etc/dnsmasq.conf` (the install prints a note when it's missing):

```ini
conf-dir=/etc/dnsmasq.d/,*.conf
```

Other tools may keep their own files there. Lines that aren't `address=` entries
(comments, `interface=`, `dhcp-range=`…) are kept as they are and in place; the
card only counts them. A file with such lines can't be deleted from the portal.
Symlinks, files that aren't plain text and files the agent can't read are shown
read-only. To hide a file from the portal altogether, add a line
`#Kumodo@ignore` (or `# Kumodo@ignore`) to it: it isn't listed, and the portal can't overwrite or delete
it (not even by creating a file with the same name).

A tool that regenerates its own files may drop entries you add to them, so keep your names in a file of your own (**New file**).

To use another directory, set `WGF_DNSMASQ_DIR` in `home.env`, and change
`ReadWritePaths=` in `wgf-home.service` and `PathChanged=` in
`wgf-dnsmasq-reload.path` to match.

## Troubleshooting

| Symptom | Check |
|---|---|
| `A dependency job for wgf-home.service failed` | Old unit file that required `wg-quick@wg0`. Reinstall `deploy/wgf-home.service` and `daemon-reload`. Then fix the tunnel itself: `systemctl status wg-quick@wg0`. |
| `wg-quick@wg0`: `resolvconf: command not found` | The `DNS = ...` line from a wg-easy config (common on Arch, which ships no `resolvconf`). Remove it from `wg0.conf`. |
| `wg-quick@wg0`: `wg0 already exists` | Tunnel was brought up manually. `wg-quick down wg0`, then `systemctl start wg-quick@wg0`. |
| `wgf-home` fails to start: `cannot assign requested address` | `wg0` is not up yet / has a different IP. `systemctl status wg-quick@wg0`. |
| `a -token ... of at least 16 characters is required` | `WGF_TOKEN` missing or too short in `home.env`. |
| `WARNING: no LAN subnets detected` | Set `WGF_SUBNETS` explicitly. |
| Rule error `target ... is outside the allowed LAN subnets` | Add the subnet to `WGF_SUBNETS` and restart. |
| Log: `dial 192.168.x.y:PORT: connection refused` | Service on the LAN device not running / wrong port. Use **Probe** in the portal. |
| Log: `rejected connection from ...` | Something other than the gateway server (`WGF_GATEWAY_IP`) hit a tunnel port. |
| Tunnel drops after idle periods | `PersistentKeepalive = 25` missing in `wg0.conf`. |
| Handshake OK but large transfers stall | Add `MTU = 1380` under `[Interface]` on both sides. |
| VPN access: "nft not found" / "missing CAP_NET_ADMIN" / "ip_forward is off" | Run `make install` on this machine (and install nftables), then check the tab again. |
| VPN access: device shows *Reachable* but ping times out | Missing a manual step: this machine's `wg0.conf` `AllowedIPs = 10.8.0.0/24`, the gateway server home peer's LAN subnet, the client's `AllowedIPs`, or another firewall here (Docker, ufw) dropping forwarded traffic. |
| VPN access: LAN names don't resolve | Client `DNS` not set to this machine's LAN IP, or dnsmasq not listening on `wg0` (see the dnsmasq note). |
| Local DNS: "does not exist: is dnsmasq installed?" | Install dnsmasq, then `make install` again. |
| Local DNS: a saved name doesn't resolve | `journalctl -u wgf-dnsmasq-reload` shows whether the check failed; on Arch, check the `conf-dir` line. |
| Devices list empty / no hostnames | Hostnames come from reverse DNS (your router). Devices that never answer ARP won't show. |

Note: LAN devices see connections as coming from this machine's LAN IP, not from the
original internet client.

## Uninstall

```sh
systemctl disable --now wgf-home
rm /usr/local/bin/wgf-home /etc/systemd/system/wgf-home.service
rm /etc/sysctl.d/99-wgforward.conf    # ip_forward goes back to off at the next boot
sysctl -w net.ipv4.ip_forward=0       # off now, before removing the table below
nft delete table inet wgforward       # if VPN access was used
systemctl disable --now wgf-dnsmasq-reload.path   # if Local DNS was set up
rm /etc/systemd/system/wgf-dnsmasq-reload.*
chgrp root /etc/dnsmasq.d && chmod 755 /etc/dnsmasq.d
groupdel wgf-dns
rm -r /etc/wgforward /var/lib/wgforward
systemctl daemon-reload
```
