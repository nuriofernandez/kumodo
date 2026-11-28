# VPS setup

This guide sets up the **public side** of wgforward: a VPS with a public IP that
accepts traffic on public ports and forwards it over WireGuard to the home agent
(see [HOME-SETUP.md](HOME-SETUP.md)), which delivers it to devices on your LAN.

```
Internet ──► VPS :PUBLIC_PORT ──(wg0)──► home 10.8.0.2:4xxxx ──► LAN device :PORT
             wgf-vps                     wgf-home
             portal on 10.8.0.1:8080 (VPN only)
```

The home server dials out to the VPS, so it works behind CGNAT. All forwarding is
done in userspace by `wgf-vps` / `wgf-home`: **no iptables NAT rules and no
`ip_forward` sysctl are needed** on either machine.

## Addresses used in this guide

| What                    | Value            | Where it is configured          |
|-------------------------|------------------|---------------------------------|
| VPS WireGuard IP        | `10.8.0.1`       | `wg0.conf`, `WGF_LISTEN`, home `WGF_VPS_IP` |
| Home WireGuard IP       | `10.8.0.2`       | `wg0.conf`, `WGF_AGENT`, home `WGF_LISTEN` |
| Your laptop (optional)  | `10.8.0.3`       | `wg0.conf` (to reach the portal) |
| WireGuard port          | `51820/udp`      | `wg0.conf`, `WGF_RESERVED`      |
| Portal                  | `10.8.0.1:8080`  | `WGF_LISTEN`                    |
| Agent API               | `10.8.0.2:7070`  | `WGF_AGENT`                     |
| Tunnel port range       | `40000-40999`    | `WGF_TUNNEL_PORTS` (on home's wg IP only) |

If you change any of these, change them consistently on both machines.

## Requirements

- A Linux VPS with a public IPv4 address and systemd (Debian/Ubuntu commands shown).
- Root / sudo access.
- Go 1.25+ on the machine where you build (can be your laptop).

---

## 1. Build the binaries

On your development machine, from the repo root:

```sh
make build                 # linux/amd64 -> bin/wgf-vps, bin/wgf-home
# For an ARM VPS:  make build GOARCH=arm64
```

Copy the VPS binary and deploy files to the server:

```sh
scp bin/wgf-vps deploy/wgf-vps.service deploy/vps.env.example root@VPS_PUBLIC_IP:/tmp/
```

## 2. Install WireGuard

> **Already running wg-easy (Docker, `network_mode: host`)?** Skip steps 2–4 and
> follow [Using wg-easy instead of wg-quick](#using-wg-easy-instead-of-wg-quick)
> below, then continue at step 5.

```sh
sudo apt update
sudo apt install -y wireguard
```

## 3. Generate the VPS WireGuard keys

```sh
sudo -i
umask 077
mkdir -p /etc/wireguard
wg genkey | tee /etc/wireguard/vps.key | wg pubkey > /etc/wireguard/vps.pub
cat /etc/wireguard/vps.pub      # <- VPS_PUBLIC_KEY, needed by the home server
```

You also need the home server's public key (`HOME_PUBLIC_KEY`). Generate it now by
following step 2–3 of [HOME-SETUP.md](HOME-SETUP.md), then come back.

## 4. Configure `wg0`

Create `/etc/wireguard/wg0.conf` (mode `600`):

```ini
[Interface]
Address    = 10.8.0.1/24
ListenPort = 51820
PrivateKey = <contents of /etc/wireguard/vps.key>

# Home server (behind CGNAT, connects to us)
[Peer]
PublicKey  = <HOME_PUBLIC_KEY>
AllowedIPs = 10.8.0.2/32

# Optional: your laptop, to reach the portal over the VPN (see step 9)
#[Peer]
#PublicKey  = <LAPTOP_PUBLIC_KEY>
#AllowedIPs = 10.8.0.3/32
```

No `Endpoint` is set for the home peer: the home side initiates the connection and
keeps it alive.

Enable and start it:

```sh
chmod 600 /etc/wireguard/wg0.conf
systemctl enable --now wg-quick@wg0
wg show
```

> `wgf-vps` does not hard-depend on `wg-quick@wg0`: it is only ordered after it, and
> if `10.8.0.1` is not assigned yet the bind fails and systemd retries every 3 s.

### Using wg-easy instead of wg-quick

If WireGuard runs in a [wg-easy](https://github.com/wg-easy/wg-easy) container with
`network_mode: host`, the `wg0` interface and its `10.8.0.1` address live on the
host, so `wgf-vps` can bind to them directly. There is no `wg-quick@wg0` unit — that
is fine, the service does not require it.

1. **Check the server address.** wg-easy's default subnet is `10.8.0.0/24` with the
   server on `10.8.0.1`, which matches this guide. Confirm on the host:

   ```sh
   ip -4 addr show wg0        # must show inet 10.8.0.1/24
   ```

   If wg-easy uses another subnet, use that server IP in `WGF_LISTEN` and the home
   `WGF_VPS_IP`.

   If you get `Device "wg0" does not exist`, the container is on a bridge network
   (`docker inspect wg-easy --format '{{.HostConfig.NetworkMode}}'` prints a network
   name) and `wg0` only exists inside the container. Switch it to host networking:
   in the compose file set `network_mode: host`, remove `ports:` and `networks:`,
   and **remove `sysctls:`** (Docker rejects them with host networking). Set them on
   the host instead:

   ```sh
   cat <<'EOF' | sudo tee /etc/sysctl.d/99-wg-easy.conf
   net.ipv4.ip_forward = 1
   net.ipv4.conf.all.src_valid_mark = 1
   net.ipv6.conf.all.forwarding = 1
   net.ipv6.conf.default.forwarding = 1
   EOF
   sudo sysctl --system
   docker compose up -d --force-recreate
   ```

2. **Create a client for the home server** in the wg-easy UI (e.g. `home`) and note
   the IP it gets. This guide assumes `10.8.0.2`; if it is different, use that IP in
   `WGF_AGENT` here and in `WGF_LISTEN` on the home side.

3. **Download that client's config** and use it as the home `wg0.conf`, but edit it
   before use (see [HOME-SETUP.md](HOME-SETUP.md) step 4):
   - `AllowedIPs = 10.8.0.1/32` — wg-easy defaults to `0.0.0.0/0, ::/0`, which
     would route all home internet traffic through the VPS.
   - `PersistentKeepalive = 25` — required behind CGNAT (wg-easy may default to 0).
   - Remove the `DNS = ...` line unless you want the VPS DNS at home.

   You can also set these as client/global defaults in the wg-easy UI.

4. **Reserve the wg-easy UI port** so it can never be forwarded:
   `WGF_RESERVED=22,51820,51821` in step 7.

5. In the systemd unit the line `After=... docker.service` makes `wgf-vps` start
   after Docker; until the container has brought `wg0` up, `wgf-vps` keeps retrying.

To reach the portal over the VPN (step 9, option B), just create another wg-easy
client for your laptop.

## 5. Firewall

Open SSH, WireGuard, and any **public ports you plan to forward**. With `ufw`:

```sh
ufw allow 22/tcp
ufw allow 51820/udp
# Allow the portal only over WireGuard:
ufw allow in on wg0 to any port 8080 proto tcp
# Then, for every forward you create in the portal, e.g.:
ufw allow 443/tcp
ufw enable
```

Remember to also open the same ports in your cloud provider's firewall / security
group if it has one.

`wgf-vps` refuses to forward the ports listed in `WGF_RESERVED` (default `22,51820`),
the portal port, and anything inside the tunnel range. If your SSH runs on another
port, add it to `WGF_RESERVED`.

## 6. Install `wgf-vps`

```sh
install -m 755 /tmp/wgf-vps /usr/local/bin/wgf-vps
install -m 644 /tmp/wgf-vps.service /etc/systemd/system/wgf-vps.service
mkdir -p /etc/wireguard /etc/wgforward
install -m 600 /tmp/vps.env.example /etc/wgforward/vps.env
```

## 7. Configure `/etc/wgforward/vps.env`

Generate the shared token **once** and use the same value on the home server:

```sh
openssl rand -hex 32
```

Edit `/etc/wgforward/vps.env`:

```sh
WGF_TOKEN=<the token you just generated>     # must match home.env
WGF_PASSWORD=<a strong portal password>

WGF_LISTEN=10.8.0.1:8080                     # portal, VPN-only
WGF_AGENT=http://10.8.0.2:7070               # home agent API
WGF_DATA=/var/lib/wgforward/vps.json

WGF_RESERVED=22,51820
WGF_TUNNEL_PORTS=40000-40999
```

Optional: `WGF_BIND=<public IP>` binds public listeners to a single address instead of
all interfaces.

The public IP shown in the portal is detected automatically. At startup and every 6
hours, `wgf-vps` asks `https://ipinfo.io/ip`. The VPS needs outbound HTTPS for this.

## 8. Start the service

```sh
systemctl daemon-reload
systemctl enable --now wgf-vps
journalctl -u wgf-vps -f
```

You should see `portal on http://10.8.0.1:8080`. Until the home agent is running
you will see `agent sync failed ...` — that is expected. Once the home side is up,
the log shows `agent <hostname> (0.1.0) online`.

The service runs as a dynamic, unprivileged user with only `CAP_NET_BIND_SERVICE`
(so it can bind ports below 1024). State is stored in `/var/lib/wgforward/vps.json`.

## 9. Reach the portal

The portal listens only on the WireGuard address, so it is not exposed to the
internet. Pick one way to reach it:

**Option A — SSH tunnel (no extra setup):**

```sh
ssh -L 8080:10.8.0.1:8080 root@VPS_PUBLIC_IP
# then open http://localhost:8080
```

**Option B — add your laptop as a WireGuard peer:**

On the laptop, generate a key pair and use this config:

```ini
[Interface]
Address    = 10.8.0.3/32
PrivateKey = <LAPTOP_PRIVATE_KEY>

[Peer]
PublicKey  = <VPS_PUBLIC_KEY>
Endpoint   = VPS_PUBLIC_IP:51820
AllowedIPs = 10.8.0.1/32
PersistentKeepalive = 25
```

Uncomment the laptop peer in the VPS `wg0.conf`, then `systemctl restart wg-quick@wg0`
and open `http://10.8.0.1:8080`.

Log in with `WGF_PASSWORD`. From the portal you can browse discovered LAN devices,
create TCP/UDP forwards (public port → LAN IP:port) and probe targets.

## 10. Verify end-to-end

From the VPS:

```sh
wg show                                  # "latest handshake" should be recent
ping -c3 10.8.0.2                        # home over the tunnel
curl -s -H "Authorization: Bearer $(grep ^WGF_TOKEN= /etc/wgforward/vps.env | cut -d= -f2)" \
     http://10.8.0.2:7070/api/status     # agent JSON status
```

Create a forward in the portal, open the port in the firewall (step 5), then from
outside: `curl -v http://VPS_PUBLIC_IP:<public port>/`.

---

## Updating

If the repo is cloned on the VPS and Go 1.25+ is installed there, build and install
in place. This builds for the VPS's own CPU, installs the binary and unit, and
restarts `wgf-vps`. Your `vps.env` is never overwritten. On a fresh machine it creates
`vps.env` from the example and asks you to edit it before starting.

```sh
git pull
make vps-install
```

Or build elsewhere and copy the binary:

```sh
scp bin/wgf-vps root@VPS_PUBLIC_IP:/tmp/
ssh root@VPS_PUBLIC_IP 'install -m 755 /tmp/wgf-vps /usr/local/bin/wgf-vps && systemctl restart wgf-vps'
```

Rules survive restarts (`/var/lib/wgforward/vps.json`). Back that file up if you care
about your rules.

## Troubleshooting

| Symptom | Check |
|---|---|
| `agent sync failed: ... connection refused / timeout` | Is `wgf-home` running? `wg show` handshake recent? `ping 10.8.0.2` works? |
| `agent ... 401 Unauthorized` | `WGF_TOKEN` differs between `vps.env` and `home.env`. |
| `agent ... 403 Forbidden` | Home `WGF_VPS_IP` is not `10.8.0.1`. |
| Forward shows `bind: address already in use` | Another process uses that public port on the VPS (`ss -lntup`). |
| Forward shows `permission denied` | Port < 1024 and the unit's `CAP_NET_BIND_SERVICE` was removed. |
| Forward is green but unreachable from internet | ufw / cloud firewall not opened for that port. |
| Home rule shows `outside the allowed LAN subnets` | Target IP not in the home agent's `WGF_SUBNETS`. |
| Large transfers stall | Lower MTU: add `MTU = 1380` under `[Interface]` on both sides. |
| `Unit wg-quick@wg0.service not found` | Old unit file. Reinstall `deploy/wgf-vps.service` (no longer requires wg-quick), then `systemctl daemon-reload`. |
| Log: `listen tcp 10.8.0.1:8080: bind: cannot assign requested address` | `wg0` not up yet (wg-easy container stopped?). `ip addr show wg0`. |

Note: LAN devices see connections coming from the home server's LAN IP, not the
original client IP (userspace proxy, no source-IP preservation).

## Uninstall

```sh
systemctl disable --now wgf-vps
rm /usr/local/bin/wgf-vps /etc/systemd/system/wgf-vps.service
rm -r /etc/wgforward /var/lib/wgforward
systemctl daemon-reload
```
