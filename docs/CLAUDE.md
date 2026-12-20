# Kumodo

Kumodo (Kumo, cloud + To/Do, door) exposes services on a home network that sits
behind CGNAT through a public gateway server. The two machines are linked by a WireGuard
tunnel. The home side dials out, so no router configuration is needed. Port
forwards are managed from a web portal on the gateway server.

The Go module and binaries keep the original internal name **wgforward**
(`wgf-gateway`, `wgf-home`, `WGF_*` env vars, `/etc/wgforward`, `/var/lib/wgforward`).
"Kumodo" is the product and UI name only. Don't rename the internals without being
asked.

Terminology: the public machine is the **gateway server** (typically a VPS), and the
LAN machine is the **home server**, which runs the home agent. Use these names
everywhere, both in user-facing text and in code (`cmd/gateway`, `wgf-gateway`,
`gateway.env`, `WGF_GATEWAY_IP`, `-gateway-ip`, the `gateway` JSON fields,
`make gateway-install`). Don't reintroduce "vps" names. In the portal, use the short
form "Gateway" where space is tight.

## Privacy rule (important)

The repo is public and must stay anonymous. Never commit real hostnames, domains,
public or LAN IPs, WireGuard keys, tokens, usernames or any detail of the
maintainer's servers or homelab. That includes code comments, tests, docs and
examples. Use generic placeholders (`gateway.example.com`, `myserver`,
`192.168.1.0/24`, `GATEWAY_PUBLIC_IP`). The `10.8.0.x` WireGuard addresses are the
documented generic defaults and are fine.

## Architecture

```
Internet ──► gateway server :PUBLIC_PORT ──(WireGuard)──► home WG_IP:TUNNEL_PORT ──► LAN device IP:PORT
             wgf-gateway                          wgf-home
             portal on gateway server WG IP:8080 (VPN-only)
```

- **wgf-gateway** (`cmd/gateway`) runs on the gateway server. It stores the rules, opens a public
  listener per rule, serves the portal (static files embedded with `go:embed web`)
  and pushes the full route list to the agent every 15s and on every change
  (`PUT /api/routes`).
- **wgf-home** (`cmd/home`) runs on a LAN machine. It listens on one tunnel port per
  route, bound to its WireGuard IP, and relays traffic to the LAN target. It also
  discovers LAN devices and scans their ports.
- All port forwarding is **userspace TCP/UDP proxying** (`internal/forward`): no
  iptables, NAT or `ip_forward`. The downside is that LAN services see the home
  agent as the client IP, not the real client.
- The one kernel-level exception is **VPN access to the LAN** (`internal/lanaccess`):
  other WireGuard peers of the gateway server (`10.8.0.0/24`) reach the LAN devices
  enabled on the portal's VPN access tab, routed by the home server's kernel. The agent
  owns exactly one nftables table, `inet wgforward`, and rewrites it whole with
  `nft -f -` (atomic) on every push: a forward chain accepts `iifname wg0` to the
  enabled IPs and drops everything else forwarded from `wg0`, and a nat postrouting
  chain masquerades traffic to the enabled IPs. Never touch other tables. The table
  is never deleted (empty list = drop only; it outlives the agent, and boot loads it
  even with nothing saved): `ip_forward` is on for good, so removing it would
  open the whole LAN to VPN clients. It
  shells out to `nft` so `go.mod` stays dependency-free. DNS from VPN clients to the
  home server's own LAN IP is input traffic, never blocked by this table.
  The gateway server pushes the full list (`PUT /api/lan-access`) after the routes on
  every sync; a 404 means an older agent, shown as "too old" on the tab.
- **Local DNS** (`internal/dnsmasq`): the agent edits `address=/<domain>/<ip>` lines
  in the `.conf` files of dnsmasq's conf-dir (`WGF_DNSMASQ_DIR`, default
  `/etc/dnsmasq.d`); other tools (e.g. an access point) may own files there too.
  Only lines in exactly the canonical form (lowercase domain, canonical IP) are
  entries; every other line is kept verbatim and in place. On a PUT, entries that
  stay keep their line, removed lines are reused by added ones, and the rest are
  appended after the last entry. A file with other lines can't be deleted; a
  symlink, non-regular, non-UTF-8 or CRLF file, or one over 1 MiB is read-only.
  A file with a line that trims to exactly `#Kumodo@ignore` or `# Kumodo@ignore` is hidden: left out of
  `GET /api/dns`, and PUT/DELETE on its name are refused with 409.
  Writes are temp file + rename in the same directory (a dotfile, which dnsmasq
  skips). A new file is `0644` and chowned to the directory's owner; a replaced one
  keeps its mode and owner. Each file carries a short content hash; a PUT or
  DELETE must send the hash it read (PUT `""` = create only), else 409.
  The agent never restarts dnsmasq: the root-side `wgf-dnsmasq-reload.path` unit
  sees the change and its service runs the dnsmasq check (Debian's
  `systemd-helper checkconfig`, which includes `CONFIG_DIR`, or `dnsmasq --test`)
  before `systemctl try-restart dnsmasq`, so a bad config never takes DNS down.
  Unchanged content is not rewritten, since every write restarts dnsmasq. A 404 from
  an older agent shows as "too old" on the tab.
- Each rule gets a **tunnel port** from `WGF_TUNNEL_PORTS` (default
  `40000-40999`), allocated by the gateway server and stable for the rule's life. The gateway server
  forwards `public_port → agentWGIP:tunnel_port`; the agent forwards
  `tunnel_port → target_ip:target_port`.
- A rule with `public_port` 0 is **tunnel only**: the gateway server opens no public
  listener, and the route still goes to the agent. A reverse proxy on the gateway server
  (e.g. Caddy) points at `agentWGIP:tunnel_port` directly; the agent's source-IP check
  already allows it.
- The agent persists the last routes and VPN access list it received (`home.json`,
  `{routes, lan_access}`; the old bare routes array still loads) and restores them
  at boot, so forwards come back before the gateway server reconnects.

### Security model
- Portal: one password (`WGF_PASSWORD`), constant-time compare, 1s delay on
  failure, in-memory session cookie (HttpOnly, SameSite=Strict, 7 days). It
  should bind to the gateway server WireGuard IP so it is only reachable over the VPN or an
  SSH tunnel.
- Gateway server ↔ agent: bearer token `WGF_TOKEN` (at least 16 chars, the same on both
  sides). The agent also rejects API and tunnel traffic from any source IP other
  than `WGF_GATEWAY_IP`.
- The agent only forwards, probes or scans targets inside its LAN subnets (plus
  loopback) unless started with `-allow-any-target`.
- Strict CSP: `default-src 'self'`, no inline scripts **or inline styles**. Never
  use `style="..."` attributes or `<script>` blocks in the portal. Setting
  properties through `el.style` in JS is allowed.

## Layout

```
cmd/gateway/         main.go (flags), server.go (HTTP API, sync loop, sessions),
                 store.go (rules + saved device names, JSON file), agent.go (agent client),
                 publicip.go (public IPv4 lookup via https://ipinfo.io/ip at start + every 6h),
                 lanaccess.go (VPN access toggle handler + push to the agent),
                 dns.go (Local DNS proxy to the agent)
cmd/gateway/web/     index.html, app.js, style.css, icon.png (portal, vanilla JS, no build step)
cmd/home/        main.go (agent: routes, devices, probe, port scan, home.json state),
                 lanaccess.go (validate + apply the VPN access list, status),
                 dns.go (Local DNS handlers)
internal/dnsmasq conf-dir files: parse/edit `address=` entries keeping other lines (conf.go),
                 name/domain/IP validation, safe load and atomic write (dir.go)
internal/lanaccess nftables ruleset text (Ruleset, table-tested), Apply via `nft -f -`,
                 host requirement checks (ip_forward, nft, CAP_NET_ADMIN), IfaceOf
internal/forward  declarative forward manager: Apply(specs) starts/stops/restarts listeners
internal/discovery LAN subnet detection, ARP table parsing (/proc/net/arp, `arp -an` fallback),
                 subnet sweep (TCP connect to port 9 to fill ARP), reverse DNS, ScanPorts/CommonPorts
internal/shared  types shared by gateway server and agent (Route, Device, AgentStatus, PortScanRequest...)
deploy/          systemd units (incl. wgf-dnsmasq-reload.path/.service), *.env.example, wgf-home.sysctl.conf (ip_forward drop-in)
docs/            GATEWAY-SETUP.md, HOME-SETUP.md operator guides (keep in sync with code changes)
```

The project uses only the standard library (Go 1.25+, `go.mod` has no
dependencies). Keep it that way unless there's a strong reason.

## HTTP APIs

**Agent** (`wgf-home`, bearer token + source IP check):
`GET /api/status` · `PUT /api/routes` (full desired list) · `GET /api/devices[?scan=1]` ·
`POST /api/probe {ip,port}` · `POST /api/portscan {ip,full}` (one at a time, 409 if busy) ·
`PUT /api/lan-access` (full list of device IPs; returns `{ips, error, problems}`).
`GET /api/dns` (`{dir, available, error, files: [{name, hash, entries: [{domain, ip}],
other_lines, read_only}]}`) · `PUT /api/dns/{file} {hash, entries}` (full desired
entries; 400 invalid, 409 conflict, both with a message for the user) ·
`DELETE /api/dns/{file}?hash=`.
`GET /api/status` includes the same `lan_access` object.

**Portal** (`wgf-gateway`, session cookie; JSON bodies need `Content-Type: application/json`):
`POST /api/login|logout` · `GET /api/state` · `GET /api/devices[?scan=1]` ·
`PUT|DELETE /api/devices/{ip}` (saved name/notes) · `POST /api/devices/{ip}/scan {full}` ·
`POST /api/rules` · `PUT|DELETE /api/rules/{id}` · `POST /api/probe` ·
`PUT /api/lan-access/{ip} {enabled}` · `GET /api/dns` · `PUT|DELETE /api/dns/{file}`
(proxied to the agent, PUT bodies up to 1 MiB like the agent's, not the usual
64 KiB; 400/409 bodies pass through, an older agent gives
`available: false` with a "too old" error).

`/api/state` returns agent status, rules with live gateway server and home stats, the reserved
ports, the tunnel range, the version, the detected `public_host`, and `gateway`
(hostname, start time, listen address, agent URL), and `lan_access`
(`enabled` IPs, gateway → agent `error`, the agent's `status`).

When adding a field shared by both binaries, keep the gateway server tolerant of an older
agent, because users may update one machine before the other. The UI already
follows this pattern: `agentName()` falls back from `name` to `hostname`.

## Device discovery and port scanning
- Every `-scan-interval` (default 5 min, flag only) and on "Scan network", the agent runs
  three steps:
  1. sweep the subnets (skips subnets with more than 4096 addresses), then read
     ARP and reverse DNS;
  2. **quick port scan** of every online device: `discovery.CommonPorts` plus
     ports used by existing routes;
  3. merge the results.
- **Full scan** (1–65535, 1024 workers, 500ms timeout) runs only on demand for one
  device and replaces its port list.
- Merge semantics: a quick scan only updates the ports it probed, so ports found
  by a full scan survive. See `setPorts`.
- Device fields: `ports`, `ports_scanned`, `full_scan`.

## Config (env vars, flags mirror them)

Gateway server: `WGF_TOKEN`, `WGF_PASSWORD`, `WGF_LISTEN` (portal, default `10.8.0.1:8080`),
`WGF_AGENT` (default `http://10.8.0.2:7070`), `WGF_DATA`, `WGF_BIND`, `WGF_RESERVED`
(default `22,51820`; the portal port is added automatically), `WGF_TUNNEL_PORTS`.
The public IP is always auto-detected; there is intentionally no setting for it.

Home: `WGF_TOKEN`, `WGF_LISTEN` (API and tunnel bind, default `10.8.0.2:7070`),
`WGF_GATEWAY_IP`, `WGF_STATE`, `WGF_SUBNETS` (default: auto-detect private IPv4 on
physical interfaces; ignores wg/docker/veth/tailscale…), `WGF_NAME` (display name,
default: hostname up to the first dot), `WGF_TUNNEL_BIND`, `WGF_DNSMASQ_DIR` (default
`/etc/dnsmasq.d`; also change `ReadWritePaths=` and the path unit if you change it).

## Build, test, deploy

```sh
make build                 # cross-compile both to bin/ (GOOS=linux GOARCH=amd64; override GOARCH=arm64)
make test                  # go vet + go test
make install               # ON either machine after git pull: runs gateway-install and/or home-install,
                           # whichever has an /etc/wgforward/*.env
make gateway-install       # ON the gateway server from a checkout: native build, install binary+unit, restart
make home-install          # ON the home server: same for wgf-home, plus the ip_forward sysctl drop-in
                           # and an nft presence hint (for VPN access); if dnsmasq is
                           # installed, the Local DNS reload path unit
```

Install targets never overwrite an existing `/etc/wgforward/*.env`. On the first
install they create it from the example and stop.

`bin/` and `.idea/` are gitignored. `node --check cmd/gateway/web/app.js` is a quick
syntax check for the portal.

`nft` can't run on macOS: there the VPN access status reports "needs Linux with
nftables" and the rest works. To test the nft side, run the linux `wgf-home` in a
Debian container with `--cap-add NET_ADMIN`, a dummy `wg0` and `nftables` installed.
To test Local DNS with its units, boot a Debian container with systemd as PID 1
(`--privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw`, `/sbin/init`)
with dnsmasq installed, run `make home-system`, install the unit and a linux
`wgf-home`, then PUT entries with curl and `dig @127.0.0.1`.

Local end-to-end test without WireGuard: run both binaries on loopback, e.g.
`wgf-home -listen 127.0.0.1:17070 -gateway-ip 127.0.0.1 -subnets 127.0.0.0/8 …` and
`wgf-gateway -listen 127.0.0.1:18080 -agent http://127.0.0.1:17070 …` with the same
`-token`. Note that macOS has no ARP entry for 127.0.0.1, so that "device" shows
as offline.

## Deployment gotchas
- systemd units are **ordered after** `wg-quick@wg0` (and `docker.service` on
  the gateway server) but do **not** require it. If the WireGuard IP isn't assigned yet, the
  bind fails with "cannot assign requested address" and systemd retries every 3s
  (`StartLimitIntervalSec=0`). That error almost always means the tunnel is down.
- Units run with `DynamicUser`, `ProtectSystem=strict` and `StateDirectory=wgforward`.
  The gateway server unit gets `CAP_NET_BIND_SERVICE` for ports below 1024; the home
  unit gets `CAP_NET_ADMIN` (ambient and bounding set) so the `nft` it runs can load
  the VPN access table, plus `CAP_CHOWN`, `SupplementaryGroups=wgf-dns` and
  `ReadWritePaths=-/etc/dnsmasq.d` for Local DNS. `make home-system` creates the
  static `wgf-dns` group (always: the unit fails without it) and makes the
  directory `root:wgf-dns 2775`; temp file + rename needs only directory write
  permission, so no `CAP_DAC_OVERRIDE` (it would read every secret on the host).
  `PrivateDevices`, `ProtectKernelTunables` and `ProtectControlGroups` close
  `/dev`, `/sys`, `/proc/sys` and cgroups, which `ProtectSystem=strict` leaves
  writable.
- VPN access also needs manual steps make can't do (documented in HOME-SETUP and
  GATEWAY-SETUP): home `wg0.conf` `AllowedIPs = 10.8.0.0/24`, the LAN subnet on the
  gateway server's home peer, the LAN subnet in each client's `AllowedIPs`, and
  dnsmasq on `wg0`. Other firewalls on the home server (Docker's `FORWARD DROP`, ufw)
  can still drop the forwarded traffic: each table decides on its own.
- WireGuard on the gateway server via a **wg-easy** container must use `network_mode: host`.
  On a bridge network, `wg0` and its IP exist only inside the container. With host
  networking Docker rejects `sysctls:`, so set them on the host instead.
- wg-easy client configs include `DNS =`, which breaks `wg-quick` on systems
  without `resolvconf` (e.g. stock Arch). The home config should have
  `AllowedIPs = <gateway server WG IP>/32` (not `0.0.0.0/0`) and `PersistentKeepalive = 25`.
- A connection timeout on a public port usually means a firewall (ufw, iptables or
  the cloud provider) is blocking it before it reaches `wgf-gateway`. A reset or empty
  reply points at the tunnel or the home side.

## Portal UI conventions
- Hash routing (`#status`, `#devices`, `#forwards`, `#lan-access`, `#dns`, `#about`), left sidebar
  (horizontal tab strip under 760px).
- `renderAll()` re-renders only the visible view. The state polls every 4s and
  devices every 30s. `#dns` loads on open and after each change only, never on the
  poll, so a half-typed entry survives.
- Build DOM with the `h("tag.class", attrs, ...children)` helper. Children are
  text nodes, so never use `innerHTML` with data.
- Port forwards are created and edited only on the Port forwards tab. Other tabs
  link there with `forwardPort(ip, port)` (opens the add dialog prefilled) or
  `showRule(id)` (jumps there and highlights the row).
- Overall status pill: **Operational** / **Degraded** (any forward error) /
  **Agent offline**.
- Light and dark themes come from the CSS variables in `:root`. Keep both working,
  and check the layout at phone width.
