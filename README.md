# Kumodo

Kumo (雲, cloud) + To/Do (戸, door): a door through the cloud to your home network.

Your home server keeps a WireGuard tunnel open to the gateway server. Kumodo listens on public ports on
the gateway server and forwards each connection through the tunnel to the home agent, which hands it to
the right device on your LAN. It works behind CGNAT, and no router configuration is needed.

# Screenshots

<img width="1376" height="768" alt="Status" src=".github/documentation/portal-status.png" />

<img width="1376" height="768" alt="Devices" src=".github/documentation/portal-devices.png" />

<img width="1376" height="768" alt="Port forwards" src=".github/documentation/portal-forwards.png" />

<img width="1376" height="768" alt="VPN access" src=".github/documentation/portal-lan-access.png" />

<img width="1376" height="768" alt="Local DNS" src=".github/documentation/portal-dns.png" />
