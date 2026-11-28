# Kumodo

Kumo (雲, cloud) + To/Do (戸, door): a door through the cloud to your home network.

Your home server keeps a WireGuard tunnel open to the VPS. Kumodo listens on public ports on
the VPS and forwards each connection through the tunnel to the home agent, which hands it to
the right device on your LAN. It works behind CGNAT, and no router configuration is needed.

# Screenshots

<img width="1376" height="768" alt="image" src="https://github.com/user-attachments/assets/de02ace4-ed49-4b21-9ba8-9438bd57eb11" />
