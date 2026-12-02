# VPN Share 2.0.0 preview 14

- Wi-Fi and experimental USB-C / USB Ethernet sharing modes in the Windows dashboard.
- Explicit destination selection, USB RNDIS/NCM detection, upstream and wireless-adapter guards and manual-only wired ICS setup.
- USB adapter IP, ICS state, client monitoring and troubleshooting.
- Separate temporary SteamOS RNDIS helper (VPNShare-DeckUSB.sh) and setup guide (STEAM-DECK-USB.md).
- Requires DRD and an available USB device controller on Steam Deck; Windows must recognize the Ethernet gadget. No automatic BIOS changes or driver installation.
- Standalone Windows EXE, no ZIP. Physical Steam Deck / Happ link and VPN egress not yet tested.
