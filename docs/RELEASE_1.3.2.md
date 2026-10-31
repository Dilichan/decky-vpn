# Decky VPN 1.3.2 — AmneziaVPN desktop-style MTU default

- For AmneziaWG profiles without an explicit `[Interface] MTU`, set `MTU = 1376` in the ephemeral config passed to `awg-quick up`, following the Linux desktop AmneziaVPN client default.
- Avoid letting `awg-quick` calculate the tunnel MTU from a potentially incorrect DHCP-provided Wi-Fi MTU (e.g. 576 resulting in 496, below IPv6 minimum 1280).
- Respect user-defined MTU and preserve all `AllowedIPs`, including IPv6 routes.
- Do not modify Wi-Fi MTU, NetworkManager profiles, or saved VPN configurations. Other protocols (including plain WireGuard) remain unchanged.
- Add regression tests for explicit/default MTU, runtime-only configuration, dual-stack, and compatibility with existing tunnel lifecycle tests.

**Limitations:** This reproduces the AmneziaVPN Linux desktop default, not the whole AmneziaVPN network stack. An underlay network genuinely limited to MTU 576 may still fragment or lose large UDP packets. Handshake alone does not prove large-packet transfer succeeds. Validate on a real Steam Deck connected to the problematic Wi-Fi before publishing.
