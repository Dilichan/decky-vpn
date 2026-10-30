# Decky VPN 1.3.1 — network diagnostics maintenance release

- Improve the error shown when `awg-quick`/`wg-quick` fails while creating an IPv6 default route.
- Detect the reproducible case in which the tunnel MTU from automatic selection falls below the IPv6 minimum (1280); recommend checking DHCP-provided Wi-Fi MTU.
- Increase safe debug-log field length from 500 to 8000 characters, retaining existing secret redaction so the actual error appears in diagnostics.
- Add regression tests for the low-MTU IPv6 route failure.

**Scope:** This release does not automatically change device network settings or remove IPv6 routes from user profiles. Neither action is safe to perform silently. A connection with `AllowedIPs = ::/0` should be retested after correcting the underlying network MTU. `awg-quick` userspace fallback is expected in the absence of the kernel module and is not itself a failure.

**Release gate:** run `tests/run_all.sh` and build `scripts/build-installer.sh` on Steam Deck with the project's Node/pnpm development dependencies installed, then test dual-stack and IPv4-only profiles on real hardware.
