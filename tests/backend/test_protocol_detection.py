"""SPEC §1 — config type detection: core._config_protocol / core._quick_cmd_for.

Expected values come from tests/SPEC.md §1 (and §2 for what counts as an
AmneziaWG key), never from the plugin code. The sample configs follow the
official formats:

* WireGuard / AmneziaWG INI: amneziawg-tools v3.1.20260812, src/config.c;
  wg-quick keys: src/wg-quick/linux.bash (same tag);
* Amnezia native link: vpn:// + base64url(qCompress(JSON)), layout per SPEC-6.4;
* sing-box JSON: top-level fields from sing-box docs/configuration/index.md;
* Hysteria 2 client YAML: top-level `server` / `auth`, as in
  apernet/hysteria app/cmd/client_test.yaml.

All key material is fake (see fake_key()).
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import base64
import hashlib
import itertools
import json
import struct
import unittest
import zlib

from decky_vpn_core import core


def fake_key(label: str) -> str:
    """A syntactically valid WireGuard key (base64 of 32 bytes) that is obviously
    fake: derived from `label`, always starts with "FAKE"."""
    for n in itertools.count():
        digest = hashlib.sha256(f"decky-vpn-tests:{label}:{n}".encode()).digest()
        key = "FAKE" + base64.b64encode(digest).decode()[4:]
        if "+" in key[5:30] and "/" in key[5:30]:
            return key


PRIV = fake_key("iface-private")
PUB = fake_key("peer-public")
PSK = fake_key("peer-preshared")
HPK = fake_key("header-protection")

I1_DNS = ("<r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c"
          "000100010000105a00044d583737>")

# ── WireGuard ────────────────────────────────────────────────────────────────

WG_PLAIN = f"""[Interface]
PrivateKey = {PRIV}
Address = 10.66.66.2/32, fd42:42:42::2/128
DNS = 1.1.1.1, 1.0.0.1
MTU = 1420

[Peer]
PublicKey = {PUB}
PresharedKey = {PSK}
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"""

# Commercial-provider style export: comment lines with "=" in them.
WG_COMMENTED = f"""[Interface]
# Key for steamdeck
# Bouncing = 7
# NetShield = 1
# Moderate NAT = off
# NAT-PMP (Port Forwarding) = off
# VPN Accelerator = on
PrivateKey = {PRIV}
Address = 10.2.0.2/32
DNS = 10.2.0.1

[Peer]
# NL#42
PublicKey = {PUB}
AllowedIPs = 0.0.0.0/0
Endpoint = 198.51.100.77:51820
"""

# wg-quick hooks that mention "route" / "server" (words a JSON/YAML sniffer might grab).
WG_WITH_HOOKS = f"""[Interface]
PrivateKey = {PRIV}
ListenPort = 51821
FwMark = 0xca6c
Address = 10.0.0.2/24
DNS = 10.0.0.1
Table = off
PreUp = sysctl -w net.ipv4.ip_forward=1
PostUp = ip -4 route add 0.0.0.0/0 dev %i table 51820
PreDown = ip -4 route del 0.0.0.0/0 dev %i table 51820
PostDown = logger -t wg-quick "route to server removed"
SaveConfig = false

[Peer]
PublicKey = {PUB}
PresharedKey = {PSK}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = vpn.example.net:51820
PersistentKeepalive = 25
"""

# ── AmneziaWG ────────────────────────────────────────────────────────────────

AWG_1X = f"""[Interface]
Address = 10.8.1.2/32
DNS = 1.1.1.1, 1.0.0.1
PrivateKey = {PRIV}
Jc = 4
Jmin = 40
Jmax = 70
S1 = 52
S2 = 16
H1 = 1062413093
H2 = 1414231823
H3 = 1983495632
H4 = 1759863921

[Peer]
PublicKey = {PUB}
PresharedKey = {PSK}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.23:37812
PersistentKeepalive = 25
"""

AWG_2X = f"""[Interface]
PrivateKey = {PRIV}
Address = 10.8.1.3/32
DNS = 1.1.1.1
Jc = 5
Jmin = 10
Jmax = 50
S1 = 110
S2 = 58
S3 = 24
S4 = 12
H1 = 811145264-1247462367
H2 = 1473618935-1718297520
H3 = 1925016847-2083761930
H4 = 2296301841-2645218790
I1 = {I1_DNS}
I2 = <b 0x474554202f20485454502f312e310d0a><rc 16><t>

[Peer]
PublicKey = {PUB}
PresharedKey = {PSK}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 198.51.100.23:37812
PersistentKeepalive = 25
"""

AWG_3 = f"""[Interface]
PrivateKey = {PRIV}
Address = 10.8.2.2/32
DNS = 1.1.1.1, 1.0.0.1
MTU = 1376
Jc = 3
Jmin = 64
Jmax = 256
S1 = 15
S2 = 18
S3 = 20
S4 = 23
H1 = 811145264-1247462367
H2 = 1473618935-1718297520
H3 = 1925016847-2083761930
H4 = 2296301841-2645218790
I1 = {I1_DNS}
HeaderProtectionKey = {HPK}
ContentPaddingAddition = 10-100
RekeyAfterTime = 100-120
RandomTrailers = on
DisableCookies = on

[Peer]
PublicKey = {PUB}
PresharedKey = {PSK}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 192.0.2.44:443
PersistentKeepalive = 25
AdvancedSecurity = on
"""


def amnezia_link(ini_config: str) -> str:
    """Native Amnezia share link, built the way SPEC-6.4 describes it: vpn:// +
    unpadded base64url of Qt qCompress (4-byte big-endian length + zlib) over JSON;
    the config sits in containers[].awg.last_config (a JSON string with "config")."""
    last_config = json.dumps({"config": ini_config, "hostName": "198.51.100.23", "port": 37812})
    document = {
        "containers": [{
            "container": "amnezia-awg",
            "awg": {"last_config": last_config, "port": "37812", "transport_proto": "udp"},
        }],
        "defaultContainer": "amnezia-awg",
        "description": "Test server (fake)",
        "dns1": "1.1.1.1",
        "dns2": "1.0.0.1",
        "hostName": "198.51.100.23",
    }
    raw = json.dumps(document).encode()
    blob = struct.pack(">I", len(raw)) + zlib.compress(raw)
    return "vpn://" + base64.urlsafe_b64encode(blob).decode().rstrip("=")


# ── sing-box / Hysteria 2 ────────────────────────────────────────────────────

SINGBOX_FULL = json.dumps({
    "$schema": "https://sing-box.sagernet.org/schema.json",
    "log": {"level": "info", "timestamp": True},
    "dns": {"servers": [{"type": "https", "tag": "cloudflare", "server": "1.1.1.1"}]},
    "inbounds": [{
        "type": "tun", "tag": "tun-in", "interface_name": "sbtun0",
        "address": ["172.19.0.1/30"], "auto_route": True, "strict_route": True,
    }],
    "outbounds": [
        {
            "type": "hysteria2", "tag": "proxy", "server": "hy2.example.net", "server_port": 443,
            "password": "fake-password-for-tests",
            "tls": {"enabled": True, "server_name": "hy2.example.net"},
        },
        {"type": "direct", "tag": "direct"},
    ],
    "route": {"rules": [{"ip_is_private": True, "outbound": "direct"}], "final": "proxy",
              "auto_detect_interface": True},
}, indent=2)

SINGBOX_ONE_KEY = {
    "outbounds": '{"outbounds": [{"type": "direct", "tag": "direct"}]}',
    "inbounds": '{"inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080}]}',
    "route": '{"route": {"final": "direct", "auto_detect_interface": true}}',
}

# sing-box config that carries WireGuard key material (JSON fields, not INI).
SINGBOX_WG_ENDPOINT = json.dumps({
    "endpoints": [{
        "type": "wireguard", "tag": "wg-ep", "address": ["10.0.0.2/32"], "private_key": PRIV,
        "peers": [{"address": "203.0.113.10", "port": 51820, "public_key": PUB,
                   "allowed_ips": ["0.0.0.0/0"]}],
    }],
    "route": {"final": "wg-ep"},
}, indent=2)

HY2_CLIENT = """server: hy2.example.net:443

auth: fake-password-for-tests

tls:
  sni: hy2.example.net
  insecure: false

bandwidth:
  up: 30 mbps
  down: 200 mbps

socks5:
  listen: 127.0.0.1:1080

http:
  listen: 127.0.0.1:8080
"""

HY2_VARIANTS = {
    "minimal": "server: 203.0.113.5:8443\nauth: fake-password\n",
    "auth first, quoted, port hopping, obfs": (
        "# Hysteria 2 client\n"
        "auth: 'fake-password'\n"
        'server: "hy2.example.net:20000-50000"\n'
        "obfs:\n"
        "  type: salamander\n"
        "  salamander:\n"
        "    password: fake-obfs-password\n"
    ),
    "document start marker": "---\nserver: hy2.example.net:443\nauth: fake-password\nlazy: true\n",
}

ANY_EXTENSION = ("server.conf", "server.yaml", "server.yml", "server.json", "server.txt", "server", "")


class AmneziaLinkTests(unittest.TestCase):
    def setUp(self):
        env.reset_state()

    def test_vpn_link_is_awg(self):
        """SPEC-1.1: a native Amnezia vpn:// link is `awg`, whatever the file name."""
        link = amnezia_link(AWG_2X)
        for name in ("", "amnezia.vpn", "link.txt", "Дека.conf", "server.json", "server.yaml"):
            with self.subTest(name=name):
                self.assertEqual(core._config_protocol(link, name), "awg")

    def test_vpn_link_after_leading_whitespace_is_awg(self):
        """SPEC-1.1: whitespace before vpn:// (pasted text) does not change the answer."""
        link = amnezia_link(AWG_1X)
        for prefix in (" ", "   ", "\n", "\t", " \r\n\t ", "\n\n  "):
            with self.subTest(prefix=prefix):
                self.assertEqual(core._config_protocol(prefix + link + "\n", "pasted.conf"), "awg")

    def test_vpn_prefix_alone_decides(self):
        """SPEC-1.1: the rule is about the vpn:// prefix, not about a decodable payload."""
        self.assertEqual(core._config_protocol("vpn://AAAAfakePayload-For_Tests", "x.conf"), "awg")


class IniDetectionTests(unittest.TestCase):
    def setUp(self):
        env.reset_state()

    def test_plain_wireguard_is_wg(self):
        """SPEC-1.2: [Interface]/[Peer] without any AmneziaWG key is `wg`."""
        for label, cfg in (("plain", WG_PLAIN), ("commented", WG_COMMENTED), ("hooks", WG_WITH_HOOKS)):
            with self.subTest(config=label):
                self.assertEqual(core._config_protocol(cfg, "home.conf"), "wg")

    def test_awg_1x_is_awg(self):
        """SPEC-1.2: AmneziaWG 1.x config (Jc/Jmin/Jmax, S1-S2, H1-H4) is `awg`."""
        self.assertEqual(core._config_protocol(AWG_1X, "amnezia.conf"), "awg")

    def test_awg_2x_is_awg(self):
        """SPEC-1.2: AmneziaWG 2.x config (S3/S4, H ranges, I1/I2) is `awg`."""
        self.assertEqual(core._config_protocol(AWG_2X, "amnezia.conf"), "awg")

    def test_awg_3_is_awg(self):
        """SPEC-1.2: AmneziaWG 3 config (HeaderProtectionKey, ranges, on/off flags) is `awg`."""
        self.assertEqual(core._config_protocol(AWG_3, "amnezia.conf"), "awg")

    def test_one_awg_key_is_enough(self):
        """SPEC-1.2: a single AmneziaWG key turns an otherwise plain config into `awg`."""
        cfg = WG_PLAIN.replace("MTU = 1420\n", "MTU = 1420\nJc = 4\n")
        self.assertIn("Jc = 4", cfg)
        self.assertEqual(core._config_protocol(cfg, "home.conf"), "awg")


class SingBoxDetectionTests(unittest.TestCase):
    def setUp(self):
        env.reset_state()

    def test_full_client_config_is_singbox(self):
        """SPEC-1.3: a sing-box client config (inbounds + outbounds + route) is `singbox`."""
        self.assertEqual(core._config_protocol(SINGBOX_FULL, "proxy.json"), "singbox")

    def test_each_listed_top_level_key_alone_is_singbox(self):
        """SPEC-1.3: any one of `outbounds`, `inbounds`, `route` is enough."""
        for key, text in SINGBOX_ONE_KEY.items():
            with self.subTest(key=key):
                self.assertEqual(core._config_protocol(text, "proxy.json"), "singbox")

    def test_leading_whitespace_before_json(self):
        """SPEC-1.3: pretty-printed JSON with a leading newline is still `singbox`."""
        self.assertEqual(core._config_protocol("\n  " + SINGBOX_FULL + "\n", "proxy.json"), "singbox")


class HysteriaDetectionTests(unittest.TestCase):
    def setUp(self):
        env.reset_state()

    def test_client_config_is_hysteria(self):
        """SPEC-1.4: Hysteria 2 client YAML with top-level server:/auth: is `hysteria`."""
        self.assertEqual(core._config_protocol(HY2_CLIENT, "hy2.yaml"), "hysteria")

    def test_client_config_variants_are_hysteria(self):
        """SPEC-1.4: key order, quoting, comments and a `---` marker do not matter."""
        for label, text in HY2_VARIANTS.items():
            with self.subTest(variant=label):
                self.assertEqual(core._config_protocol(text, "hy2.yaml"), "hysteria")


class CrossFamilyTests(unittest.TestCase):
    """SPEC-1.5: WireGuard/AmneziaWG vs Hysteria/sing-box never mix, whatever the extension."""

    def setUp(self):
        env.reset_state()

    def test_wireguard_family_ignores_file_extension(self):
        """SPEC-1.5 (+1.2): WG/AWG configs keep their type under a .yaml/.json/... name."""
        for label, cfg, expected in (("wg", WG_PLAIN, "wg"), ("awg1", AWG_1X, "awg"),
                                     ("awg2", AWG_2X, "awg"), ("awg3", AWG_3, "awg")):
            for name in ANY_EXTENSION:
                with self.subTest(config=label, name=name):
                    self.assertEqual(core._config_protocol(cfg, name), expected)

    def test_hysteria_ignores_file_extension(self):
        """SPEC-1.5 (+1.4): a Hysteria YAML is `hysteria` even when named *.conf."""
        for name in ANY_EXTENSION:
            with self.subTest(name=name):
                self.assertEqual(core._config_protocol(HY2_CLIENT, name), "hysteria")

    def test_singbox_ignores_file_extension(self):
        """SPEC-1.5 (+1.3): a sing-box JSON is `singbox` even when named *.conf."""
        for name in ANY_EXTENSION:
            with self.subTest(name=name):
                self.assertEqual(core._config_protocol(SINGBOX_FULL, name), "singbox")

    def test_wireguard_route_hooks_are_not_singbox(self):
        """SPEC-1.5: `ip route` / "server" inside wg-quick hooks do not make a config sing-box/Hysteria."""
        for name in ("home.conf", "home.json", "home.yaml"):
            with self.subTest(name=name):
                self.assertEqual(core._config_protocol(WG_WITH_HOOKS, name), "wg")

    def test_singbox_with_wireguard_endpoint_is_singbox(self):
        """SPEC-1.5: a sing-box JSON carrying WireGuard keys is still `singbox`, not wg/awg."""
        for name in ("wg.json", "wg.conf"):
            with self.subTest(name=name):
                self.assertEqual(core._config_protocol(SINGBOX_WG_ENDPOINT, name), "singbox")

    def test_singbox_with_hysteria2_outbound_is_not_hysteria(self):
        """SPEC-1.5: nested "server"/"password" in a sing-box outbound do not make it Hysteria YAML."""
        self.assertEqual(core._config_protocol(SINGBOX_FULL, "hy2.yaml"), "singbox")


class QuickCmdTests(unittest.TestCase):
    def setUp(self):
        env.reset_state()

    def test_wireguard_uses_wg_quick(self):
        """SPEC-1.6: plain WireGuard configs are brought up with wg-quick."""
        for label, cfg in (("plain", WG_PLAIN), ("commented", WG_COMMENTED), ("hooks", WG_WITH_HOOKS)):
            with self.subTest(config=label):
                self.assertEqual(core._quick_cmd_for(cfg), "wg-quick")

    def test_amneziawg_uses_awg_quick(self):
        """SPEC-1.6: AmneziaWG configs (1.x, 2.x, 3) are brought up with awg-quick."""
        for label, cfg in (("awg1", AWG_1X), ("awg2", AWG_2X), ("awg3", AWG_3)):
            with self.subTest(config=label):
                self.assertEqual(core._quick_cmd_for(cfg), "awg-quick")


if __name__ == "__main__":
    unittest.main()
