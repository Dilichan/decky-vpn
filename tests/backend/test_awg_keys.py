"""SPEC §2 — which keys make a config AmneziaWG (via core._config_protocol and
core._quick_cmd_for; the spec defines no other public API for this).

The AmneziaWG key list is baked in below (the tests run offline). It was extracted
from the official upstream source, NOT from the plugin:

    repo: github.com/amnezia-vpn/amneziawg-tools
    tag:  v3.1.20260812
    file: src/config.c, process_line(): every `key_match("...")` call

key_match() calls in that file, in order (34):
    [Interface] ListenPort FwMark PrivateKey Jc Jmin Jmax S1 S2 S3 S4 H1 H2 H3 H4
                I1 I2 I3 I4 I5 HeaderProtectionKey ContentPaddingAddition
                RekeyAfterTime RekeyTimeout RejectAfterTime KeepaliveTimeout
                MaxHandshakeAttempts RandomTrailers DisableCookies
    [Peer]      Endpoint PublicKey AllowedIPs PersistentKeepalive PresharedKey
                AdvancedSecurity
minus the stock WireGuard keys listed in SPEC-2.1 (PrivateKey, ListenPort, FwMark,
PublicKey, PresharedKey, AllowedIPs, Endpoint, PersistentKeepalive) = the 26 keys
in AWG_KEYS. Key names are compared with strncasecmp() there (SPEC-2.3), and
config_read_line() drops all whitespace (I1-I5: only around '=') before matching.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import base64
import hashlib
import itertools
import unittest

from decky_vpn_core import core

# [Interface] keys (config.c: ctx->is_device_section branch)
AWG_INTERFACE_KEYS = (
    "Jc", "Jmin", "Jmax",
    "S1", "S2", "S3", "S4",
    "H1", "H2", "H3", "H4",
    "I1", "I2", "I3", "I4", "I5",
    "HeaderProtectionKey", "ContentPaddingAddition",
    "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout",
    "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies",
)
# [Peer] keys (config.c: ctx->is_peer_section branch)
AWG_PEER_KEYS = ("AdvancedSecurity",)
AWG_KEYS = AWG_INTERFACE_KEYS + AWG_PEER_KEYS  # 26

# Keys that config.c at tag v1.0.20260618-2 (last pre-3.x tools release) does not
# know yet, i.e. the AWG 3 generation (SPEC-2.2).
AWG3_KEYS = (
    "HeaderProtectionKey", "ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout",
    "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts", "RandomTrailers",
    "DisableCookies",
)

# SPEC-2.4 (wg-quick keys: src/wg-quick/linux.bash parse_options(), same tag)
STOCK_WG_INTERFACE_KEYS = ("PrivateKey", "ListenPort", "FwMark")
STOCK_WG_PEER_KEYS = ("PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive")
WG_QUICK_KEYS = ("Address", "DNS", "MTU", "Table", "PreUp", "PostUp", "PreDown", "PostDown", "SaveConfig")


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

# A realistic value for every key (formats per amneziawg-go v3.1 README / config.c parsers).
AWG_VALUES = {
    "Jc": "4",
    "Jmin": "40",
    "Jmax": "70",
    "S1": "52",
    "S2": "16",
    "S3": "24",
    "S4": "12",
    "H1": "811145264-1247462367",
    "H2": "1473618935-1718297520",
    "H3": "1925016847-2083761930",
    "H4": "2296301841-2645218790",
    "I1": "<r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>",
    "I2": "<b 0x474554202f20485454502f312e310d0a><rc 16><t>",
    "I3": "<rd 12><b 0x0d0a>",
    "I4": "<t><r 32>",
    "I5": "<rc 10>",
    "HeaderProtectionKey": HPK,
    "ContentPaddingAddition": "10-100",
    "RekeyAfterTime": "100-120",
    "RekeyTimeout": "5-8",
    "RejectAfterTime": "180-200",
    "KeepaliveTimeout": "10-12",
    "MaxHandshakeAttempts": "18-20",
    "RandomTrailers": "on",
    "DisableCookies": "on",
    "AdvancedSecurity": "on",
}

NON_AWG_VALUES = {
    "PrivateKey": PRIV,
    "ListenPort": "51820",
    "FwMark": "0xca6c",
    "PublicKey": PUB,
    "PresharedKey": PSK,
    "AllowedIPs": "0.0.0.0/0, ::/0",
    "Endpoint": "203.0.113.10:51820",
    "PersistentKeepalive": "25",
    "Address": "10.8.1.2/32, fd42:42:42::2/128",
    "DNS": "1.1.1.1, 1.0.0.1",
    "MTU": "1420",
    "Table": "off",
    "PreUp": "sysctl -w net.ipv4.ip_forward=1",
    "PostUp": "ip -4 route add 192.168.50.0/24 dev %i",
    "PreDown": "echo going down",
    "PostDown": "ip -4 route del 192.168.50.0/24 dev %i",
    "SaveConfig": "false",
}


def build_config(interface_lines=(), peer_lines=()):
    """Minimal plain WireGuard config plus extra lines in each section."""
    lines = [
        "[Interface]",
        f"PrivateKey = {PRIV}",
        "Address = 10.8.1.2/32",
        "DNS = 1.1.1.1",
        *interface_lines,
        "",
        "[Peer]",
        f"PublicKey = {PUB}",
        "AllowedIPs = 0.0.0.0/0, ::/0",
        "Endpoint = 203.0.113.10:51820",
        *peer_lines,
    ]
    return "\n".join(lines) + "\n"


def config_with_awg_key(key_as_written: str, canonical: str, sep: str = " = ") -> str:
    line = f"{key_as_written}{sep}{AWG_VALUES[canonical]}"
    if canonical in AWG_PEER_KEYS:
        return build_config(peer_lines=[line])
    return build_config(interface_lines=[line])


def case_variants(key: str):
    return sorted({key.lower(), key.upper(), key.swapcase()} - {key})


class OfficialAwgKeysTests(unittest.TestCase):
    """SPEC-2.1: the key list comes from amneziawg-tools v3.1.20260812 src/config.c."""

    def setUp(self):
        env.reset_state()

    def test_base_config_without_awg_keys_is_wg(self):
        """SPEC-2.1 control: the config the other tests extend is plain `wg` by itself."""
        cfg = build_config()
        self.assertEqual(core._config_protocol(cfg, "server.conf"), "wg")
        self.assertEqual(core._quick_cmd_for(cfg), "wg-quick")

    def test_every_official_awg_key_makes_config_awg(self):
        """SPEC-2.1 / SPEC-1.2 / SPEC-1.6: each of the 26 upstream AWG keys alone -> awg, awg-quick."""
        self.assertEqual(len(AWG_KEYS), 26)
        for key in AWG_KEYS:
            cfg = config_with_awg_key(key, key)
            with self.subTest(key=key):
                self.assertEqual(core._config_protocol(cfg, "server.conf"), "awg")
                self.assertEqual(core._quick_cmd_for(cfg), "awg-quick")

    def test_awg_key_recognised_regardless_of_spacing(self):
        """SPEC-2.1: config.c ignores whitespace around '=', so `Jc=4` is the same key."""
        for key in ("Jc", "S3", "H1", "I1", "HeaderProtectionKey", "AdvancedSecurity"):
            for sep in ("=", "   =   ", "\t=\t", " =", "= "):
                cfg = config_with_awg_key(key, key, sep=sep)
                with self.subTest(key=key, sep=sep):
                    self.assertEqual(core._config_protocol(cfg, "server.conf"), "awg")
                    self.assertEqual(core._quick_cmd_for(cfg), "awg-quick")


class Awg3OnlyTests(unittest.TestCase):
    def setUp(self):
        env.reset_state()

    def test_header_protection_key_alone_is_awg(self):
        """SPEC-2.2: only `HeaderProtectionKey`, no Jc/S/H -> awg (the spec's example)."""
        cfg = build_config(interface_lines=[f"HeaderProtectionKey = {HPK}"])
        self.assertNotIn("Jc", cfg)
        self.assertEqual(core._config_protocol(cfg, "awg3.conf"), "awg")
        self.assertEqual(core._quick_cmd_for(cfg), "awg-quick")

    def test_config_with_only_awg3_keys_is_awg(self):
        """SPEC-2.2: all AWG 3 keys but none of the 1.x/2.x ones (Jc, S1-S4, H1-H4, I1-I5) -> awg."""
        cfg = build_config(interface_lines=[f"{k} = {AWG_VALUES[k]}" for k in AWG3_KEYS])
        self.assertEqual(core._config_protocol(cfg, "awg3.conf"), "awg")
        self.assertEqual(core._quick_cmd_for(cfg), "awg-quick")

    def test_each_awg3_key_alone_is_awg(self):
        """SPEC-2.2: any single AWG 3 key without Jc is enough."""
        for key in AWG3_KEYS:
            cfg = config_with_awg_key(key, key)
            with self.subTest(key=key):
                self.assertEqual(core._config_protocol(cfg, "awg3.conf"), "awg")


class CaseInsensitiveKeysTests(unittest.TestCase):
    def setUp(self):
        env.reset_state()

    def test_lowercase_jc_is_awg_key(self):
        """SPEC-2.3: `jc = 5` is an AmneziaWG key (the spec's example)."""
        cfg = build_config(interface_lines=["jc = 5"])
        self.assertEqual(core._config_protocol(cfg, "server.conf"), "awg")
        self.assertEqual(core._quick_cmd_for(cfg), "awg-quick")

    def test_every_awg_key_in_other_case(self):
        """SPEC-2.3: lower/UPPER/sWAPPED spellings of every AWG key are still AWG keys."""
        for key in AWG_KEYS:
            for spelled in case_variants(key):
                cfg = config_with_awg_key(spelled, key)
                with self.subTest(key=spelled):
                    self.assertEqual(core._config_protocol(cfg, "server.conf"), "awg")
                    self.assertEqual(core._quick_cmd_for(cfg), "awg-quick")


class NonAwgKeysTests(unittest.TestCase):
    """SPEC-2.4: stock WireGuard and wg-quick keys never make a config AmneziaWG."""

    def setUp(self):
        env.reset_state()

    @staticmethod
    def _full_plain_config(spell=lambda key: key):
        interface = STOCK_WG_INTERFACE_KEYS + WG_QUICK_KEYS
        lines = ["[Interface]"] + [f"{spell(k)} = {NON_AWG_VALUES[k]}" for k in interface]
        lines += ["", "[Peer]"] + [f"{spell(k)} = {NON_AWG_VALUES[k]}" for k in STOCK_WG_PEER_KEYS]
        return "\n".join(lines) + "\n"

    def test_all_stock_and_wg_quick_keys_together_are_wg(self):
        """SPEC-2.4: a config using every stock + wg-quick key and nothing else -> wg, wg-quick."""
        cfg = self._full_plain_config()
        self.assertEqual(core._config_protocol(cfg, "server.conf"), "wg")
        self.assertEqual(core._quick_cmd_for(cfg), "wg-quick")

    def test_each_stock_or_wg_quick_key_is_not_awg(self):
        """SPEC-2.4: each of the 17 non-AWG keys, one at a time -> wg."""
        for key in STOCK_WG_INTERFACE_KEYS + WG_QUICK_KEYS + STOCK_WG_PEER_KEYS:
            line = f"{key} = {NON_AWG_VALUES[key]}"
            if key in STOCK_WG_PEER_KEYS:
                cfg = build_config(peer_lines=[line])
            else:
                cfg = build_config(interface_lines=[line])
            with self.subTest(key=key):
                self.assertEqual(core._config_protocol(cfg, "server.conf"), "wg")
                self.assertEqual(core._quick_cmd_for(cfg), "wg-quick")

    def test_stock_and_wg_quick_keys_in_other_case_are_wg(self):
        """SPEC-2.4 (+2.3): lower/UPPER spellings of the non-AWG keys are still not AWG keys."""
        for label, spell in (("lower", str.lower), ("upper", str.upper)):
            cfg = self._full_plain_config(spell)
            with self.subTest(case=label):
                self.assertEqual(core._config_protocol(cfg, "server.conf"), "wg")
                self.assertEqual(core._quick_cmd_for(cfg), "wg-quick")

    def test_awg_names_in_comments_and_values_do_not_count(self):
        """SPEC-1.2 / SPEC-2.4: `s1.` in a host name or "Jc/S1/H1" in a comment is not a key."""
        cfg = build_config(
            interface_lines=[
                "# plain WireGuard server (no Jc/S1/H1 obfuscation)",
                "PostUp = ip -4 route add 10.10.0.0/16 via 10.0.0.1 dev %i",
            ],
            peer_lines=["PersistentKeepalive = 25"],
        ).replace("Endpoint = 203.0.113.10:51820", "Endpoint = s1.vpn.example.net:51820")
        self.assertIn("s1.vpn.example.net", cfg)
        self.assertEqual(core._config_protocol(cfg, "server.conf"), "wg")
        self.assertEqual(core._quick_cmd_for(cfg), "wg-quick")


if __name__ == "__main__":
    unittest.main()
