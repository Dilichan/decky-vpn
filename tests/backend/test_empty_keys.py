"""SPEC §3 — core._strip_empty_awg_keys(content) -> (text, removed).

AmneziaVPN exports often carry AWG keys with no value (`S3 =`, `I1 =` when the
server does not use them); awg(8) cannot parse those lines. Expectations come
from tests/SPEC.md §3; the AWG key set is the SPEC-2.1 list from
amneziawg-tools v3.1.20260812 src/config.c (key_match() calls minus the stock
WireGuard keys), baked in here because the tests run offline.

SPEC-3.3 fixes what an entry of `removed` carries (1-based line number and key
name) but not its container, so entries are matched by content: a dict, a
tuple/list or a string that mentions both is accepted.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import base64
import hashlib
import itertools
import re
import unittest

from decky_vpn_core import core

# amneziawg-tools v3.1.20260812, src/config.c: key_match() names minus stock WireGuard keys.
AWG_INTERFACE_KEYS = (
    "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4",
    "I1", "I2", "I3", "I4", "I5", "HeaderProtectionKey", "ContentPaddingAddition",
    "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout",
    "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies",
)
AWG_PEER_KEYS = ("AdvancedSecurity",)
AWG_KEYS = AWG_INTERFACE_KEYS + AWG_PEER_KEYS

STOCK_AND_WG_QUICK_KEYS = (
    "PrivateKey", "ListenPort", "FwMark", "PublicKey", "PresharedKey", "AllowedIPs",
    "Endpoint", "PersistentKeepalive",
    "Address", "DNS", "MTU", "Table", "PreUp", "PostUp", "PreDown", "PostDown", "SaveConfig",
)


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

# AmneziaVPN-style export for an AWG 1.x server: S3/S4 and I1-I5 left empty.
# Each entry: (line, key expected to be removed or None).
EXPORT = [
    ("[Interface]", None),
    ("Address = 10.8.1.5/32", None),
    ("DNS = 1.1.1.1, 1.0.0.1", None),
    (f"PrivateKey = {PRIV}", None),
    ("Jc = 4", None),
    ("Jmin = 10", None),
    ("Jmax = 50", None),
    ("S1 = 83", None),
    ("S2 = 48", None),
    ("S3 = ", "S3"),
    ("S4 =", "S4"),
    ("H1 = 1062413093", None),
    ("H2 = 1414231823", None),
    ("H3 = 1983495632", None),
    ("H4 = 1759863921", None),
    ("I1 = ", "I1"),
    ("I2 =", "I2"),
    ("I3 =", "I3"),
    ("I4 =", "I4"),
    ("I5 =", "I5"),
    ("", None),
    ("[Peer]", None),
    (f"PublicKey = {PUB}", None),
    (f"PresharedKey = {PSK}", None),
    ("AllowedIPs = 0.0.0.0/0, ::/0", None),
    ("Endpoint = 198.51.100.23:37812", None),
    ("PersistentKeepalive = 25", None),
]

# Nothing to strip: AWG 3 config with comments, blank lines and I1 (inner spaces).
AWG3_NOTHING_EMPTY = f"""# exported by AmneziaVPN
[Interface]
PrivateKey = {PRIV}
Address = 10.8.2.2/32
DNS = 1.1.1.1, 1.0.0.1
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

# server in Frankfurt
[Peer]
PublicKey = {PUB}
PresharedKey = {PSK}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 192.0.2.44:443
PersistentKeepalive = 25
AdvancedSecurity = on
"""


def join(lines):
    return "\n".join(lines) + "\n"


def _tokens(text: str):
    return [t for t in re.split(r"[^A-Za-z0-9]+", text) if t]


def mentions(entry, line_no: int, key: str) -> bool:
    """True if a `removed` entry carries 1-based line `line_no` and key `key`."""
    if isinstance(entry, dict):
        parts = list(entry.values())
    elif isinstance(entry, (list, tuple)):
        parts = list(entry)
    else:
        parts = [entry]
    numbers, words = set(), set()
    for part in parts:
        if isinstance(part, bool):
            continue
        if isinstance(part, int):
            numbers.add(part)
        elif isinstance(part, str):
            for tok in _tokens(part):
                if tok.isascii() and tok.isdigit():
                    numbers.add(int(tok))
                words.add(tok.lower())
    return line_no in numbers and key.lower() in words


class StripTestCase(unittest.TestCase):
    def setUp(self):
        env.reset_state()

    def strip(self, content):
        result = core._strip_empty_awg_keys(content)
        self.assertEqual(len(result), 2, "must return (text, removed)")
        text, removed = result
        self.assertIsInstance(text, str)
        return text, list(removed)

    def assertRemovedExactly(self, removed, expected_pairs):
        """`removed` has one entry per expected (1-based line, key) pair and nothing else."""
        self.assertEqual(len(removed), len(expected_pairs),
                         f"removed={removed!r}, expected {expected_pairs!r}")
        for line_no, key in expected_pairs:
            hits = [e for e in removed if mentions(e, line_no, key)]
            self.assertEqual(len(hits), 1,
                             f"expected one entry for line {line_no} / key {key}; removed={removed!r}")


class RemovesEmptyAwgKeysTests(StripTestCase):
    def test_realistic_export(self):
        """SPEC-3.1 / SPEC-3.2: empty S3/S4/I1-I5 go, every other line stays, same order."""
        text, _ = self.strip(join(line for line, _ in EXPORT))
        self.assertEqual(text.splitlines(), [line for line, key in EXPORT if key is None])

    def test_every_awg_key_with_empty_value(self):
        """SPEC-3.1: each of the 26 SPEC-2.1 keys with an empty value is removed."""
        for key in AWG_KEYS:
            interface = ["[Interface]", f"PrivateKey = {PRIV}", "Address = 10.8.1.2/32"]
            peer = ["", "[Peer]", f"PublicKey = {PUB}", "Endpoint = 203.0.113.10:51820"]
            if key in AWG_PEER_KEYS:
                lines = interface + peer + [f"{key} ="]
            else:
                lines = interface + [f"{key} ="] + peer
            with self.subTest(key=key):
                text, _ = self.strip(join(lines))
                self.assertEqual(text.splitlines(), [ln for ln in lines if ln != f"{key} ="])

    def test_empty_value_spacing_variants(self):
        """SPEC-3.1: `Jc=`, trailing spaces/tabs, indentation: still an empty AWG key."""
        for empty_line in ("Jc=", "Jc =", "Jc = ", "Jc =\t", "Jc   =   ", "  Jc =", "I1 =    ", "\tS3\t=\t"):
            lines = ["[Interface]", f"PrivateKey = {PRIV}", empty_line, "Jmin = 10", "",
                     "[Peer]", f"PublicKey = {PUB}"]
            with self.subTest(line=empty_line):
                text, _ = self.strip(join(lines))
                self.assertEqual(text.splitlines(), [ln for ln in lines if ln != empty_line])

    def test_key_is_case_insensitive(self):
        """SPEC-3.1: `jc =`, `JMIN=`, `headerprotectionkey =` ... are removed too."""
        empties = ["jc =", "JMIN=", "jMaX = ", "s3 =", "h4 =", "i1 =", "headerprotectionkey =",
                   "CONTENTPADDINGADDITION =", "randomtrailers ="]
        lines = (["[Interface]", f"PrivateKey = {PRIV}", "Address = 10.8.1.2/32"] + empties
                 + ["", "[Peer]", f"PublicKey = {PUB}", "advancedsecurity ="])
        text, _ = self.strip(join(lines))
        self.assertEqual(text.splitlines(),
                         ["[Interface]", f"PrivateKey = {PRIV}", "Address = 10.8.1.2/32",
                          "", "[Peer]", f"PublicKey = {PUB}"])


class KeepsOtherLinesTests(StripTestCase):
    def test_stock_and_wg_quick_keys_with_empty_value_are_kept(self):
        """SPEC-3.2: `DNS =`, `PresharedKey =`, `PostUp =` ... (non-AWG, empty) stay."""
        lines = ["[Interface]"] + [f"{k} =" for k in STOCK_AND_WG_QUICK_KEYS[:3]]
        lines += [f"{k} =" for k in STOCK_AND_WG_QUICK_KEYS[8:]]
        lines += ["", "[Peer]"] + [f"{k} =" for k in STOCK_AND_WG_QUICK_KEYS[3:8]]
        text, removed = self.strip(join(lines))
        self.assertEqual(text.splitlines(), lines)
        self.assertEqual(removed, [])

    def test_config_without_empty_awg_keys_is_unchanged(self):
        """SPEC-3.2: comments, blank lines, I1 with inner spaces: all kept verbatim, in order."""
        text, removed = self.strip(AWG3_NOTHING_EMPTY)
        self.assertEqual(text.splitlines(), AWG3_NOTHING_EMPTY.splitlines())
        self.assertEqual(removed, [])

    def test_names_that_are_not_awg_keys_are_kept(self):
        """SPEC-3.2: `S5 =`, `H5 =`, `I6 =` are not in the SPEC-2.1 list, so they stay."""
        lines = ["[Interface]", f"PrivateKey = {PRIV}", "S5 =", "H5 =", "I6 =", "Jc =",
                 "", "[Peer]", f"PublicKey = {PUB}"]
        text, _ = self.strip(join(lines))
        self.assertEqual(text.splitlines(), [ln for ln in lines if ln != "Jc ="])

    def test_mixed_lines_keep_their_order(self):
        """SPEC-3.2: removal of lines in between does not reorder the survivors."""
        lines = ["[Interface]", "S1 =", f"PrivateKey = {PRIV}", "DNS =", "S2 =", "Jc = 4",
                 "# keep me", "H1 =", "MTU = 1280", "", "[Peer]", "PresharedKey =",
                 "AdvancedSecurity =", f"PublicKey = {PUB}"]
        text, _ = self.strip(join(lines))
        self.assertEqual(text.splitlines(),
                         ["[Interface]", f"PrivateKey = {PRIV}", "DNS =", "Jc = 4", "# keep me",
                          "MTU = 1280", "", "[Peer]", "PresharedKey =", f"PublicKey = {PUB}"])


class RemovedReportTests(StripTestCase):
    def test_removed_lists_line_numbers_and_keys(self):
        """SPEC-3.3: one entry per removed line: 1-based line number + key name."""
        _, removed = self.strip(join(line for line, _ in EXPORT))
        expected = [(i + 1, key) for i, (_, key) in enumerate(EXPORT) if key]
        self.assertEqual(expected, [(10, "S3"), (11, "S4"), (16, "I1"), (17, "I2"),
                                    (18, "I3"), (19, "I4"), (20, "I5")])  # fixture sanity
        self.assertRemovedExactly(removed, expected)

    def test_line_numbers_are_one_based(self):
        """SPEC-3.3: the second line of the file is reported as line 2."""
        _, removed = self.strip("[Interface]\nJc =\n" f"PrivateKey = {PRIV}\n")
        self.assertRemovedExactly(removed, [(2, "Jc")])

    def test_numbers_refer_to_the_original_text(self):
        """SPEC-3.3: consecutive removed lines keep their own original numbers."""
        _, removed = self.strip("[Interface]\nS3 =\nS4 =\nJc = 4\nI1 =\n")
        self.assertRemovedExactly(removed, [(2, "S3"), (3, "S4"), (5, "I1")])

    def test_lowercase_key_is_reported(self):
        """SPEC-3.3: the key name is reported for a lower-case spelling as well."""
        _, removed = self.strip("[Interface]\n" f"PrivateKey = {PRIV}\n" "jmax =\n")
        self.assertRemovedExactly(removed, [(3, "Jmax")])

    def test_nothing_removed_gives_empty_list(self):
        """SPEC-3.3: no empty AWG keys -> empty list."""
        _, removed = self.strip(AWG3_NOTHING_EMPTY)
        self.assertEqual(removed, [])


if __name__ == "__main__":
    unittest.main()
