"""SPEC §4 — secrets never reach logs: core._sanitize_output, core._config_summary,
core._debug (debug.log = core._DEBUG_LOG_FILE, inside the test temp dir).

Formats are the official ones, not the plugin's:
* INI config: amneziawg-tools v3.1.20260812, src/config.c;
* `awg show`: labels from src/show.c pretty_print() at the same tag. Private and
  preshared keys are masked there unless WG_HIDE_KEYS=never, but the header
  protection key is printed with key(), i.e. ALWAYS in clear text;
* HeaderProtectionKey is a key made with `awg genkey` (amneziawg-go v3.1.20260812
  README, "Header protection");
* Amnezia link: vpn:// + base64url(qCompress(JSON)), layout per SPEC-6.4.

Leak checks look for any 8-character fragment of a secret, not just the whole
value: a sanitizer that stops at '+' or '/' would leave the tail of a base64 key
behind. Every fake key contains both characters (see fake_key()).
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
    fake: derived from `label`, starts with "FAKE", contains '+' and '/'."""
    for n in itertools.count():
        digest = hashlib.sha256(f"decky-vpn-tests:{label}:{n}".encode()).digest()
        key = "FAKE" + base64.b64encode(digest).decode()[4:]
        if "+" in key[5:30] and "/" in key[5:30]:
            return key


def leaks(secret: str, text: str, size: int = 8) -> list:
    """Every `size`-character fragment of `secret` that occurs in `text`."""
    return sorted({secret[i:i + size] for i in range(len(secret) - size + 1)
                   if secret[i:i + size] in text})


PRIV = fake_key("iface-private")
PSK = fake_key("peer-preshared")
HPK = fake_key("header-protection")
PUB = fake_key("peer-public")          # public: not a secret
IFACE_PUB = fake_key("iface-public")   # public: not a secret

I1_HEX = ("858000010001000000000669636c6f756403636f6d0000010001c00c"
          "000100010000105a00044d583737")
I1_DNS = f"<r 2><b 0x{I1_HEX}>"


def awg3_config(priv=PRIV, psk=PSK, hpk=HPK, pub=PUB):
    return f"""[Interface]
PrivateKey = {priv}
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
HeaderProtectionKey = {hpk}
ContentPaddingAddition = 10-100
RekeyAfterTime = 100-120
RandomTrailers = on
DisableCookies = on

[Peer]
PublicKey = {pub}
PresharedKey = {psk}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 192.0.2.44:443
PersistentKeepalive = 25
AdvancedSecurity = on
"""


def awg_show(priv=PRIV, psk=PSK, hpk=HPK):
    """`awg show awg0` as printed by show.c v3.1.20260812 (not a tty -> no colours).
    Pass priv/psk="(hidden)" for the default output (WG_HIDE_KEYS unset)."""
    return f"""interface: awg0
  public key: {IFACE_PUB}
  private key: {priv}
  listening port: 43125
  jc: 3
  jmin: 64
  jmax: 256
  s1: 15
  s2: 18
  s3: 20
  s4: 23
  h1: 811145264-1247462367
  h2: 1473618935-1718297520
  h3: 1925016847-2083761930
  h4: 2296301841-2645218790
  i1: {I1_DNS}
  header protection key: {hpk}
  content padding addition: 10-100
  rekey after time: 100-120
  random trailers: on
  disable cookies: on

peer: {PUB}
  preshared key: {psk}
  endpoint: 192.0.2.44:443
  allowed ips: 0.0.0.0/0, ::/0
  latest handshake: 1 minute, 12 seconds ago
  transfer: 1.52 MiB received, 310.84 KiB sent
  persistent keepalive: 25
"""


def amnezia_link(ini_config: str) -> str:
    """vpn:// + unpadded base64url of Qt qCompress (4-byte big-endian length + zlib)
    over JSON, config in containers[].awg.last_config (SPEC-6.4)."""
    last_config = json.dumps({"config": ini_config, "hostName": "192.0.2.44", "port": 443})
    document = {
        "containers": [{"container": "amnezia-awg",
                        "awg": {"last_config": last_config, "port": "443", "transport_proto": "udp"}}],
        "defaultContainer": "amnezia-awg",
        "description": "Test server (fake)",
        "hostName": "192.0.2.44",
    }
    raw = json.dumps(document).encode()
    blob = struct.pack(">I", len(raw)) + zlib.compress(raw)
    return "vpn://" + base64.urlsafe_b64encode(blob).decode().rstrip("=")


INI_SECRET_KEYS = ("PrivateKey", "PresharedKey", "HeaderProtectionKey")
SHOW_SECRET_LABELS = ("private key", "preshared key", "header protection key")


class SecretsTestCase(unittest.TestCase):
    def setUp(self):
        env.reset_state()

    def assertNoLeak(self, text, *secrets):
        for secret in secrets:
            found = leaks(secret, text)
            self.assertEqual(found, [], f"fragments of secret {secret[:10]}... leaked:\n{text}")

    def assertOnlySecretLinesChanged(self, original, out, secret_labels, ignore_labels=()):
        """Lines that start with a secret label now hold <redacted> and keep the label;
        every other line is unchanged (only the secret VALUES are replaced)."""
        src_lines, out_lines = original.splitlines(), out.splitlines()
        self.assertEqual(len(out_lines), len(src_lines), f"line count changed:\n{out}")
        for src, dst in zip(src_lines, out_lines):
            head = src.lstrip().lower()
            if any(head.startswith(label.lower()) for label in ignore_labels):
                continue
            label = next((lb for lb in secret_labels if head.startswith(lb.lower())), None)
            if label is None:
                self.assertEqual(dst, src, "a line without a secret was changed")
            else:
                self.assertIn("<redacted>", dst)
                self.assertTrue(dst.lstrip().lower().startswith(label.lower()),
                                f"key name lost: {dst!r}")


class IniRedactionTests(SecretsTestCase):
    def test_config_secrets_are_redacted(self):
        """SPEC-4.1: PrivateKey, PresharedKey, HeaderProtectionKey values -> <redacted>."""
        cfg = awg3_config()
        out = core._sanitize_output(cfg)
        self.assertNoLeak(out, PRIV, PSK, HPK)
        self.assertOnlySecretLinesChanged(cfg, out, INI_SECRET_KEYS)

    def test_any_case_and_spacing(self):
        """SPEC-4.1: any case of the key name, any whitespace around '='."""
        for name in INI_SECRET_KEYS:
            for spelled in (name, name.lower(), name.upper()):
                for template in ("{k} = {v}", "{k}={v}", "{k}\t=\t{v}", "  {k}   =   {v}  ", "{k} = {v}\r"):
                    secret = fake_key(f"variant:{spelled}:{template}")
                    line = template.format(k=spelled, v=secret)
                    with self.subTest(line=line):
                        out = core._sanitize_output(line)
                        self.assertNoLeak(out, secret)
                        self.assertIn("<redacted>", out)
                        self.assertIn(spelled.lower(), out.lower())

    def test_windows_line_endings(self):
        """SPEC-4.1: a CRLF config (Windows export) leaks nothing either."""
        out = core._sanitize_output(awg3_config().replace("\n", "\r\n"))
        self.assertNoLeak(out, PRIV, PSK, HPK)

    def test_ini_pair_inside_awg_error_line(self):
        """SPEC-4.1: `Key=value` inside a message: awg's "Line unrecognized: `%s'" (config.c)."""
        secret = fake_key("error-line")
        text = f"Line unrecognized: `PrivateKey={secret}'\nConfiguration parsing error\n"
        out = core._sanitize_output(text)
        self.assertNoLeak(out, secret)
        self.assertIn("<redacted>", out)


class AwgShowRedactionTests(SecretsTestCase):
    def test_awg_show_with_keys_shown(self):
        """SPEC-4.2: `private key:`, `preshared key:`, `header protection key:` values redacted."""
        shown = awg_show()
        out = core._sanitize_output(shown)
        self.assertNoLeak(out, PRIV, PSK, HPK)
        self.assertOnlySecretLinesChanged(shown, out, SHOW_SECRET_LABELS)

    def test_default_awg_show_header_protection_key(self):
        """SPEC-4.2: default `awg show` prints the header protection key in clear -> redacted."""
        default = awg_show(priv="(hidden)", psk="(hidden)")
        out = core._sanitize_output(default)
        self.assertNoLeak(out, HPK)
        self.assertOnlySecretLinesChanged(default, out, ("header protection key",),
                                          ignore_labels=("private key", "preshared key"))

    def test_label_variants(self):
        """SPEC-4.2: indentation, spacing after ':' and letter case do not matter."""
        for label in SHOW_SECRET_LABELS:
            for template in ("  {k}: {v}", "{k}: {v}", "\t{k}:   {v}", "{k}:{v}", "  {K}: {v}", "  {T}: {v}"):
                secret = fake_key(f"show:{label}:{template}")
                line = template.format(k=label, K=label.upper(), T=label.title(), v=secret)
                with self.subTest(line=line):
                    out = core._sanitize_output(line)
                    self.assertNoLeak(out, secret)
                    self.assertIn("<redacted>", out)


class VpnLinkRedactionTests(SecretsTestCase):
    def test_link_alone(self):
        """SPEC-4.3: a vpn:// link becomes exactly `vpn://<redacted>`."""
        link = amnezia_link(awg3_config())
        self.assertEqual(core._sanitize_output(link), "vpn://<redacted>")

    def test_link_inside_text(self):
        """SPEC-4.3: only the payload goes; the text around it stays."""
        link = amnezia_link(awg3_config())
        before, after = "Импорт из буфера обмена: \"", "\" (источник: AmneziaVPN)"
        out = core._sanitize_output(before + link + after)
        self.assertNoLeak(out, link[len("vpn://"):])
        self.assertIn("vpn://<redacted>", out)
        self.assertTrue(out.startswith(before), out)
        self.assertIn("(источник: AmneziaVPN)", out)

    def test_payload_with_url_safe_characters(self):
        """SPEC-4.3: base64url payload characters '-' and '_' do not stop the redaction."""
        payload = "AAAB-xjaFAKE_payload-for_TESTS-only_0123456789-_abcdefABCDEF_-tail"
        out = core._sanitize_output(f"link: vpn://{payload}\n")
        self.assertNoLeak(out, payload)
        self.assertIn("vpn://<redacted>", out)


class NoSecretsUnchangedTests(SecretsTestCase):
    CLEAN = {
        "empty": "",
        "awg-quick trace": (
            "[#] ip link add awg0 type amneziawg\n"
            "[#] awg setconf awg0 /dev/fd/63\n"
            "[#] ip -4 address add 10.8.2.2/32 dev awg0\n"
            "[#] ip link set mtu 1376 up dev awg0\n"
            "[#] resolvconf -a awg0 -m 0 -x\n"
            "[#] awg set awg0 fwmark 51820\n"
            "[#] ip -4 rule add not fwmark 51820 table 51820\n"
        ),
        "awg show, public data only": (
            f"interface: awg0\n  public key: {IFACE_PUB}\n  listening port: 43125\n  jc: 3\n"
            f"  h1: 811145264-1247462367\n  i1: {I1_DNS}\n\npeer: {PUB}\n"
            "  endpoint: 192.0.2.44:443\n  allowed ips: 0.0.0.0/0, ::/0\n"
            "  latest handshake: 12 seconds ago\n  transfer: 1.52 MiB received, 310.84 KiB sent\n"
        ),
        "config without secrets": (
            "[Interface]\nAddress = 10.8.2.2/32\nDNS = 1.1.1.1\nJc = 3\n"
            f"H1 = 811145264-1247462367\nI1 = {I1_DNS}\nContentPaddingAddition = 10-100\n\n"
            f"[Peer]\nPublicKey = {PUB}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 192.0.2.44:443\n"
        ),
        "russian status": "Туннель «Дека» поднят: awg0 (10.8.2.2/32), рукопожатие 12 с назад",
        "errors": "RTNETLINK answers: Operation not permitted\nUnable to access interface: Protocol not supported\n",
        "urls": "См. https://github.com/amnezia-vpn/amneziawg-tools и https://example.com/vpn/help",
    }

    def test_text_without_secrets_is_unchanged(self):
        """SPEC-4.4: text without secrets comes back exactly as it was."""
        for label, text in self.CLEAN.items():
            with self.subTest(text=label):
                self.assertEqual(core._sanitize_output(text), text)


SUMMARY_TEMPLATE = """[Interface]
PrivateKey = {priv}
Address = {addr}
DNS = {dns}
MTU = {mtu}
Jc = {jc}
Jmin = {jmin}
Jmax = {jmax}
S1 = {s1}
S2 = {s2}
S3 = {s3}
S4 = {s4}
H1 = {h1}
H2 = {h2}
H3 = {h3}
H4 = {h4}
I1 = {i1}
HeaderProtectionKey = {hpk}
ContentPaddingAddition = {cpa}
RekeyAfterTime = {rat}
RandomTrailers = on
DisableCookies = on

[Peer]
PublicKey = {pub}
PresharedKey = {psk}
AllowedIPs = {allowed}
Endpoint = {endpoint}
PersistentKeepalive = {keepalive}
AdvancedSecurity = on
"""

# Same keys, sections and counts; every value different but of the same length.
SUMMARY_A = dict(
    priv=fake_key("summary-a-priv"), addr="10.8.2.2/32", dns="1.1.1.1, 1.0.0.1", mtu="1376",
    jc="3", jmin="64", jmax="256", s1="15", s2="18", s3="20", s4="23",
    h1="811145264-1247462367", h2="1473618935-1718297520", h3="1925016847-2083761930",
    h4="2296301841-2645218790", i1=I1_DNS, hpk=fake_key("summary-a-hpk"), cpa="10-100",
    rat="100-120", pub=fake_key("summary-a-pub"), psk=fake_key("summary-a-psk"),
    allowed="0.0.0.0/0, ::/0", endpoint="192.0.2.44:443", keepalive="25",
)
SUMMARY_B = dict(
    priv=fake_key("summary-b-priv"), addr="10.9.3.7/32", dns="9.9.9.9, 8.8.4.4", mtu="1280",
    jc="7", jmin="32", jmax="128", s1="17", s2="21", s3="19", s4="44",
    h1="123456789-2012345678", h2="2023456789-2034567890", h3="2045678901-2056789012",
    h4="2067890123-2078901234", i1=f"<r 3><b 0x{I1_HEX[::-1]}>", hpk=fake_key("summary-b-hpk"),
    cpa="20-200", rat="110-130", pub=fake_key("summary-b-pub"), psk=fake_key("summary-b-psk"),
    allowed="0.0.0.0/1, ::/1", endpoint="198.51.1.9:853", keepalive="30",
)
KEY_FIELDS = ("priv", "hpk", "pub", "psk")


class ConfigSummaryTests(SecretsTestCase):
    def test_summary_contains_no_values(self):
        """SPEC-4.5: no key value (secret or not) appears in the summary."""
        summary = core._config_summary(SUMMARY_TEMPLATE.format(**SUMMARY_A))
        dump = repr(summary)
        self.assertNoLeak(dump, *(SUMMARY_A[f] for f in KEY_FIELDS))
        plain_values = [v for f, v in SUMMARY_A.items() if f not in KEY_FIELDS]
        plain_values += [part.strip() for v in plain_values for part in v.split(",")]
        plain_values += ["192.0.2.44", I1_HEX[:16]]
        for value in sorted({v for v in plain_values if len(v) >= 6}):
            with self.subTest(value=value):
                self.assertNotIn(value, dump)

    def test_summary_depends_only_on_structure(self):
        """SPEC-4.5: only names, sections and counts -> same summary when only values differ."""
        a = SUMMARY_TEMPLATE.format(**SUMMARY_A)
        b = SUMMARY_TEMPLATE.format(**SUMMARY_B)
        self.assertEqual([len(x) for x in a.splitlines()], [len(x) for x in b.splitlines()])  # fixture sanity
        self.assertEqual(core._config_summary(a), core._config_summary(b))

    def test_plain_wireguard_summary_contains_no_values(self):
        """SPEC-4.5: same for a plain WireGuard config."""
        priv, pub, psk = fake_key("summary-wg-priv"), fake_key("summary-wg-pub"), fake_key("summary-wg-psk")
        cfg = (f"[Interface]\nPrivateKey = {priv}\nAddress = 10.66.66.2/32\nDNS = 1.1.1.1\n\n"
               f"[Peer]\nPublicKey = {pub}\nPresharedKey = {psk}\nEndpoint = vpn.example.net:51820\n"
               "AllowedIPs = 0.0.0.0/0\n")
        dump = repr(core._config_summary(cfg))
        self.assertNoLeak(dump, priv, pub, psk)
        for value in ("10.66.66.2", "1.1.1.1", "vpn.example.net", "0.0.0.0/0"):
            with self.subTest(value=value):
                self.assertNotIn(value, dump)


class DebugLogTests(SecretsTestCase):
    """SPEC-4.6: whatever _debug() writes to debug.log is sanitized."""

    def secrets(self):
        tag = self._testMethodName
        return fake_key(tag + ":priv"), fake_key(tag + ":psk"), fake_key(tag + ":hpk")

    def log_event(self, **fields) -> str:
        event = f"spec46_{self._testMethodName}"
        core._debug(event, **fields)
        path = core._DEBUG_LOG_FILE
        self.assertTrue(path.exists(), f"{path} was not written")
        text = path.read_text(encoding="utf-8", errors="replace")
        self.assertIn(event, text, "precondition: _debug() did not write this event to debug.log")
        return text

    def test_config_in_field(self):
        """SPEC-4.6: a whole INI config passed as a field."""
        priv, psk, hpk = self.secrets()
        log = self.log_event(content=awg3_config(priv, psk, hpk))
        self.assertNoLeak(log, priv, psk, hpk)

    def test_awg_show_output_in_field(self):
        """SPEC-4.6: `awg show` output (keys shown) passed as a field."""
        priv, psk, hpk = self.secrets()
        log = self.log_event(stdout=awg_show(priv, psk, hpk), rc=0)
        self.assertNoLeak(log, priv, psk, hpk)

    def test_vpn_link_in_field(self):
        """SPEC-4.6: a vpn:// link passed as a field."""
        priv, psk, hpk = self.secrets()
        link = amnezia_link(awg3_config(priv, psk, hpk))
        log = self.log_event(link=link)
        self.assertNoLeak(log, link[len("vpn://"):])

    def test_list_field(self):
        """SPEC-4.6: secrets inside a list value (config lines)."""
        priv, psk, hpk = self.secrets()
        log = self.log_event(lines=awg3_config(priv, psk, hpk).splitlines())
        self.assertNoLeak(log, priv, psk, hpk)

    def test_dict_field(self):
        """SPEC-4.6: secrets inside a nested dict value (command result)."""
        priv, psk, hpk = self.secrets()
        log = self.log_event(result={"rc": 0, "stdout": awg_show(priv, psk, hpk), "stderr": ""})
        self.assertNoLeak(log, priv, psk, hpk)

    def test_bytes_field(self):
        """SPEC-4.6: raw command output as bytes."""
        priv, psk, hpk = self.secrets()
        log = self.log_event(stdout=awg_show(priv, psk, hpk).encode())
        self.assertNoLeak(log, priv, psk, hpk)


if __name__ == "__main__":
    unittest.main()
