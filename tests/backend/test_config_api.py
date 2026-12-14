"""
Config management API: SPEC-6.1 ... SPEC-6.10 (tests/SPEC.md section 6).

Expected values come from the spec, from the Amnezia share-link format the
spec spells out (SPEC-6.4), and from the frontend's callable signatures in
src/index.tsx for return shapes ({ok, name}, {ok, name: string | null}).
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import base64
import json
import os
import re
import shutil
import stat
import struct
import unittest
import zlib
from pathlib import Path

from decky_vpn_core import core

# Example from the wg-quick(8) man page (published sample keys, not secrets).
WG_CONF = """\
[Interface]
Address = 10.200.100.8/24
DNS = 10.200.100.1
PrivateKey = oK56DE9Ue9zK76rAc8pBl6opph+1v36lm7cXXsQKrQM=

[Peer]
PublicKey = GtL7fZc/bLnqZldpVofMCD6hDjrK28SsdLxevJ+qtKU=
PresharedKey = /UwcSPg38hW/D9Y3tcS1FOV0K1wuURMbS0sesJEP5ak=
AllowedIPs = 0.0.0.0/0
Endpoint = demo.wireguard.com:51820
"""

# The same kind of config with AmneziaWG obfuscation parameters (Jc/Jmin/Jmax,
# S1/S2, H1-H4 as documented in the amneziawg-tools README).
AWG_CONF = """\
[Interface]
Address = 10.8.1.2/32
DNS = 1.1.1.1
PrivateKey = oK56DE9Ue9zK76rAc8pBl6opph+1v36lm7cXXsQKrQM=
Jc = 4
Jmin = 40
Jmax = 70
S1 = 91
S2 = 103
H1 = 1224443390
H2 = 1877008102
H3 = 1535498736
H4 = 609519232

[Peer]
PublicKey = GtL7fZc/bLnqZldpVofMCD6hDjrK28SsdLxevJ+qtKU=
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.5:51820
PersistentKeepalive = 25
"""

# AWG 3 config whose only AmneziaWG key is HeaderProtectionKey (SPEC-2.2).
AWG3_ONLY_CONF = """\
[Interface]
Address = 10.8.1.3/32
PrivateKey = oK56DE9Ue9zK76rAc8pBl6opph+1v36lm7cXXsQKrQM=
HeaderProtectionKey = 4Vxa3gxb0f1c3tO2YoBSbKqjpZPkr3mZCJ3oB4wKZ2k=

[Peer]
PublicKey = GtL7fZc/bLnqZldpVofMCD6hDjrK28SsdLxevJ+qtKU=
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.5:51820
"""

# AmneziaWG key written in lower case (SPEC-2.3: names are case-insensitive).
LOWERCASE_AWG_CONF = """\
[Interface]
Address = 10.8.1.4/32
PrivateKey = oK56DE9Ue9zK76rAc8pBl6opph+1v36lm7cXXsQKrQM=
jc = 5

[Peer]
PublicKey = GtL7fZc/bLnqZldpVofMCD6hDjrK28SsdLxevJ+qtKU=
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.5:51820
"""

# Empty AmneziaWG keys (must go, SPEC-3.1) mixed with empty standard / wg-quick
# keys (must stay, SPEC-3.2).
EMPTY_AWG_KEYS_CONF = """\
[Interface]
PrivateKey = oK56DE9Ue9zK76rAc8pBl6opph+1v36lm7cXXsQKrQM=
Address = 10.8.1.2/32
DNS =
Jc = 4
Jmin =
jmax =
S1 = 91
I1 =
H1 = 1224443390

[Peer]
PublicKey = GtL7fZc/bLnqZldpVofMCD6hDjrK28SsdLxevJ+qtKU=
PresharedKey =
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.5:51820
"""
EMPTY_AWG_KEYS_EXPECTED = [
    "PrivateKey", "Address", "DNS", "Jc", "S1", "H1",
    "PublicKey", "PresharedKey", "AllowedIPs", "Endpoint",
]

KEY_LINE = re.compile(r"^\s*([A-Za-z0-9_]+)\s*=")


def config_keys(text):
    """Key names of all `Key = value` lines, in file order."""
    return [m.group(1) for line in text.splitlines() if (m := KEY_LINE.match(line))]


def amnezia_link(ini_text, mtu="1376"):
    """Build a native Amnezia share link exactly as SPEC-6.4 describes it.

    vpn:// + base64url without padding of Qt qCompress(JSON); qCompress is a
    4-byte big-endian uncompressed length followed by a zlib stream. The
    WireGuard/AWG text lives in containers[].awg.last_config, a JSON *string*
    with a "config" field.
    """
    last_config = json.dumps({
        "config": ini_text,
        "client_ip": "10.8.1.2",
        "hostName": "203.0.113.5",
        "mtu": mtu,
        "port": 51820,
    })
    for pad in range(64):
        document = {
            "containers": [{
                "container": "amnezia-awg",
                "awg": {"last_config": last_config, "port": "51820", "transport_proto": "udp"},
            }],
            "defaultContainer": "amnezia-awg",
            "description": "Test server" + " " * pad,
            "dns1": "1.1.1.1",
            "dns2": "1.0.0.1",
            "hostName": "203.0.113.5",
        }
        raw = json.dumps(document, indent=4).encode("utf-8")
        blob = struct.pack(">I", len(raw)) + zlib.compress(raw)
        payload = base64.urlsafe_b64encode(blob).decode("ascii").rstrip("=")
        # Only accept a link that really exercises the url-safe alphabet and
        # the dropped padding, so a decoder that ignores either would fail.
        if len(payload) % 4 and re.search(r"[-_]", payload):
            return "vpn://" + payload
    raise AssertionError("could not build a representative vpn:// link")


def file_mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def files_under(root):
    found = set()
    for dirpath, _dirs, filenames in os.walk(root, onerror=lambda _e: None):
        found.update(Path(dirpath) / name for name in filenames)
    return found


class ConfigApiTest(unittest.TestCase):
    def setUp(self):
        env.reset_state()
        self.plugin = env.make_plugin()
        # With umask 022 a plain write gives 0644, so 0600 has to be set on purpose.
        old_umask = os.umask(0o022)
        self.addCleanup(os.umask, old_umask)

    def add(self, name, content):
        res = env.run(self.plugin.add_config(name, content))
        self.assertIsInstance(res, dict)
        self.assertIs(res.get("ok"), True, f"add_config({name!r}) failed: {res}")
        self.assertIsInstance(res.get("name"), str)
        return res["name"]

    def list_configs(self):
        return env.run(self.plugin.list_configs())

    def active_name(self):
        return env.run(self.plugin.get_active_config()).get("name")

    def scratch_dir(self, name):
        path = env.RUNTIME_DIR.parent / name
        path.mkdir(parents=True, exist_ok=True)
        self.addCleanup(shutil.rmtree, path, True)
        return path

    def outside_file(self, name, content=WG_CONF):
        """A config-looking file next to (not inside) the configs directory."""
        path = core.CONFIGS_DIR.parent / name
        path.write_text(content)
        self.addCleanup(lambda: path.unlink(missing_ok=True))
        return path

    def assert_plain_ini(self, text):
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", ";")):
                continue
            self.assertTrue(
                re.fullmatch(r"\[[A-Za-z]+\]", stripped) or KEY_LINE.match(line),
                f"not an INI line: {line!r}",
            )


class AddConfigTests(ConfigApiTest):
    def test_nul_and_oversized_link_are_refused(self):
        body = b" " * (256 * 1024 + 1)
        compressed = struct.pack(">I", len(body)) + zlib.compress(body)
        link = "vpn://" + base64.urlsafe_b64encode(compressed).decode().rstrip("=")
        for content in (WG_CONF.replace("[Interface]", "[Interface]\nPre\0Up = :"), link):
            result = env.run(self.plugin.add_config("unsafe.conf", content))
            self.assertFalse(result["ok"])
        self.assertFalse((core.CONFIGS_DIR / "unsafe.conf").exists())

    def test_add_config_saves_0600_file_and_returns_saved_name(self):
        """SPEC-6.1: file lands in the configs dir with mode 0600; result is {"ok": True, "name": saved}."""
        for name, content in (("home.conf", WG_CONF), ("awg-home.conf", AWG_CONF)):
            with self.subTest(name=name):
                res = env.run(self.plugin.add_config(name, content))
                self.assertIs(res.get("ok"), True, res)
                saved = res.get("name")
                self.assertIsInstance(saved, str)
                path = core.CONFIGS_DIR / saved
                self.assertTrue(path.is_file(), f"{path} was not written")
                self.assertEqual(oct(file_mode(path)), oct(0o600))
                self.assertIn(saved, self.list_configs())
                self.assertEqual(config_keys(path.read_text()), config_keys(content))

    def test_re_adding_over_a_world_readable_file_leaves_it_0600(self):
        """SPEC-6.1: the saved file is 0600 even if a same-named 0644 file was already there."""
        stale = core.CONFIGS_DIR / "home.conf"
        stale.write_text(WG_CONF)
        stale.chmod(0o644)
        saved = self.add("home.conf", AWG_CONF)
        self.assertEqual(oct(file_mode(core.CONFIGS_DIR / saved)), oct(0o600))

    def test_saved_name_never_leaves_configs_dir(self):
        """SPEC-6.2: whatever name arrives (../../etc/x ...), the saved name has no '/' and stays inside."""
        hostile = [
            "../../etc/x",            # the spec's own example
            "../escape.conf",
            "../../escape-two",
            "sub/dir/nested.conf",
            "/abs/path/rooted.conf",
            "./../dot-escape.conf",
            "a/../../b.conf",
            "..",
            ".",
        ]
        self.add("warmup.conf", WG_CONF)  # let the plugin create its usual side files first
        root = env.RUNTIME_DIR.parent
        configs = core.CONFIGS_DIR.resolve()
        before = files_under(root)
        for name in hostile:
            with self.subTest(name=name):
                res = env.run(self.plugin.add_config(name, WG_CONF))
                if name == "../../etc/x":
                    # "the saved name ..." presupposes that the spec's example is saved.
                    self.assertIs(res.get("ok"), True, res)
                if res.get("ok"):
                    saved = res.get("name")
                    self.assertIsInstance(saved, str)
                    self.assertNotIn("/", saved)
                    self.assertNotIn(saved, ("", ".", ".."))
                    path = core.CONFIGS_DIR / saved
                    self.assertTrue(path.is_file(), f"reported {saved!r} but no such file")
                    self.assertEqual(path.resolve().parent, configs)
                for suffix in ("", ".conf"):
                    target = Path(os.path.normpath(os.path.join(core.CONFIGS_DIR, name + suffix)))
                    if configs not in target.parents:
                        self.assertFalse(target.is_file(), f"file written outside the configs dir: {target}")
        for path in sorted(files_under(root) - before):
            self.assertEqual(path.parent.resolve(), configs, f"add_config created {path}")

    def test_wireguard_and_awg_configs_get_conf_extension(self):
        """SPEC-6.3 (with SPEC-1.5: the incoming name's extension does not change the type)."""
        cases = [
            ("plain-name", WG_CONF),
            ("office.txt", WG_CONF),
            ("office.conf", WG_CONF),
            ("awg-office", AWG_CONF),
            ("wg-named.yaml", WG_CONF),
            ("wg-named.yml", WG_CONF),
            ("awg-named.json", AWG_CONF),
            ("friend.vpn", amnezia_link(AWG_CONF)),
        ]
        for name, content in cases:
            with self.subTest(name=name):
                saved = self.add(name, content)
                self.assertTrue(saved.endswith(".conf"), f"{name!r} saved as {saved!r}")
                self.assertTrue((core.CONFIGS_DIR / saved).is_file())

    def test_vpn_link_is_saved_as_plain_ini(self):
        """SPEC-6.4: a vpn:// link is stored as the INI config it carries: [Interface], [Peer], no vpn://."""
        link = amnezia_link(AWG_CONF)
        saved = self.add("friend.vpn", "  " + link + "\n")
        path = core.CONFIGS_DIR / saved
        text = path.read_text()
        self.assertIn("[Interface]", text)
        self.assertIn("[Peer]", text)
        self.assertNotIn("vpn://", text)
        self.assert_plain_ini(text)
        self.assertEqual(config_keys(text), ["MTU", *config_keys(AWG_CONF)])
        self.assertRegex(text, r"(?m)^\s*Endpoint\s*=\s*203\.0\.113\.5:51820\s*$")
        # SPEC-6.1 / 6.3 apply to the converted file as well.
        self.assertTrue(saved.endswith(".conf"), saved)
        self.assertEqual(oct(file_mode(path)), oct(0o600))

    def test_vpn_link_preserves_mtu_from_client_settings(self):
        explicit = AWG_CONF.replace("[Interface]\n", "[Interface]\nMTU = 1420\n")
        for profile, metadata, expected in ((AWG_CONF, "1280", ["MTU = 1280"]),
                                             (explicit, "1280", ["MTU = 1420"]),
                                             (AWG_CONF, "invalid", [])):
            with self.subTest(metadata=metadata, expected=expected):
                saved = self.add("friend.vpn", amnezia_link(profile, metadata))
                text = (core.CONFIGS_DIR / saved).read_text()
                self.assertEqual(re.findall(r"(?m)^MTU = .*", text), expected)

    def test_empty_awg_keys_are_stripped_on_save(self):
        """SPEC-6.5 (SPEC-3.1/3.2): empty AWG keys go, everything else stays in order."""
        saved = self.add("empty-keys.conf", EMPTY_AWG_KEYS_CONF)
        text = (core.CONFIGS_DIR / saved).read_text()
        self.assertEqual(config_keys(text), EMPTY_AWG_KEYS_EXPECTED)
        self.assertNotRegex(text, r"(?im)^\s*(jmin|jmax|i1)\s*=\s*$")

    def test_empty_awg_keys_are_stripped_from_vpn_link(self):
        """SPEC-6.5 + SPEC-6.4: empty AWG keys inside a vpn:// link are stripped too."""
        saved = self.add("empty-keys.vpn", amnezia_link(EMPTY_AWG_KEYS_CONF))
        text = (core.CONFIGS_DIR / saved).read_text()
        self.assertEqual(config_keys(text), ["MTU", *EMPTY_AWG_KEYS_EXPECTED])
        self.assertNotIn("vpn://", text)


class ListConfigsTests(ConfigApiTest):
    def test_list_configs_is_sorted_list_of_saved_names(self):
        """SPEC-6.6"""
        self.assertEqual(self.list_configs(), [])
        saved = [self.add(n, WG_CONF) for n in ("zeta.conf", "alpha.conf", "дом.conf", "beta.conf", "beta-2.conf")]
        self.assertEqual(self.list_configs(), sorted(saved))

    def test_list_configs_typed_reports_protocol_per_config(self):
        """SPEC-6.7: [{name, is_awg, protocol}] by name; protocol per section 1; is_awg == (protocol == "awg")."""
        expected = {
            self.add("plain.conf", WG_CONF): "wg",
            self.add("awg-classic.conf", AWG_CONF): "awg",
            self.add("awg3-only.conf", AWG3_ONLY_CONF): "awg",        # SPEC-2.2
            self.add("awg-lowercase.conf", LOWERCASE_AWG_CONF): "awg",  # SPEC-2.3
            self.add("from-link.vpn", amnezia_link(AWG_CONF)): "awg",   # SPEC-1.1 / 6.4
        }
        typed = env.run(self.plugin.list_configs_typed())
        self.assertIsInstance(typed, list)
        self.assertEqual([entry.get("name") for entry in typed], sorted(expected))
        for entry in typed:
            with self.subTest(name=entry.get("name")):
                self.assertLessEqual({"name", "is_awg", "protocol"}, set(entry))
                self.assertEqual(entry["protocol"], expected[entry["name"]])
                self.assertIs(entry["is_awg"], entry["protocol"] == "awg")


class DeleteConfigTests(ConfigApiTest):
    def test_delete_removes_saved_config(self):
        """SPEC-6.8"""
        keep = self.add("keep.conf", WG_CONF)
        gone = self.add("gone.conf", WG_CONF)
        res = env.run(self.plugin.delete_config(gone))
        self.assertIs(res.get("ok"), True, res)
        self.assertFalse((core.CONFIGS_DIR / gone).exists())
        self.assertEqual(self.list_configs(), [keep])

    def test_delete_missing_config_is_not_ok(self):
        """SPEC-6.8: a missing config gives {"ok": False, ...}."""
        self.add("present.conf", WG_CONF)
        res = env.run(self.plugin.delete_config("missing.conf"))
        self.assertIsInstance(res, dict)
        self.assertIs(res.get("ok"), False, res)

    def test_delete_cannot_reach_files_outside_configs_dir(self):
        """SPEC-6.8: only the base name is used, so nothing outside the configs dir can be deleted."""
        victim = self.outside_file("victim.conf")
        keep = self.add("keep.conf", WG_CONF)
        for name in ("../victim.conf", str(victim), "../../" + victim.parent.name + "/victim.conf"):
            with self.subTest(name=name):
                res = env.run(self.plugin.delete_config(name))
                self.assertIs(res.get("ok"), False, res)  # there is no saved config called victim.conf
                self.assertTrue(victim.is_file(), f"delete_config({name!r}) removed a file outside the configs dir")
        for name in ("", ".", ".."):
            with self.subTest(name=name):
                res = env.run(self.plugin.delete_config(name))
                self.assertIs(res.get("ok"), False, res)
                self.assertTrue(core.CONFIGS_DIR.is_dir())
                self.assertTrue(core.CONFIGS_DIR.parent.is_dir())
        self.assertEqual(self.list_configs(), [keep])

    def test_delete_with_path_acts_on_saved_config_of_same_base_name(self):
        """SPEC-6.8: '../victim.conf' means the saved 'victim.conf', never the outside file."""
        victim = self.outside_file("victim.conf")
        saved = self.add("victim.conf", WG_CONF)
        self.assertEqual(saved, "victim.conf", "precondition: plain names are kept")
        res = env.run(self.plugin.delete_config("../victim.conf"))
        self.assertIs(res.get("ok"), True, res)
        self.assertFalse((core.CONFIGS_DIR / "victim.conf").exists())
        self.assertTrue(victim.is_file())

    def test_delete_of_symlinked_config_keeps_link_target(self):
        """SPEC-6.8: deleting a config that is a symlink must not delete the file it points to."""
        target = self.outside_file("link-target.conf")
        (core.CONFIGS_DIR / "linked.conf").symlink_to(target)
        env.run(self.plugin.delete_config("linked.conf"))
        self.assertTrue(target.is_file(), "the file outside the configs dir was deleted")

    def test_deleting_active_config_resets_selection(self):
        """SPEC-6.8: after deleting the active config the active_config setting is reset."""
        home = self.add("home.conf", WG_CONF)
        env.run(self.plugin.set_active_config(home))
        self.assertEqual(self.active_name(), home, "precondition")
        res = env.run(self.plugin.delete_config(home))
        self.assertIs(res.get("ok"), True, res)
        self.assertIn(self.active_name(), (None, ""))

    def test_deleting_other_config_keeps_selection(self):
        """SPEC-6.8 / SPEC-6.10: only deleting the *active* config resets the selection."""
        home = self.add("home.conf", WG_CONF)
        work = self.add("work.conf", WG_CONF)
        env.run(self.plugin.set_active_config(home))
        env.run(self.plugin.delete_config(work))
        self.assertEqual(self.active_name(), home)


class ImportConfigTests(ConfigApiTest):
    def setUp(self):
        super().setUp()
        self.src = self.scratch_dir("import-src")

    def import_path(self, path):
        try:
            res = env.run(self.plugin.import_config_from_path(str(path)))
        except Exception as e:  # SPEC-6.9: no exception may escape
            self.fail(f"import_config_from_path({str(path)!r}) raised {e!r}")
        self.assertIsInstance(res, dict)
        return res

    def test_import_saves_file_under_its_base_name(self):
        """SPEC-6.9 (+SPEC-6.1 for the 0600 mode: the imported file holds a private key too)."""
        for base, content in (("office.conf", WG_CONF), ("awg-office.conf", AWG_CONF)):
            with self.subTest(base=base):
                source = self.src / base
                source.write_text(content)
                res = self.import_path(source)
                self.assertIs(res.get("ok"), True, res)
                self.assertEqual(res.get("name"), base)
                saved = core.CONFIGS_DIR / base
                self.assertTrue(saved.is_file())
                self.assertEqual(config_keys(saved.read_text()), config_keys(content))
                self.assertEqual(oct(file_mode(saved)), oct(0o600))

    def test_import_of_missing_path_is_not_ok(self):
        """SPEC-6.9: missing path -> {"ok": False, ...}, no exception."""
        res = self.import_path(self.src / "no-such-dir" / "ghost.conf")
        self.assertIs(res.get("ok"), False, res)
        self.assertEqual(self.list_configs(), [])

    def test_import_of_directory_is_not_ok(self):
        """SPEC-6.9: a path that cannot be read as a file -> ok False, no exception."""
        folder = self.src / "folder.conf"
        folder.mkdir()
        res = self.import_path(folder)
        self.assertIs(res.get("ok"), False, res)
        self.assertEqual(self.list_configs(), [])

    def test_import_of_unreadable_file_is_not_ok(self):
        """SPEC-6.9: unreadable file (mode 000) -> ok False, no exception."""
        if os.geteuid() == 0:
            self.skipTest("root can read mode-000 files")
        source = self.src / "locked.conf"
        source.write_text(WG_CONF)
        source.chmod(0)
        self.addCleanup(source.chmod, 0o600)
        res = self.import_path(source)
        self.assertIs(res.get("ok"), False, res)
        self.assertEqual(self.list_configs(), [])

    def test_import_from_unsearchable_directory_is_not_ok(self):
        """SPEC-6.9: a path whose directory denies access (even stat fails) -> ok False, no exception."""
        if os.geteuid() == 0:
            self.skipTest("root bypasses directory permissions")
        locked = self.src / "locked-dir"
        locked.mkdir()
        (locked / "hidden.conf").write_text(WG_CONF)
        locked.chmod(0)
        self.addCleanup(locked.chmod, 0o700)
        res = self.import_path(locked / "hidden.conf")
        self.assertIs(res.get("ok"), False, res)
        self.assertEqual(self.list_configs(), [])


class ActiveConfigTests(ConfigApiTest):
    def test_set_and_get_active_config(self):
        """SPEC-6.10"""
        home = self.add("home.conf", WG_CONF)
        work = self.add("work.conf", WG_CONF)
        env.run(self.plugin.set_active_config(home))
        self.assertEqual(self.active_name(), home)
        env.run(self.plugin.set_active_config(work))
        self.assertEqual(self.active_name(), work)

    def test_active_config_survives_settings_reread(self):
        """SPEC-6.10 (+SPEC-10.2): the selection is stored, not just kept in memory."""
        self.assertTrue(core._HAS_SETTINGS, "precondition: settings manager available")
        work = self.add("work.conf", WG_CONF)
        env.run(self.plugin.set_active_config(work))
        core._settings.settings = {}  # forget the in-memory copy ...
        core._settings.read()         # ... and load what is on disk
        self.assertEqual(env.run(env.make_plugin().get_active_config()).get("name"), work)


if __name__ == "__main__":
    unittest.main()
