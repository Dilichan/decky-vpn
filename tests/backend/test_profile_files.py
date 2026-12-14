"""
Profile files in the desktop user's directories: SPEC-6.1, 6.11, 6.12, 6.13,
6.14, 6.15 (tests/SPEC.md section 6; 6.9 is in test_import_path.py).

The plugin runs as root, while its configs, settings and data dirs belong to
the desktop user (section 18 preamble). So these tests plant what that user
could plant there — symlinks, CRLF or BOM files, dot-files, a FIFO — and check
what root does with it. The tests run as the normal user, so "a file of
another owner" cannot be built here: ownership is not checked.

How the files are watched (tests/support/fs_probes.py):
  * FileWatch snapshots the configs dir at every Python audit event of the
    plugin's file operations (open, os.chmod, os.rename, tempfile.mkstemp ...).
    chmod raises its event before it acts, so "0600 from the moment of
    creation" is checked, not only the final mode.
  * file_size_limit (RLIMIT_FSIZE) makes a write fail halfway, as on a full
    disk: an atomic replace leaves the old file, a rewrite in place a torn one.
  * wg-quick reads the config line by line with bash `read`, so a CR would end
    up in every value (SPEC-6.11). The fake host reads configs with universal
    newlines, which hides CRs, so here the file wg-quick gets is read as raw
    bytes at the moment the command runs.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import inspect
import json
import os
import shutil
import stat
import unittest
from pathlib import Path

from decky_vpn_core import core
from decky_vpn_core.plugin import Plugin
from tests.support.fake_host import AWG_CONF, GAMING_MODE, PEER_PUBLIC_KEY, PRIVATE_KEY, WG_CONF, HostTestCase
from tests.support.fs_probes import (
    FileWatch, amnezia_link, awg_document, call_with_timeout, config_keys, file_size_limit,
    release_fifo_reader, tree, wg_quick_entries,
)

CONFIGS = core.CONFIGS_DIR
BOM = "﻿"
BOM_BYTES = BOM.encode("utf-8")

# The wg-quick(8) sample preshared key (published, not a secret).
PRESHARED_KEY = "/UwcSPg38hW/D9Y3tcS1FOV0K1wuURMbS0sesJEP5ak="
WG_PSK_CONF = WG_CONF.replace("AllowedIPs", f"PresharedKey = {PRESHARED_KEY}\nAllowedIPs")

# A profile that only ever lives outside the configs dir: its address must never reach wg-quick.
MARKER = "10.66.66.66"
OUTSIDE_CONF = WG_CONF.replace("10.200.100.8/24", MARKER + "/32")


def line_ending_variants(text):
    """The same profile as Windows (CRLF), classic Mac (CR), mixed, and with a UTF-8 BOM."""
    lines = text.split("\n")
    separators = ("\r\n", "\n", "\r")
    mixed = "".join(line + separators[i % 3] for i, line in enumerate(lines[:-1])) + lines[-1]
    return {
        "CRLF": text.replace("\n", "\r\n"),
        "CR": text.replace("\n", "\r"),
        "mixed": mixed,
        "BOM": BOM + text,
        "BOM+CRLF": BOM + text.replace("\n", "\r\n"),
    }


def raw(path):
    return Path(path).read_bytes()


def mode_of(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


def entries(directory):
    try:
        return sorted(os.listdir(directory))
    except OSError:
        return []


def is_regular(path):
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


class ProfileFilesTest(HostTestCase):
    def setUp(self):
        super().setUp()
        self.addCleanup(self._restore_configs_dir)
        mask = os.umask(0o022)  # as under Decky: a careless create gives 0644
        self.addCleanup(os.umask, mask)
        self._outside = None
        # Raw bytes of every config file at the moment wg-quick/awg-quick runs.
        self.configs_seen = []
        real_quick = self.host._quick

        def quick(tool, action, arg):
            try:
                data = Path(arg).read_bytes()
            except OSError:
                data = None
            self.configs_seen.append((tool, action, arg, data))
            return real_quick(tool, action, arg)

        self.host._quick = quick

    def fresh(self):
        super().fresh()
        if hasattr(self, "configs_seen"):
            self.configs_seen.clear()

    def _restore_configs_dir(self):
        if os.path.islink(CONFIGS) or (os.path.lexists(CONFIGS) and not os.path.isdir(CONFIGS)):
            os.unlink(CONFIGS)
        CONFIGS.mkdir(parents=True, exist_ok=True)

    # ── helpers ──────────────────────────────────────────────────────────────

    def outside_dir(self):
        """A directory next to (not inside) the plugin's dirs, removed after the test."""
        if self._outside is None:
            self._outside = env.RUNTIME_DIR.parent / f"outside-{self._testMethodName}"
            shutil.rmtree(self._outside, ignore_errors=True)
            self._outside.mkdir(parents=True)
            self.addCleanup(shutil.rmtree, self._outside, True)
        return self._outside

    def outside(self, name, content=OUTSIDE_CONF, mode=0o644):
        path = self.outside_dir() / name
        path.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
        os.chmod(path, mode)
        return path

    def plant(self, name, content, mode=0o600):
        """A file put straight into the configs dir (an older version saved it, or the user copied it in)."""
        path = CONFIGS / name
        path.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
        os.chmod(path, mode)
        return path

    def add_raw(self, name, content):
        res = env.run(self.plugin.add_config(name, content))
        self.assertIsInstance(res, dict)
        return res

    def list_configs(self):
        return env.run(self.plugin.list_configs())

    def typed_names(self):
        return [entry.get("name") for entry in env.run(self.plugin.list_configs_typed())]

    def snapshot(self, path):
        """What a test compares to prove a file or directory was left alone."""
        if os.path.isdir(path) and not os.path.islink(path):
            return tree(path)
        info = os.lstat(path)
        return stat.S_IFMT(info.st_mode), stat.S_IMODE(info.st_mode), raw(path) if stat.S_ISREG(info.st_mode) else None

    def assert_private_from_creation(self, watch, what):
        self.assertGreater(watch.events, 0, "precondition: the watch saw no file operation at all")
        wrong = {path: sorted(oct(mode) for mode in modes)
                 for path, modes in watch.created.items() if modes != {0o600}}
        self.assertEqual(wrong, {}, f"{what}: a file in the configs dir existed with a mode other than 0600")


# ── SPEC-6.1 ──────────────────────────────────────────────────────────────────


class AddConfigResult(ProfileFilesTest):
    def test_new_profile_reports_replaced_false(self):
        """SPEC-6.1: a new profile -> {"ok": True, "name": <saved name>, "replaced": False}, a 0600 file in the configs dir."""
        cases = (("home.conf", WG_CONF), ("awghome.conf", AWG_CONF), ("friend.vpn", amnezia_link(awg_document(AWG_CONF))))
        for name, content in cases:
            with self.subTest(name=name):
                self.fresh()
                res = self.add_raw(name, content)
                self.assertIs(res.get("ok"), True, res)
                saved = res.get("name")
                self.assertIsInstance(saved, str)
                self.assertIs(res.get("replaced"), False, res)
                self.assertTrue(is_regular(CONFIGS / saved), f"{saved} is not a regular file in the configs dir")
                self.assertEqual(oct(mode_of(CONFIGS / saved)), oct(0o600))
                self.assertEqual(self.list_configs(), [saved])

    def test_existing_profile_is_replaced(self):
        """SPEC-6.1: a profile of that name exists -> replaced True, and it is replaced: one profile, the new text, 0600."""
        first = self.add_raw("home.conf", WG_CONF)
        self.assertIs(first.get("ok"), True, first)
        res = self.add_raw("home.conf", AWG_CONF)
        self.assertIs(res.get("ok"), True, res)
        self.assertEqual(res.get("name"), first["name"])
        self.assertIs(res.get("replaced"), True, res)
        self.assertEqual(self.list_configs(), [first["name"]])
        path = CONFIGS / first["name"]
        self.assertEqual(config_keys(path.read_text()), config_keys(AWG_CONF), "the old text is still there")
        self.assertEqual(oct(mode_of(path)), oct(0o600))

    def test_replaced_says_whether_the_saved_name_was_a_profile(self):
        """SPEC-6.1: `replaced` is True exactly when a profile with the saved name existed before the call."""
        link = amnezia_link(awg_document(AWG_CONF))
        sequence = [
            ("home.conf", WG_CONF), ("home", WG_CONF), ("home.conf", AWG_CONF), ("work.conf", WG_CONF),
            ("friend.vpn", link), ("friend.vpn", link), ("friend.conf", WG_CONF),
            ("Дом.conf", WG_CONF), ("Дом.conf", AWG_CONF), ("../work.conf", WG_CONF),
            (".hidden.conf", WG_CONF), ("hidden.conf", WG_CONF),
        ]
        for step, (name, content) in enumerate(sequence):
            before = self.list_configs()
            res = self.add_raw(name, content)
            with self.subTest(step=step, name=name, profiles_before=before):
                self.assertIs(res.get("ok"), True, res)
                self.assertIs(res.get("replaced"), res.get("name") in before, res)
                self.assertIn(res.get("name"), self.list_configs())

    def test_symlink_at_the_saved_name_is_not_a_profile_being_replaced(self):
        """SPEC-6.1 with SPEC-6.12: a symlink is not a profile, so with only a symlink at that name `replaced` is False."""
        (CONFIGS / "home.conf").symlink_to(self.outside("target.conf"))
        self.assertEqual(self.list_configs(), [], "precondition: the symlink is not listed (SPEC-6.12)")
        res = self.add_raw("home.conf", WG_CONF)
        self.assertIs(res.get("ok"), True, res)
        self.assertIs(res.get("replaced"), False, res)


class OnlyWireGuardProfilesAreAccepted(ProfileFilesTest):
    @staticmethod
    def not_profiles():
        head, peer = WG_CONF.split("[Peer]")
        openvpn_only = {
            "containers": [{"container": "amnezia-openvpn",
                            "openvpn": {"last_config": json.dumps({"config": "client\ndev tun\nproto udp\n"})}}],
            "defaultContainer": "amnezia-openvpn",
        }
        return {
            "empty": "",
            "blank lines": "\n  \n\t\n",
            "plain text": "Это не профиль VPN, а просто заметка.\n",
            "[Interface] only": head,
            "[Peer] only": "[Peer]" + peer,
            "section names only in comments": f"# [Interface]\nPrivateKey = {PRIVATE_KEY}\n# [Peer]\nPublicKey = {PEER_PUBLIC_KEY}\n",
            "section names inside values": "Description = [Interface]\nNote = [Peer]\n",
            "another INI format": "[Unit]\nDescription=Decky\n\n[Service]\nExecStart=/bin/true\n",
            "JSON": '{"name": "home", "type": "wireguard"}',
            "broken vpn:// link": "vpn://AAAAZnVuIG5vdCBhIHBheWxvYWQ",
            "vpn:// link without a WireGuard config": amnezia_link(openvpn_only),
            "vpn:// link whose config has no [Peer]": amnezia_link(awg_document(head)),
        }

    def test_non_profiles_are_refused_in_russian_and_nothing_is_written(self):
        """SPEC-6.1: no [Interface] and [Peer] lines after normalisation -> ok False, a Russian error, no file is created."""
        for label, content in self.not_profiles().items():
            with self.subTest(text=label):
                before = entries(CONFIGS)
                res = self.add_raw("thing.conf", content)
                self.assertIs(res.get("ok"), False, res)
                self.assert_russian(res.get("error"))
                self.assertEqual(entries(CONFIGS), before, "a file was created for a refused text")

    def test_refused_text_does_not_replace_a_saved_profile(self):
        """SPEC-6.1: only a WireGuard/AmneziaWG profile is accepted, so a refused text leaves the profile of that name as it was."""
        saved = self.add("home.conf")
        before = raw(CONFIGS / saved)
        for content in ("", "просто текст\n", WG_CONF.split("[Peer]")[0]):
            with self.subTest(content=content[:20]):
                res = self.add_raw(saved, content)
                self.assertIs(res.get("ok"), False, res)
                self.assertEqual(raw(CONFIGS / saved), before)
        self.assertEqual(self.list_configs(), [saved])

    def test_sections_count_after_normalisation(self):
        """SPEC-6.1 with SPEC-6.11: [Interface]/[Peer] are looked for after CRLF/CR/BOM normalisation -> accepted."""
        for number, (label, variant) in enumerate(line_ending_variants(WG_CONF).items()):
            with self.subTest(variant=label):
                res = self.add_raw(f"variant{number}.conf", variant)
                self.assertIs(res.get("ok"), True, res)

    def test_minimal_profile_is_accepted(self):
        """SPEC-6.1: the [Interface] and [Peer] lines make a profile; Address/DNS/Endpoint are not required."""
        minimal = f"[Interface]\nPrivateKey = {PRIVATE_KEY}\n\n[Peer]\nPublicKey = {PEER_PUBLIC_KEY}\nAllowedIPs = 10.0.0.0/8\n"
        res = self.add_raw("minimal.conf", minimal)
        self.assertIs(res.get("ok"), True, res)
        self.assertEqual(self.list_configs(), [res["name"]])


class SavedNameHasNoLeadingDot(ProfileFilesTest):
    def check_saved(self, res):
        self.assertIs(res.get("ok"), True, res)
        saved = res["name"]
        self.assertFalse(saved.startswith("."), f"saved as {saved!r}")
        self.assertEqual(self.list_configs(), [saved], "the saved profile is not listed")
        hidden = [name for name in entries(CONFIGS) if name.startswith(".")]
        self.assertEqual(hidden, [], "a hidden file was left in the configs dir")

    def test_dot_names_are_saved_without_the_leading_dot(self):
        """SPEC-6.1: the saved name never starts with a dot (dot-names are not listed, SPEC-6.12)."""
        for name in (".hidden.conf", ".Дом.conf", "./.x.conf", "../.bashrc", "sub/.profile.conf",
                     "..double.conf", ". spaced.conf", ".friend.vpn"):
            with self.subTest(name=name):
                self.fresh()
                content = amnezia_link(awg_document(AWG_CONF)) if name.endswith(".vpn") else WG_CONF
                self.check_saved(self.add_raw(name, content))

    def test_names_that_are_only_dots(self):
        """SPEC-6.1: names with nothing but dots and an extension, if accepted, are not saved as dot-names either."""
        for name in (".", "..", "...", ".conf", "..conf", ".vpn"):
            with self.subTest(name=name):
                self.fresh()
                res = self.add_raw(name, WG_CONF)
                if res.get("ok"):
                    self.check_saved(res)


# ── SPEC-6.11 ─────────────────────────────────────────────────────────────────


class LineEndingsOnSave(ProfileFilesTest):
    def test_saved_exactly_like_the_lf_text(self):
        """SPEC-6.11: CRLF and CR become LF, a leading UTF-8 BOM goes: the saved file is what the LF text gives."""
        for kind, text in (("wg", WG_CONF), ("awg", AWG_CONF)):
            reference = raw(CONFIGS / self.add(f"ref-{kind}.conf", text))
            for number, (label, variant) in enumerate(line_ending_variants(text).items()):
                with self.subTest(profile=kind, variant=label):
                    res = self.add_raw(f"{kind}-{number}.conf", variant)
                    self.assertIs(res.get("ok"), True, res)
                    data = raw(CONFIGS / res["name"])
                    self.assertNotIn(b"\r", data)
                    self.assertFalse(data.startswith(BOM_BYTES), "the BOM was saved")
                    self.assertEqual(data, reference)

    def test_vpn_link_with_windows_line_ends(self):
        """SPEC-6.11 with SPEC-6.4: a vpn:// link whose config has CRLF/CR lines (or a BOM and CRLF around it) is saved with LF."""
        reference = raw(CONFIGS / self.add("ref.vpn", amnezia_link(awg_document(AWG_CONF))))
        links = {
            "config with CRLF": amnezia_link(awg_document(AWG_CONF.replace("\n", "\r\n"))),
            "config with CR": amnezia_link(awg_document(AWG_CONF.replace("\n", "\r"))),
            "BOM and CRLF around the link": BOM + amnezia_link(awg_document(AWG_CONF)) + "\r\n",
        }
        for number, (label, link) in enumerate(links.items()):
            with self.subTest(link=label):
                res = self.add_raw(f"friend{number}.vpn", link)
                self.assertIs(res.get("ok"), True, res)
                data = raw(CONFIGS / res["name"])
                self.assertNotIn(b"\r", data)
                self.assertEqual(data, reference)


class LineEndingsOnConnect(ProfileFilesTest):
    """SPEC-6.11: a profile already in the configs dir with CRLF/CR/BOM is rewritten the same way when it is
    connected, and wg-quick gets LF text without a BOM."""

    def check_connected(self, path, text):
        self.assertTrue(self.configs_seen, "no wg-quick/awg-quick command ran")
        for tool, action, arg, data in self.configs_seen:
            self.assertIsNotNone(data, f"{tool} {action} got a file that does not exist: {arg}")
            self.assertNotIn(b"\r", data, f"{tool} {action} got a config with CR line ends")
            self.assertNotIn(BOM_BYTES, data, f"{tool} {action} got a config with a BOM")
            expected = wg_quick_entries(text)
            # AWG uses MTU=1376 for *up* in the temporary config only.
            if tool == "awg-quick" and action == "up" and not any(
                    section == "[interface]" and key == "mtu" for section, key, _ in expected):
                expected = [("[interface]", "mtu", "1376"), *expected]
            if action == "up":
                expected = [("[interface]", "preup", env.OWNERSHIP_HOOK.split(" = ", 1)[1]), *expected]
            self.assertEqual(wg_quick_entries(data.decode("utf-8")), expected)
        saved = raw(path)
        self.assertNotIn(b"\r", saved, "the saved profile was not rewritten with LF")
        self.assertFalse(saved.startswith(BOM_BYTES), "the saved profile still starts with a BOM")
        self.assertEqual(config_keys(saved.decode("utf-8")), config_keys(text))
        self.assertTrue(is_regular(path))

    def check(self, connect):
        for kind, name, text in (("wg", "home.conf", WG_CONF), ("awg", "awghome.conf", AWG_CONF)):
            for label, variant in line_ending_variants(text).items():
                with self.subTest(profile=kind, variant=label):
                    self.fresh()
                    path = self.plant(name, variant)
                    res = connect(name)
                    self.assertIs(res.get("ok"), True, res)
                    self.check_connected(path, text)

    def test_vpn_up(self):
        """SPEC-6.11 via vpn_up."""
        self.check(lambda name: env.run(self.plugin.vpn_up(name)))

    def test_vpn_on(self):
        """SPEC-6.11 via vpn_on (the switch, SPEC-15.1)."""
        self.check(lambda name: env.run(self.plugin.vpn_on(name)))

    def test_watchdog_reconnect(self):
        """SPEC-6.11 via the watchdog's reconnect (SPEC-8.5): the profile was replaced by a CRLF copy while the VPN was on."""
        for label, variant in line_ending_variants(WG_CONF).items():
            with self.subTest(variant=label):
                self.fresh()
                home = self.add("home.conf")
                self.host.drop(self.connect(home))
                path = self.plant(home, variant)
                self.configs_seen.clear()
                self.run_watchdog(60, dict(GAMING_MODE))
                self.assertIn("home", self.host.ifaces, "precondition: the watchdog brought the tunnel back")
                self.check_connected(path, WG_CONF)


# ── SPEC-6.12 ─────────────────────────────────────────────────────────────────


class OnlyRegularFilesAreProfiles(ProfileFilesTest):
    def test_lists_show_regular_files_only(self):
        """SPEC-6.12: no symlinks (to a profile, outside, relative, dangling), no dot-names, no directories in the lists."""
        home = self.add("home.conf")
        work = self.add("work.conf", AWG_CONF)
        (CONFIGS / "link-out.conf").symlink_to(self.outside("outside.conf"))
        (CONFIGS / "link-in.conf").symlink_to(CONFIGS / home)
        (CONFIGS / "link-rel.conf").symlink_to(home)
        (CONFIGS / "dangling.conf").symlink_to(CONFIGS / "missing.conf")
        self.plant(".hidden.conf", WG_CONF)
        self.plant(".conf", WG_CONF)
        self.plant("..conf", WG_CONF)
        (CONFIGS / "folder.conf").mkdir()
        expected = sorted([home, work])
        self.assertEqual(self.list_configs(), expected)
        self.assertEqual(self.typed_names(), expected)

    def test_fifo_is_not_listed_and_does_not_block_listing(self):
        """SPEC-6.12: a FIFO in the configs dir is not a profile; listing does not wait on it."""
        home = self.add("home.conf")
        fifo = CONFIGS / "pipe.conf"
        os.mkfifo(fifo)
        finished, result, error = call_with_timeout(
            lambda: (env.run(self.plugin.list_configs()), env.run(self.plugin.list_configs_typed())),
            5, unblock=lambda: release_fifo_reader(fifo))
        self.assertTrue(finished, "listing the profiles blocked on a FIFO")
        self.assertIsNone(error, f"listing raised {error!r}")
        listed, typed = result
        self.assertEqual(listed, [home])
        self.assertEqual([entry.get("name") for entry in typed], [home])

    def test_vpn_up_refuses_a_symlinked_profile(self):
        """SPEC-6.12: vpn_up for a name that is a symlink -> ok False, no tunnel commands; the target is not used or changed."""
        def fifo():
            path = self.outside_dir() / "pipe.conf"
            os.mkfifo(path)
            return path

        targets = {
            "a file outside": lambda: self.outside("outside.conf", OUTSIDE_CONF, 0o600),
            "a CRLF file outside (it would be rewritten if followed)":
                lambda: self.outside("crlf.conf", OUTSIDE_CONF.replace("\n", "\r\n"), 0o644),
            "a saved profile": lambda: CONFIGS / self.add("home.conf"),
            "a FIFO outside": fifo,
        }
        for label, make_target in targets.items():
            with self.subTest(target=label):
                self.fresh()
                target = make_target()
                before = self.snapshot(target)
                (CONFIGS / "link.conf").symlink_to(target)
                mark = self.host.mark()
                finished, res, error = call_with_timeout(
                    lambda: env.run(self.plugin.vpn_up("link.conf")), 5, unblock=lambda: release_fifo_reader(target))
                self.assertTrue(finished, "vpn_up blocked on the symlink's target")
                self.assertIsNone(error, f"vpn_up raised {error!r}")
                self.assertIs(res.get("ok"), False, res)
                self.assertEqual(self.host.tunnel_commands(mark), [])
                self.assertEqual(self.host.ifaces, set())
                self.assertEqual(self.snapshot(target), before, "the symlink's target was changed")

    def test_watchdog_does_not_reconnect_through_a_symlink(self):
        """SPEC-6.12: a profile swapped for a symlink while the VPN is on is not read by the watchdog's reconnect either."""
        home = self.add("home.conf")
        self.host.drop(self.connect(home))
        target = self.outside("evil.conf", OUTSIDE_CONF, 0o600)
        before = self.snapshot(target)
        (CONFIGS / home).unlink()
        (CONFIGS / home).symlink_to(target)
        self.configs_seen.clear()
        self.run_watchdog(60, dict(GAMING_MODE))
        leaked = [(tool, action) for tool, action, arg, data in self.configs_seen if data and MARKER.encode() in data]
        self.assertEqual(leaked, [], "wg-quick got the text of the symlink's target")
        self.assertEqual(self.snapshot(target), before)


# ── SPEC-6.13 ─────────────────────────────────────────────────────────────────


class ProfileWrites(ProfileFilesTest):
    def test_profile_is_0600_from_creation(self):
        """SPEC-6.13: a profile file has mode 0600 from the moment it is created: new, over a 0644 file, from vpn://, imported."""
        cases = {
            "new profile": (None, lambda: self.add_raw("home.conf", WG_CONF)),
            "replacing a 0644 file": (lambda: self.plant("home.conf", WG_CONF, 0o644),
                                      lambda: self.add_raw("home.conf", AWG_CONF)),
            "from a vpn:// link": (None, lambda: self.add_raw("friend.vpn", amnezia_link(awg_document(AWG_CONF)))),
            "imported from a path": (None, lambda: env.run(self.plugin.import_config_from_path(
                str(self.outside("import-me.conf", WG_CONF, 0o644))))),
        }
        for label, (prepare, call) in cases.items():
            with self.subTest(case=label):
                self.fresh()
                if prepare:
                    prepare()
                with FileWatch(CONFIGS) as watch:
                    res = call()
                self.assertIs(res.get("ok"), True, res)
                self.assert_private_from_creation(watch, label)
                self.assertEqual(oct(mode_of(CONFIGS / res["name"])), oct(0o600))

    def test_rewrite_on_connect_is_0600_from_creation(self):
        """SPEC-6.13 with SPEC-6.11: the normalised profile written on connect is 0600 from creation, also over a 0644 file."""
        for old_mode in (0o600, 0o644):
            with self.subTest(old_mode=oct(old_mode)):
                self.fresh()
                path = self.plant("home.conf", WG_CONF.replace("\n", "\r\n"), old_mode)
                with FileWatch(CONFIGS) as watch:
                    res = env.run(self.plugin.vpn_up("home.conf"))
                self.assertIs(res.get("ok"), True, res)
                self.assertNotIn(b"\r", raw(path), "precondition: the profile was rewritten (SPEC-6.11)")
                self.assert_private_from_creation(watch, "rewrite on connect")
                self.assertEqual(oct(mode_of(path)), oct(0o600))

    def test_symlink_in_place_of_the_profile(self):
        """SPEC-6.13: add_config over a symlink: the link becomes a regular 0600 file with the new profile; its target is unchanged."""
        def outside_folder():
            folder = self.outside_dir() / "folder"
            folder.mkdir()
            (folder / "keep.txt").write_text("keep\n")
            return folder

        targets = {
            "a file outside": lambda: self.outside("victim.conf", "VICTIM\n", 0o644),
            "another saved profile": lambda: CONFIGS / self.add("work.conf", AWG_CONF),
            "a directory outside": outside_folder,
        }
        for label, make_target in targets.items():
            with self.subTest(target=label):
                self.fresh()
                target = make_target()
                before = self.snapshot(target)
                (CONFIGS / "home.conf").symlink_to(target)
                with FileWatch(CONFIGS) as watch:
                    res = self.add_raw("home.conf", WG_CONF)
                self.assertIs(res.get("ok"), True, res)
                path = CONFIGS / res["name"]
                self.assertFalse(os.path.islink(CONFIGS / "home.conf"), "the symlink is still there")
                self.assertTrue(is_regular(path), f"{path.name} is not a regular file")
                self.assertEqual(config_keys(path.read_text()), config_keys(WG_CONF))
                self.assertEqual(oct(mode_of(path)), oct(0o600))
                self.assertEqual(self.snapshot(target), before, "the file the symlink pointed to was changed")
                self.assert_private_from_creation(watch, label)

    def test_dangling_symlink_in_place_of_the_profile(self):
        """SPEC-6.13: a dangling symlink at the profile's name: the profile goes into the configs dir, nothing where the link points."""
        nowhere = self.outside_dir() / "created-through-the-link.conf"
        (CONFIGS / "home.conf").symlink_to(nowhere)
        res = self.add_raw("home.conf", WG_CONF)
        self.assertIs(res.get("ok"), True, res)
        self.assertFalse(os.path.lexists(nowhere), "a file was created through the symlink")
        self.assertTrue(is_regular(CONFIGS / res["name"]))

    def test_interrupted_write_keeps_the_old_profile(self):
        """SPEC-6.13: a write that cannot complete (disk full) leaves the old profile whole; add_config does not claim success."""
        saved = self.add("home.conf", WG_CONF)
        old = raw(CONFIGS / saved)
        with file_size_limit(64):
            res = self.add_raw("home.conf", AWG_CONF)
        self.assertEqual(raw(CONFIGS / saved), old, "the profile was left torn")
        self.assertEqual(self.list_configs(), [saved])
        self.assertIsNot(res.get("ok"), True, "add_config reported success, but the new profile could not be written")

    def test_interrupted_write_of_a_new_profile_leaves_no_profile(self):
        """SPEC-6.13: for a new name the old state is "no file": a failed write leaves no torn profile behind."""
        with file_size_limit(64):
            self.add_raw("home.conf", WG_CONF)
        self.assertEqual(self.list_configs(), [])
        self.assertFalse(os.path.lexists(CONFIGS / "home.conf"))

    def test_configs_dir_that_is_a_symlink_is_not_written_through(self):
        """SPEC-6.13 ("never goes through a symlink"): with configs/ itself replaced by a symlink to another directory
        (the data dir belongs to the desktop user), add_config creates nothing in that directory."""
        target = self.outside_dir() / "elsewhere"  # think /etc/modprobe.d: root writing a user-chosen *.conf there
        target.mkdir()
        before = tree(target)
        shutil.rmtree(CONFIGS)
        CONFIGS.symlink_to(target)
        try:
            self.add_raw("evil.conf", WG_CONF)
        except Exception:
            pass  # refusing loudly is fine too
        self.assertEqual(tree(target), before, "add_config wrote into the directory the configs symlink points to")


class SettingsWrites(ProfileFilesTest):
    """SPEC-6.13 for settings.json (Decky's SettingsManager keeps it as <settings dir>/settings.json)."""

    def setUp(self):
        super().setUp()
        self.path = Path(os.environ["DECKY_PLUGIN_SETTINGS_DIR"]) / "settings.json"
        self.addCleanup(self._restore)

    def _restore(self):
        if os.path.islink(self.path) or (os.path.lexists(self.path) and not is_regular(self.path)):
            os.unlink(self.path)
        if core._HAS_SETTINGS:
            core._settings.settings = {}
            core._settings.commit()

    def test_symlink_in_place_of_settings_json(self):
        """SPEC-6.13: settings.json as a symlink is replaced by a regular file with the settings; its target is unchanged."""
        victim = self.outside("victim.json", "VICTIM\n", 0o644)
        before = self.snapshot(victim)
        self.path.unlink(missing_ok=True)
        self.path.symlink_to(victim)
        env.run(self.plugin.set_active_config("home.conf"))
        self.assertEqual(self.snapshot(victim), before, "the file the symlink pointed to was changed")
        self.assertFalse(os.path.islink(self.path), "settings.json is still a symlink")
        self.assertTrue(is_regular(self.path))
        self.assertEqual(json.loads(self.path.read_text()).get("active_config"), "home.conf")

    def test_dangling_symlink_in_place_of_settings_json(self):
        """SPEC-6.13: a dangling settings.json symlink: nothing is created where it points; settings.json becomes a file."""
        nowhere = self.outside_dir() / "created-through-the-link.json"
        self.path.unlink(missing_ok=True)
        self.path.symlink_to(nowhere)
        env.run(self.plugin.set_active_config("home.conf"))
        self.assertFalse(os.path.lexists(nowhere), "a file was created through the symlink")
        self.assertTrue(is_regular(self.path))

    def test_interrupted_write_keeps_the_old_settings(self):
        """SPEC-6.13: settings.json is replaced whole or not at all: a write that cannot complete leaves the old JSON."""
        env.run(self.plugin.set_active_config("home.conf"))
        old = raw(self.path)
        self.assertEqual(json.loads(old).get("active_config"), "home.conf", "precondition")
        with file_size_limit(32):
            env.run(self.plugin.set_active_config("x" * 4000 + ".conf"))
        self.assertEqual(raw(self.path), old, "settings.json was left torn")


class DebugLogWrites(ProfileFilesTest):
    """SPEC-6.13 for debug.log (written by core._debug, SPEC-4.6)."""

    def setUp(self):
        super().setUp()
        self.path = Path(core._DEBUG_LOG_FILE)
        self.addCleanup(self._restore)

    def _restore(self):
        if os.path.islink(self.path):
            os.unlink(self.path)

    def test_symlink_in_place_of_debug_log(self):
        """SPEC-6.13: debug.log as a symlink is replaced by a regular file with the log; its target is unchanged."""
        victim = self.outside("victim.log", "VICTIM\n", 0o644)
        before = self.snapshot(victim)
        self.path.unlink(missing_ok=True)
        self.path.symlink_to(victim)
        core._debug("spec613_debug_log_symlink", probe=1)
        self.assertEqual(self.snapshot(victim), before, "the file the symlink pointed to was changed")
        self.assertFalse(os.path.islink(self.path), "debug.log is still a symlink")
        self.assertIn("spec613_debug_log_symlink", self.path.read_text())

    def test_dangling_symlink_in_place_of_debug_log(self):
        """SPEC-6.13: a dangling debug.log symlink: nothing is created where it points; debug.log becomes a file."""
        nowhere = self.outside_dir() / "created-through-the-link.log"
        self.path.unlink(missing_ok=True)
        self.path.symlink_to(nowhere)
        core._debug("spec613_debug_log_dangling", probe=1)
        self.assertFalse(os.path.lexists(nowhere), "a file was created through the symlink")
        self.assertTrue(is_regular(self.path))

    def test_interrupted_write_keeps_the_old_log(self):
        """SPEC-6.13: debug.log is replaced whole or not at all: a write that cannot complete leaves the old log."""
        for i in range(25):
            core._debug("spec613_padding", i=i, pad="p" * 120)
        old = raw(self.path)
        self.assertGreater(len(old), 1024, "precondition: the log has content")
        with file_size_limit(64):
            core._debug("spec613_after_limit", probe=1)
        self.assertEqual(raw(self.path), old, "debug.log was left torn")


# ── SPEC-6.14 / SPEC-6.15 ─────────────────────────────────────────────────────


class NoProfileTextOut(ProfileFilesTest):
    def test_there_is_no_get_config_content(self):
        """SPEC-6.14: Plugin has no get_config_content."""
        self.assertFalse(hasattr(Plugin, "get_config_content"))
        self.assertFalse(hasattr(self.plugin, "get_config_content"))

    def test_no_public_method_hands_out_a_private_key(self):
        """SPEC-6.14: private keys are not given out: no answer of a public Plugin method contains a profile's key."""
        home = self.add("home.conf", WG_PSK_CONF)
        self.add("awghome.conf", AWG_CONF)
        self.connect(home)
        source = self.outside("import-me.conf", WG_PSK_CONF, 0o644)
        by_name = {"name": home, "content": WG_PSK_CONF, "path": str(source), "enabled": True,
                   "event": "spec-6.14", "details": {"note": "spec-6.14"}}
        methods = sorted((name for name in dir(Plugin)
                          if not name.startswith("_") and inspect.iscoroutinefunction(getattr(Plugin, name))),
                         key=lambda name: (name.startswith("delete"), name))
        self.assertIn("get_status", methods, "precondition: the public API was found")
        answers = {}
        for name in methods:
            params = [p for p in inspect.signature(getattr(Plugin, name)).parameters.values()
                      if p.name != "self" and p.default is p.empty
                      and p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)]
            try:
                answers[name] = env.run(getattr(self.plugin, name)(*[by_name.get(p.name, home) for p in params]))
            except Exception as e:  # not this rule's business; the answer just holds no key
                answers[name] = f"raised {type(e).__name__}"
        dump = json.dumps(answers, default=str, ensure_ascii=False)
        for secret in (PRIVATE_KEY, PRESHARED_KEY):
            fragments = sorted({secret[i:i + 12] for i in range(len(secret) - 11)} & {
                dump[i:i + 12] for i in range(len(dump) - 11)})
            self.assertEqual(fragments, [], f"a key ({secret[:6]}...) is in the answers: {sorted(answers)}")


class ImportDir(ProfileFilesTest):
    def test_import_dir_is_the_desktop_users_home(self):
        """SPEC-6.15: get_import_dir() -> {"ok": True, "path": DECKY_USER_HOME}."""
        res = env.run(self.plugin.get_import_dir())
        self.assertIsInstance(res, dict)
        self.assertIs(res.get("ok"), True, res)
        self.assertEqual(os.path.normpath(str(res.get("path"))), os.path.normpath(os.environ["DECKY_USER_HOME"]))


if __name__ == "__main__":
    unittest.main()
