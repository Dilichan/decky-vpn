"""
Import from a path the user picked: SPEC-6.9 (it then goes on like add_config,
so SPEC-6.1 and SPEC-6.11 apply to the result).

The plugin runs as root, so it reads only what the desktop user (DECKY_USER)
could read: a regular file — not a FIFO, directory or device, and a FIFO must
not block the call — of at most 256 KiB, with read permission for that user by
the owner/group/other bits. Otherwise ok False and nothing is saved.

In the tests DECKY_USER is the user running them (tests/support/env.py) and
the test process is not root, so for the user's own files the kernel enforces
the owner bits as well; those cases pass either way. To see the plugin's own
check, DesktopUserPermission makes the desktop user `nobody` (DECKY_USER and
the plugin's copy of it): a 0600 file of the test user is then readable by the
process but not by the desktop user — the situation of root. Every import runs
under a timeout guard, so a call that blocks on a FIFO fails instead of
hanging the run.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import contextlib
import os
import pwd
import shutil
import socket
import stat
import unittest
from pathlib import Path

from decky_vpn_core import core
from tests.support.fake_host import AWG_CONF, WG_CONF
from tests.support.fs_probes import CYRILLIC, call_with_timeout, config_keys, release_fifo_reader

LIMIT = 256 * 1024  # "не больше 256 КиБ"
BOM = b"\xef\xbb\xbf"


def padded_profile(size):
    """A valid WireGuard profile of exactly `size` bytes (filled up with comment lines)."""
    body = WG_CONF.encode("utf-8")
    while len(body) < size:
        chunk = min(1000, size - len(body))
        body += b"\n" if chunk == 1 else b"#" + b"x" * (chunk - 2) + b"\n"
    assert len(body) == size
    return body


@contextlib.contextmanager
def desktop_user(name):
    """Make `name` the desktop user Decky reports (DECKY_USER) for the duration."""
    saved = os.environ.get("DECKY_USER")
    os.environ["DECKY_USER"] = name
    try:
        with contextlib.ExitStack() as stack:
            try:
                stack.enter_context(env.patched("_DESKTOP_USER", name))  # the plugin keeps a copy from start-up
            except AttributeError:
                pass
            yield
    finally:
        if saved is None:
            os.environ.pop("DECKY_USER", None)
        else:
            os.environ["DECKY_USER"] = saved


class ImportTest(unittest.TestCase):
    def setUp(self):
        env.reset_state()
        self.plugin = env.make_plugin()
        self.src = env.RUNTIME_DIR.parent / "import-src"
        shutil.rmtree(self.src, ignore_errors=True)
        self.src.mkdir(parents=True)
        self.addCleanup(self._remove_src)
        mask = os.umask(0o022)
        self.addCleanup(os.umask, mask)

    def _remove_src(self):
        for dirpath, dirnames, _files in os.walk(self.src):
            for name in dirnames:
                with contextlib.suppress(OSError):
                    os.chmod(Path(dirpath) / name, 0o700)
        shutil.rmtree(self.src, ignore_errors=True)

    def write(self, name, data, mode=0o644):
        path = self.src / name
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        os.chmod(path, mode)
        return path

    def do_import(self, path, unblock=None):
        arg = path if isinstance(path, str) else str(path)
        finished, res, error = call_with_timeout(
            lambda: env.run(self.plugin.import_config_from_path(arg)), 5, unblock)
        self.assertTrue(finished, f"import_config_from_path({arg!r}) blocked")
        self.assertIsNone(error, f"import_config_from_path({arg!r}) raised {error!r}")
        self.assertIsInstance(res, dict)
        return res

    def saved(self):
        return sorted(os.listdir(core.CONFIGS_DIR))

    def assert_refused(self, res, before=()):
        self.assertIs(res.get("ok"), False, res)
        self.assertEqual(self.saved(), sorted(before), "something was saved")


class ImportsLikeAddConfig(ImportTest):
    def test_saved_under_its_base_name_with_the_replaced_flag(self):
        """SPEC-6.9: saved under its base name, then as add_config (SPEC-6.1): replaced False first, True on re-import."""
        first = self.do_import(self.write("office.conf", WG_CONF))
        self.assertIs(first.get("ok"), True, first)
        self.assertEqual(first.get("name"), "office.conf")
        self.assertIs(first.get("replaced"), False, first)
        second = self.do_import(self.write("office.conf", AWG_CONF))
        self.assertIs(second.get("ok"), True, second)
        self.assertEqual(second.get("name"), "office.conf")
        self.assertIs(second.get("replaced"), True, second)
        path = core.CONFIGS_DIR / "office.conf"
        self.assertEqual(config_keys(path.read_text()), config_keys(AWG_CONF))
        self.assertEqual(oct(stat.S_IMODE(os.lstat(path).st_mode)), oct(0o600))

    def test_text_that_is_not_a_profile_is_refused(self):
        """SPEC-6.9 with SPEC-6.1: a readable text file without [Interface]/[Peer] -> ok False (Russian error), nothing saved."""
        res = self.do_import(self.write("notes.conf", "просто заметка, не профиль\n"))
        self.assert_refused(res)
        self.assertRegex(str(res.get("error")), CYRILLIC)

    def test_windows_export_is_saved_with_lf_and_without_bom(self):
        """SPEC-6.9 with SPEC-6.11: a file with a UTF-8 BOM and CRLF line ends is saved with LF and without the BOM."""
        reference = env.run(self.plugin.add_config("reference.conf", WG_CONF))
        self.assertIs(reference.get("ok"), True, reference)
        expected = (core.CONFIGS_DIR / reference["name"]).read_bytes()
        res = self.do_import(self.write("windows.conf", BOM + WG_CONF.replace("\n", "\r\n").encode("utf-8")))
        self.assertIs(res.get("ok"), True, res)
        data = (core.CONFIGS_DIR / res["name"]).read_bytes()
        self.assertNotIn(b"\r", data)
        self.assertFalse(data.startswith(BOM), "the BOM was saved")
        self.assertEqual(data, expected)


class OnlyRegularFiles(ImportTest):
    def test_directory_device_socket_are_refused(self):
        """SPEC-6.9: a directory, a device (/dev/null, also through a symlink) or a socket -> ok False, nothing saved."""
        folder = self.src / "folder.conf"
        folder.mkdir()
        sock_path = self.src / "socket.conf"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(server.close)
        server.bind(str(sock_path))
        link = self.src / "null.conf"
        link.symlink_to("/dev/null")
        for path in (folder, Path("/dev/null"), link, sock_path):
            with self.subTest(path=str(path)):
                self.assert_refused(self.do_import(path))

    def test_fifo_without_a_writer_does_not_block(self):
        """SPEC-6.9: a FIFO is refused and the call does not wait for a writer."""
        fifo = self.src / "pipe.conf"
        os.mkfifo(fifo)
        self.assert_refused(self.do_import(fifo, unblock=lambda: release_fifo_reader(fifo)))

    def test_fifo_that_delivers_a_profile_is_refused(self):
        """SPEC-6.9: only a regular file is read — not even a FIFO that has a valid profile waiting in it."""
        fifo = self.src / "pipe.conf"
        os.mkfifo(fifo)
        fd = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)  # a writer that keeps the FIFO open
        os.write(fd, WG_CONF.encode("utf-8"))
        holder = {"fd": fd}

        def close_writer():
            if holder["fd"] is not None:
                os.close(holder["fd"])
                holder["fd"] = None

        self.addCleanup(close_writer)
        self.assert_refused(self.do_import(fifo, unblock=close_writer))


class SizeLimit(ImportTest):
    def test_256_kib_is_the_limit(self):
        """SPEC-6.9: at most 256 KiB: a profile of exactly 262144 bytes is imported, one byte more is refused."""
        at_limit = self.do_import(self.write("limit.conf", padded_profile(LIMIT)))
        self.assertIs(at_limit.get("ok"), True, at_limit)
        before = self.saved()
        self.assert_refused(self.do_import(self.write("over.conf", padded_profile(LIMIT + 1))), before)


class ReadPermission(ImportTest):
    def test_file_the_user_cannot_read_is_refused(self):
        """SPEC-6.9: no read permission for DECKY_USER (here the owner, so the owner bits decide) -> ok False."""
        if os.geteuid() == 0:
            self.skipTest("the tests run as root: DECKY_USER would be root")
        for mode in (0o000, 0o200, 0o044, 0o004, 0o060):
            with self.subTest(mode=oct(mode)):
                self.assert_refused(self.do_import(self.write(f"mode-{mode:03o}.conf", WG_CONF, mode)))


class DesktopUserPermission(ImportTest):
    """The permission check is made for DECKY_USER, not for the plugin's process (root in real life)."""

    def setUp(self):
        super().setUp()
        try:
            other = pwd.getpwnam("nobody")
        except KeyError:
            self.skipTest("there is no user nobody")
        if other.pw_uid == os.geteuid():
            self.skipTest("the tests run as nobody")
        if os.getegid() in os.getgrouplist("nobody", other.pw_gid):
            self.skipTest("nobody is in the test user's group")

    def test_file_only_its_owner_can_read_is_refused(self):
        """SPEC-6.9: a file the desktop user cannot read by its bits (0600/0640/0400 of another owner) -> ok False, nothing saved."""
        for mode in (0o600, 0o640, 0o400):
            with self.subTest(mode=oct(mode)):
                path = self.write(f"private-{mode:03o}.conf", WG_CONF, mode)
                with desktop_user("nobody"):
                    res = self.do_import(path)
                self.assert_refused(res)

    def test_file_readable_through_the_other_bits_is_imported(self):
        """SPEC-6.9: the other bits give the desktop user read permission -> the file is imported."""
        for mode in (0o604, 0o644):
            with self.subTest(mode=oct(mode)):
                path = self.write(f"shared-{mode:03o}.conf", WG_CONF, mode)
                with desktop_user("nobody"):
                    res = self.do_import(path)
                self.assertIs(res.get("ok"), True, res)
                self.assertEqual(res.get("name"), path.name)


class PathErrors(ImportTest):
    def test_missing_or_unusable_paths_give_ok_false(self):
        """SPEC-6.9: a missing or unreadable path -> {"ok": False, ...}, never an exception."""
        regular = self.write("regular.conf", WG_CONF)
        cases = {
            "empty string": "",
            "missing file": str(self.src / "ghost.conf"),
            "missing directory": str(self.src / "no-such-dir" / "ghost.conf"),
            "below a regular file": str(regular / "child.conf"),
            "name too long": str(self.src / ("x" * 300 + ".conf")),
            "embedded NUL byte": str(self.src / "nul\x00byte.conf"),
        }
        for label, path in cases.items():
            with self.subTest(path=label):
                self.assert_refused(self.do_import(path))


if __name__ == "__main__":
    unittest.main()
