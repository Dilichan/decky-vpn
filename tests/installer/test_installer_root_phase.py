"""SPEC-14.12: the installer's root phase (tests/SPEC.md §14).

The installer under test comes from $DECKYVPN_INSTALLER; without the variable
every test is skipped.

As SPEC-14.12 prescribes, the root phase is only ever started as

    unshare -r bash <script> --root-phase STAGE USER_HOME

EUID is 0 only inside that user namespace: `chown root:root` works there, but
the process has no privileges over anything outside it (files of the real root
included). In addition USER_HOME is a temporary fake home, PATH starts with a
fake systemctl (records the call, reports the service as active) and fake
sudo, passwd, pkexec, su, doas, run0, zenity and kdialog (record and fail),
the D-Bus addresses point nowhere, and nothing runs when the tests themselves
run as the real root. The real ~/homebrew and the real plugin_loader are never
touched.

Limitation of the method: `unshare -r` maps the invoking user to root, so every
file the test creates already looks root-owned inside the namespace — the
owner check cannot tell a `chown root:root` from its absence.
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import io
import json
import os
import pwd
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from dataclasses import dataclass
from glob import glob
from pathlib import Path

ENV_PATH = "DECKYVPN_INSTALLER"
TIMEOUT = 120
TOP = "decky-vpn"
FAILING_FAKES = ("sudo", "passwd", "pkexec", "su", "doas", "run0", "zenity", "kdialog")
UNITS = ("plugin_loader", "plugin_loader.service")
DEAD_BUS = "unix:path=/nonexistent/deckyvpn-installer-tests"
DROPPED_ENV = ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "SUDO_ASKPASS", "SSH_ASKPASS")
TMP_GLOBS = ("/tmp/deckyvpn-install-*.log", "/tmp/deckyvpn-stage.*")

# An installed older version: some files differ, some no longer exist in the new one.
OLD_VERSION = {
    "package.json": '{\n  "name": "decky-vpn",\n  "version": "0.9.0"\n}\n',
    "plugin.json": '{"name": "decky-vpn", "flags": ["root"], "api_version": 1}\n',
    "main.py": "# decky-vpn 0.9.0\n",
    "dist/index.js": "// decky-vpn 0.9.0\n",
    "dist/index.js.map": "{}\n",
    "old_helper.py": "# only in 0.9.0\n",
    "decky_vpn_core/legacy.py": "# only in 0.9.0\n",
    "bin/awg": "#!/bin/sh\necho 0.9.0\n",
    "bin/hysteria": "#!/bin/sh\necho 0.9.0\n",
    "assets/old/icon.svg": '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"/>\n',
}
OTHER_PLUGIN = {
    "plugin.json": '{"name": "Other Plugin", "flags": [], "api_version": 1}\n',
    "main.py": "class Plugin:\n    pass\n",
}
# Relative to USER_HOME/homebrew — must survive the root phase unchanged.
USER_DATA = {
    "data/decky-vpn/configs/home.conf": (
        "[Interface]\nPrivateKey = <test, not a key>\nAddress = 10.0.0.2/32\n\n"
        "[Peer]\nPublicKey = <test, not a key>\nEndpoint = 192.0.2.1:51820\nAllowedIPs = 0.0.0.0/0\n", 0o600),
    "data/decky-vpn/debug.log": ("previous run\n", 0o644),
    "settings/decky-vpn/settings.json": ('{"plugin_enabled": true, "active_config": "home.conf"}\n', 0o644),
    "settings/loader.json": ("{}\n", 0o644),
}

SCENARIOS = {
    # modes of the unpacked plugin scrambled the way an unusual umask would leave them
    "fresh": dict(old_version=False, scramble_modes=True, break_awg=False),
    "update": dict(old_version=True, scramble_modes=False, break_awg=False),
    "broken-awg": dict(old_version=True, scramble_modes=False, break_awg=True),
    "start-fails": dict(old_version=True, scramble_modes=False, break_awg=False, fail_start=True),
    "stop-fails": dict(old_version=True, scramble_modes=False, break_awg=False, fail_stop=True),
    "update-only": dict(old_version=True, scramble_modes=False, break_awg=False, update_only=True),
}

FAILING_FAKE = '''__SHEBANG__
# Test double: records its argv and fails, so nothing privileged can happen.
import json, os, sys
with open(__LOG__, "a", encoding="utf-8") as log:
    log.write(json.dumps({"argv": [os.path.basename(sys.argv[0])] + sys.argv[1:]}) + "\\n")
sys.exit(1)
'''

SYSTEMCTL_FAKE = '''__SHEBANG__
# Test double for systemctl: records the plugin tree as it stops and starts.
import hashlib, json, os, sys
args = sys.argv[1:]
record = {"argv": ["systemctl"] + args}
if "stop" in args or "start" in args:
    tree = {}
    for dirpath, dirnames, filenames in os.walk(__DEST__):
        for name in filenames:
            path = os.path.join(dirpath, name)
            with open(path, "rb") as f:
                tree[os.path.relpath(path, __DEST__)] = hashlib.sha256(f.read()).hexdigest()
    record["installed"] = tree
with open(__LOG__, "a", encoding="utf-8") as log:
    log.write(json.dumps(record) + "\\n")
if "stop" in args and __FAIL_STOP__:
    sys.exit(1)
if "start" in args and __FAIL_START__ and "old_helper.py" not in tree:
    sys.exit(1)
if "is-active" in args and not {"-q", "--quiet"} & set(args):
    print("active")
sys.exit(0)
'''


# ── the installer file ────────────────────────────────────────────────────────

def read_installer(path: Path) -> tuple[str, bytes]:
    lines = path.read_bytes().decode("utf-8").split("\n")
    script = "".join(line[3:] + "\n" for line in lines if line.startswith("#S "))
    payload = base64.b64decode("".join(line[3:] for line in lines if line.startswith("#P ")), validate=True)
    return script, payload


def payload_tree(payload: bytes) -> tuple[dict[str, bytes], set[str]]:
    """Regular files of decky-vpn/ in the payload (relative path → content) and its directories."""
    files, dirs = {}, set()
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
        for member in tar.getmembers():
            name = member.name
            while name.startswith("./"):
                name = name[2:]
            name = name.rstrip("/")
            if not name.startswith(TOP + "/"):
                continue
            rel = name[len(TOP) + 1:]
            if member.isreg():
                files[rel] = tar.extractfile(member).read()
            elif member.isdir():
                dirs.add(rel)
    for rel in files:
        parent = Path(rel).parent
        while str(parent) != ".":
            dirs.add(str(parent))
            parent = parent.parent
    return files, dirs


# ── sandbox ───────────────────────────────────────────────────────────────────

def installed_tree(root: Path) -> tuple[dict[str, bytes], set[str], list[str]]:
    """(files → content, directories, other entries) below root."""
    files, dirs, other = {}, set(), []
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = Path(dirpath, name)
            rel = str(path.relative_to(root))
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode):
                dirs.add(rel)
            elif stat.S_ISREG(mode):
                files[rel] = path.read_bytes()
            else:
                other.append(rel)
    return files, dirs, other


def snapshot(root: Path) -> dict[str, tuple]:
    state = {}
    if not root.exists():
        return state
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = Path(dirpath, name)
            st = path.lstat()
            rel = str(path.relative_to(root))
            if stat.S_ISDIR(st.st_mode):
                state[rel] = ("dir", stat.S_IMODE(st.st_mode))
            elif stat.S_ISREG(st.st_mode):
                state[rel] = ("file", stat.S_IMODE(st.st_mode), st.st_mtime_ns,
                              hashlib.sha256(path.read_bytes()).hexdigest())
            else:
                state[rel] = ("other", st.st_mode)
    return state


def write_tree(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        path.chmod(0o755 if rel.startswith("bin/") else 0o644)


def scramble_modes(top: Path) -> None:
    dir_modes, file_modes, bin_modes = (0o700, 0o775, 0o750), (0o600, 0o664, 0o755, 0o640), (0o700, 0o775, 0o750)
    for i, path in enumerate(sorted(top.rglob("*"))):
        if path.is_dir():
            path.chmod(dir_modes[i % len(dir_modes)])
        elif path.parent.name == "bin":
            path.chmod(bin_modes[i % len(bin_modes)])
        else:
            path.chmod(file_modes[i % len(file_modes)])
    top.chmod(0o700)


_UNSHARE: str | None | bool = False
_WORK: Path | None = None
_RUNS: dict[tuple, "RootRun"] = {}


def unshare_root() -> str | None:
    """Path of unshare if `unshare -r` gives EUID 0 in a new user namespace here."""
    global _UNSHARE
    if _UNSHARE is False:
        _UNSHARE = None
        tool = shutil.which("unshare")
        if tool and os.geteuid() != 0:
            try:
                probe = subprocess.run([tool, "-r", "id", "-u"], capture_output=True, text=True, timeout=10)
                if probe.returncode == 0 and probe.stdout.strip() == "0":
                    _UNSHARE = tool
            except (OSError, subprocess.SubprocessError):
                pass
    return _UNSHARE


def work_dir() -> Path:
    global _WORK
    if _WORK is None:
        _WORK = Path(tempfile.mkdtemp(prefix="dvpn-rootphase-"))
    return _WORK


def tearDownModule():
    global _WORK
    _RUNS.clear()
    if _WORK is not None:
        for dirpath, dirnames, _ in os.walk(_WORK):
            for name in dirnames:
                try:
                    os.chmod(os.path.join(dirpath, name), 0o755)
                except OSError:
                    pass
        shutil.rmtree(_WORK, ignore_errors=True)
        _WORK = None


def make_fakes(fakebin: Path, calls: Path, dest: Path, *, fail_start=False, fail_stop=False) -> None:
    exe = sys.executable
    shebang = f"#!{exe}" if exe and os.path.isabs(exe) and " " not in exe else "#!/usr/bin/env python3"
    fakebin.mkdir(parents=True)
    for tool in FAILING_FAKES + ("systemctl",):
        template = SYSTEMCTL_FAKE if tool == "systemctl" else FAILING_FAKE
        body = (template.replace("__SHEBANG__", shebang)
                .replace("__LOG__", repr(str(calls)))
                .replace("__DEST__", repr(str(dest)))
                .replace("__FAIL_START__", repr(fail_start))
                .replace("__FAIL_STOP__", repr(fail_stop)))
        path = fakebin / tool
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)


def check_sandbox(cmd: list[str], env: dict[str, str], fakebin: Path, user_home: Path, base: Path) -> None:
    """Refuse to start the root phase anywhere but in the namespace, with the fakes, on a fake home."""
    if os.geteuid() == 0:
        raise AssertionError("refusing to run the root phase as the real root")
    if cmd[:2] != [unshare_root(), "-r"]:
        raise AssertionError(f"the root phase must run inside `unshare -r`: {cmd}")
    for tool in FAILING_FAKES + ("systemctl",):
        found = shutil.which(tool, path=env["PATH"])
        if found != str(fakebin / tool):
            raise AssertionError(f"{tool} resolves to {found}, not to the fake")
    real_home = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
    home = user_home.resolve()
    if home == real_home or not home.is_relative_to(base.resolve()):
        raise AssertionError(f"USER_HOME={home} is not a fake home")


def run_process(cmd: list[str], env: dict[str, str], cwd: Path):
    before = {p for pattern in TMP_GLOBS for p in glob(pattern)}
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env, cwd=cwd, start_new_session=True)
    timed_out = False
    try:
        try:
            out, err = proc.communicate(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                out, err = proc.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                out, err = b"", b""
    finally:
        for path in sorted({p for pattern in TMP_GLOBS for p in glob(pattern)} - before):
            try:
                if os.lstat(path).st_uid == os.getuid():
                    if os.path.isdir(path) and not os.path.islink(path):
                        shutil.rmtree(path, ignore_errors=True)
                    else:
                        os.unlink(path)
            except OSError:
                pass
    return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), timed_out


@dataclass
class RootRun:
    rc: int | None
    out: str
    err: str
    timed_out: bool
    calls: list[dict]
    dest: Path
    expected_files: dict[str, bytes]
    expected_dirs: set[str]
    plugins_before: list[str]
    plugins_after: list[str]
    user_data_before: dict
    user_data_after: dict
    other_plugin_before: dict
    other_plugin_after: dict

    def report(self) -> str:
        return (f"exit code {self.rc}{' (killed after the timeout)' if self.timed_out else ''}\n"
                f"--- stdout ---\n{self.out}\n--- stderr ---\n{self.err}\n--- fake commands called ---\n"
                + ("\n".join(repr(c["argv"]) for c in self.calls) or "(none)"))

    def loader_calls(self) -> list[dict]:
        return [call for call in self.calls
                if call["argv"][0] == "systemctl" and any(unit in call["argv"] for unit in UNITS)]


def root_phase(installer: Path, name: str) -> RootRun:
    """Runs the root phase once per scenario (cached for the module)."""
    key = (str(installer), name)
    if key in _RUNS:
        return _RUNS[key]
    config = SCENARIOS[name]
    script_text, payload = read_installer(installer)
    expected_files, expected_dirs = payload_tree(payload)

    base = Path(tempfile.mkdtemp(prefix=f"{name}-", dir=work_dir()))
    script = base / "installer.sh"
    script.write_text(script_text, encoding="utf-8")

    # STAGE as the user phase leaves it: the unpacked plugin in STAGE/decky-vpn.
    stage = base / "stage"
    stage.mkdir()
    (stage / "payload.tar.gz").write_bytes(payload)
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as tar:
        tar.extractall(stage, filter="data")
    if config["break_awg"]:
        awg = stage / TOP / "bin" / "awg"
        awg.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 57)   # a truncated ELF: cannot be executed
        awg.chmod(0o755)
        expected_files = dict(expected_files, **{"bin/awg": awg.read_bytes()})
    if config["scramble_modes"]:
        scramble_modes(stage / TOP)

    user_home = base / "home"
    brew = user_home / "homebrew"
    plugins = brew / "plugins"
    for sub in ("plugins", "services", "logs"):
        (brew / sub).mkdir(parents=True)
    plugin_loader = brew / "services" / "PluginLoader"
    plugin_loader.write_bytes(b"#!/bin/sh\nexit 0\n")
    plugin_loader.chmod(0o755)
    for rel, (content, mode) in USER_DATA.items():
        path = brew / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        path.chmod(mode)
    write_tree(plugins / "OtherPlugin", OTHER_PLUGIN)
    dest = plugins / TOP
    if config["old_version"]:
        write_tree(dest, OLD_VERSION)

    root_home = base / "root-home"
    root_home.mkdir()
    fakebin, calls = base / "fakebin", base / "calls.jsonl"
    make_fakes(fakebin, calls, dest, fail_start=config.get("fail_start", False),
               fail_stop=config.get("fail_stop", False))
    env = {k: v for k, v in os.environ.items() if k not in DROPPED_ENV}
    env.update(HOME=str(root_home), USER="root", LOGNAME="root", SUDO_USER=getpass.getuser(),
               PATH=f"{fakebin}{os.pathsep}{os.environ.get('PATH') or '/usr/local/bin:/usr/bin:/bin'}",
               DBUS_SYSTEM_BUS_ADDRESS=DEAD_BUS, DBUS_SESSION_BUS_ADDRESS=DEAD_BUS)
    cmd = [unshare_root(), "-r", shutil.which("bash") or "/bin/bash", str(script),
           "--root-phase", str(stage), str(user_home)]
    if config.get("update_only"):
        cmd.append("--update-only")
    check_sandbox(cmd, env, fakebin, user_home, base)

    plugins_before = sorted(os.listdir(plugins))
    user_data_before = {sub: snapshot(brew / sub) for sub in ("data", "settings")}
    other_before = snapshot(plugins / "OtherPlugin")
    rc, out, err, timed_out = run_process(cmd, env, root_home)
    recorded = []
    if calls.exists():
        recorded = [json.loads(line) for line in calls.read_text(encoding="utf-8").splitlines() if line.strip()]
    run = RootRun(
        rc=rc, out=out, err=err, timed_out=timed_out, calls=recorded, dest=dest,
        expected_files=expected_files, expected_dirs=expected_dirs,
        plugins_before=plugins_before, plugins_after=sorted(os.listdir(plugins)),
        user_data_before=user_data_before,
        user_data_after={sub: snapshot(brew / sub) for sub in ("data", "settings")},
        other_plugin_before=other_before, other_plugin_after=snapshot(plugins / "OtherPlugin"),
    )
    _RUNS[key] = run
    return run


def owners_in_namespace(root: Path) -> dict[str, tuple[int, int]]:
    """uid/gid of everything below root (root itself as "."), as seen inside `unshare -r`."""
    result = subprocess.run([unshare_root(), "-r", "find", str(root), "-printf", r"%U %G %P\0"],
                            capture_output=True, timeout=TIMEOUT)
    if result.returncode != 0:
        raise AssertionError(f"find failed: {result.stderr.decode('utf-8', 'replace')}")
    owners = {}
    for record in result.stdout.split(b"\0"):
        if record:
            uid, gid, rel = record.split(b" ", 2)
            owners[rel.decode("utf-8", "replace") or "."] = (int(uid), int(gid))
    return owners


class RootPhaseTestCase(unittest.TestCase):
    SCENARIO = ""

    def setUp(self):
        value = os.environ.get(ENV_PATH)
        if not value:
            self.skipTest(f"{ENV_PATH} is not set: no built installer to run (SPEC §14)")
        if os.geteuid() == 0:
            self.skipTest("refusing to run the root phase as the real root")
        if not unshare_root():
            self.skipTest("`unshare -r` (unprivileged user namespaces) is not available")
        installer = Path(value)
        self.assertTrue(installer.is_file(), f"{ENV_PATH}={value} is not a file")
        self.r = root_phase(installer, self.SCENARIO)
        self.assertFalse(self.r.timed_out, f"the root phase did not finish within {TIMEOUT} s\n{self.r.report()}")


class FreshInstallTest(RootPhaseTestCase):
    """No decky-vpn installed yet; the unpacked plugin has scrambled modes."""
    SCENARIO = "fresh"

    def test_succeeds(self):
        """SPEC-14.12: with a good plugin in STAGE the root phase succeeds (exit code 0)."""
        self.assertEqual(self.r.rc, 0, self.r.report())

    def test_installs_exactly_the_plugin_from_stage(self):
        """SPEC-14.12: USER_HOME/homebrew/plugins/decky-vpn holds exactly the plugin
        from STAGE/decky-vpn, byte for byte."""
        self.assertTrue(self.r.dest.is_dir(), f"{self.r.dest} was not created\n{self.r.report()}")
        files, dirs, other = installed_tree(self.r.dest)
        self.assertEqual(sorted(set(self.r.expected_files) - set(files)), [], "missing files")
        self.assertEqual(sorted(set(files) - set(self.r.expected_files)), [], "extra files")
        self.assertEqual(sorted(dirs ^ self.r.expected_dirs), [], "directories differ")
        self.assertEqual(other, [], "entries that are not files or directories")
        for rel, content in sorted(self.r.expected_files.items()):
            with self.subTest(file=rel):
                self.assertTrue(files.get(rel) == content, f"{rel} differs from STAGE/decky-vpn/{rel}")

    def test_owner_is_root(self):
        """SPEC-14.12: owner root:root (as seen inside the namespace)."""
        self.assertTrue(self.r.dest.is_dir(), self.r.report())
        wrong = {rel: ids for rel, ids in owners_in_namespace(self.r.dest).items() if ids != (0, 0)}
        self.assertEqual(wrong, {})

    def test_modes(self):
        """SPEC-14.12: directories 755, files 644, bin/* 755."""
        self.assertTrue(self.r.dest.is_dir(), self.r.report())
        wrong = {}
        for path in [self.r.dest, *self.r.dest.rglob("*")]:
            rel = str(path.relative_to(self.r.dest))
            mode = stat.S_IMODE(path.lstat().st_mode)
            if path.is_dir():
                expected = 0o755
            else:
                expected = 0o755 if Path(rel).parent == Path("bin") else 0o644
            if mode != expected:
                wrong[rel] = f"{mode:o}, expected {expected:o}"
        self.assertEqual(wrong, {})

    def test_user_data_and_settings_untouched(self):
        """SPEC-14.12: USER_HOME/homebrew/data/decky-vpn and USER_HOME/homebrew/settings
        do not change."""
        for sub in ("data", "settings"):
            with self.subTest(sub):
                self.assertEqual(self.r.user_data_after[sub], self.r.user_data_before[sub])

    def test_loader_stops_before_swap_and_starts_with_the_new_files(self):
        expected = {rel: hashlib.sha256(data).hexdigest() for rel, data in self.r.expected_files.items()}
        stop, start, probe = self.r.loader_calls()
        self.assertEqual([call["argv"][1] for call in (stop, start, probe)], ["stop", "start", "is-active"])
        before = self.r.dest.name in self.r.plugins_before
        self.assertEqual(stop["installed"], old_hashes() if before else {})
        self.assertEqual(start["installed"], expected)


class UpdateTest(FreshInstallTest):
    """An older decky-vpn installed, with files the new version no longer has."""
    SCENARIO = "update"

    def test_nothing_of_the_old_version_remains(self):
        """SPEC-14.12: the old version is replaced completely — none of its extra files
        or directories remain, and no leftover copy of it sits next to the plugin."""
        files, dirs, _ = installed_tree(self.r.dest)
        leftovers = sorted((set(files) - set(self.r.expected_files)) | (dirs - self.r.expected_dirs))
        self.assertEqual(leftovers, [], "files of the old version remain")
        self.assertEqual(self.r.plugins_after, self.r.plugins_before,
                         "entries in homebrew/plugins changed (e.g. a leftover copy of the old version)")

    def test_other_plugins_untouched(self):
        """SPEC-14.12: the plugin is installed into plugins/decky-vpn — other plugins stay as they are."""
        self.assertEqual(self.r.other_plugin_after, self.r.other_plugin_before)


class InPluginUpdateTest(UpdateTest):
    SCENARIO = "update-only"


def old_hashes():
    return {rel: hashlib.sha256(text.encode()).hexdigest() for rel, text in OLD_VERSION.items()}


class StartFailureTest(RootPhaseTestCase):
    SCENARIO = "start-fails"

    def test_restores_old_files_and_starts_loader_again(self):
        self.assertNotEqual(self.r.rc, 0, self.r.report())
        calls = self.r.loader_calls()
        self.assertEqual([call["argv"][1] for call in calls], ["stop", "start", "stop", "start"])
        self.assertEqual(calls[-1]["installed"], old_hashes())
        files, _, _ = installed_tree(self.r.dest)
        self.assertEqual(files, {rel: text.encode() for rel, text in OLD_VERSION.items()})
        self.assertEqual(self.r.plugins_after, self.r.plugins_before)
        self.assertEqual(self.r.user_data_after, self.r.user_data_before)


class StopFailureTest(RootPhaseTestCase):
    SCENARIO = "stop-fails"

    def test_leaves_previous_version_in_place_if_loader_cannot_stop(self):
        self.assertNotEqual(self.r.rc, 0, self.r.report())
        self.assertEqual([call["argv"][1] for call in self.r.loader_calls()], ["stop"])
        files, _, _ = installed_tree(self.r.dest)
        self.assertEqual(files, {rel: text.encode() for rel, text in OLD_VERSION.items()})
        self.assertEqual(self.r.plugins_after, self.r.plugins_before)
        self.assertEqual(self.r.user_data_after, self.r.user_data_before)


class AwgNotRunnableTest(RootPhaseTestCase):
    """STAGE holds a bin/awg that cannot be executed on this system."""
    SCENARIO = "broken-awg"

    def test_exits_nonzero(self):
        """SPEC-14.12: if bin/awg does not run, the root phase exits with a code ≠ 0."""
        self.assertIsNotNone(self.r.rc)
        self.assertNotEqual(self.r.rc, 0, self.r.report())
        self.assertEqual(self.r.loader_calls(), [])
        files, _, _ = installed_tree(self.r.dest)
        self.assertEqual(files, {rel: text.encode() for rel, text in OLD_VERSION.items()})
        self.assertEqual(self.r.user_data_after, self.r.user_data_before)


if __name__ == "__main__":
    unittest.main()
