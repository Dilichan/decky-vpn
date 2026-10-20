"""SPEC-14.7 … SPEC-14.11: running the installer's user phase (tests/SPEC.md §14).

The installer under test comes from $DECKYVPN_INSTALLER (version in
$DECKYVPN_INSTALLER_VERSION); without the variable every test is skipped.

The machine running these tests is a real Steam Deck whose sudo credential
cache may be warm, so a stray `sudo` could install into the system and restart
Decky. Every run is therefore sandboxed:

* the embedded "#S " script is extracted and run as
  `bash <script> <copy of the .desktop>` — never with --root-phase;
* HOME is a temporary fake home;
* DISPLAY and WAYLAND_DISPLAY are removed (terminal mode, SPEC-14.11) and the
  D-Bus addresses point nowhere;
* PATH starts with fake sudo, passwd, pkexec, su, doas, run0, systemctl,
  zenity and kdialog, which only record their argv and exit 1 — checked before
  every run, whatever the answer fed to the installer;
* when available, the run is also wrapped in an unprivileged user namespace
  (`unshare --user --map-current-user`): same uid, but set-uid programs lose
  their power there, so even a sudo called by absolute path gets no root;
* nothing runs as the real root; answers come from stdin; every run has a
  timeout; the /tmp/deckyvpn-install-*.log files (and any other /tmp/deckyvpn-*
  installer leftovers) created by a run are removed.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
from dataclasses import dataclass
from glob import glob
from pathlib import Path

ENV_PATH = "DECKYVPN_INSTALLER"
ENV_VERSION = "DECKYVPN_INSTALLER_VERSION"
ROOT = Path(__file__).resolve().parents[2]
RUN_TIMEOUT = 120

FAKE_TOOLS = ("sudo", "passwd", "pkexec", "su", "doas", "run0", "systemctl", "zenity", "kdialog")
PRIVILEGED = ("sudo", "passwd", "pkexec", "su", "doas", "run0")
DIALOGS = ("zenity", "kdialog")
DEAD_BUS = "unix:path=/nonexistent/deckyvpn-installer-tests"
DROPPED_ENV = ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "SUDO_ASKPASS", "SSH_ASKPASS")
# What the installer and its .desktop bootstrap create in /tmp.
TMP_GLOBS = ("/tmp/deckyvpn-install-*.log", "/tmp/deckyvpn-stage.*", "/tmp/deckyvpn-installer.*")

# Wording-agnostic markers of the messages the spec asks for.
NEWER_WARNING = re.compile(r"(?i)\bновее\b|\bболее\s+нов|\bnewer\b")
CHECKSUM_MESSAGE = re.compile(r"(?i)контрольн\w*\s+сумм|checksum|sha-?256|\bх[еэ]ш|\bhash")
PASSWORD_PROMPT = re.compile(r"(?i)парол|password")
PRODUCT_NAME = re.compile(r"(?i)decky[\s_-]*vpn")   # "Decky VPN", "DeckyVPN-1.1.0.desktop"


def project_version() -> str:
    return json.loads((ROOT / "package.json").read_text(encoding="utf-8"))["version"]


def version_re(version: str) -> str:
    """The version as a whole token (1.1.0 must not match inside 11.1.0 or 1.1.0.1)."""
    return rf"(?<![0-9.]){re.escape(version)}(?!\.?[0-9])"


def version_cases(version: str) -> tuple[list[str], list[str]]:
    """Installed versions older / newer than `version` (SPEC-14.9: the comparison is
    semantic). Multi-digit components trip plain-string, float or digits-only
    comparisons; when `version` allows it, a pair whose string order is the
    opposite of the semantic one (1.9.0 vs 1.10.0) is added as well."""
    a, b, c = (int(x) for x in version.split("."))
    older: list[str] = []
    newer: list[str] = []

    def add(bucket: list[str], parts) -> None:
        text = ".".join(map(str, parts))
        if text != version and text not in older and text not in newer:
            bucket.append(text)

    if c > 0:
        add(older, (a, b, c - 1))
    if b > 0:
        add(older, (a, b - 1, c + 10))
    if a > 0:
        add(older, (a - 1, b + 10, c + 10))
    add(newer, (a, b, c + 10))
    add(newer, (a, b + 9, 0))
    add(newer, (a + 1, 0, 0))
    parts = [a, b, c]
    for i, n in enumerate(parts):
        rest = [0] * (2 - i)
        if n >= 10:
            add(older, parts[:i] + [9] + rest)
        if str(n)[0] >= "2":
            add(newer, parts[:i] + [10 ** len(str(n))] + rest)
    return older, newer


def installed_package_json(version: str) -> str:
    """package.json of an installed decky-vpn of the given version."""
    return json.dumps({
        "name": "decky-vpn",
        "version": version,
        "description": "WireGuard / AmneziaVPN manager for Steam Deck (Decky Loader plugin)",
        "type": "module",
        "scripts": {"build": "shx rm -rf dist && rollup -c", "watch": "rollup -c -w"},
        "dependencies": {"@decky/api": "^1.0.2", "@decky/ui": "^4.6.3"},
    }, indent=2) + "\n"


# ── the .desktop file ─────────────────────────────────────────────────────────

def embedded_script(text: str) -> str:
    return "".join(line[3:] + "\n" for line in text.split("\n") if line.startswith("#S "))


def desktop_entry(text: str) -> dict[str, str]:
    group, entry = None, {}
    for line in text.split("\n"):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            group = stripped[1:-1]
            continue
        if group == "Desktop Entry" and "=" in line:
            key, value = line.split("=", 1)
            entry.setdefault(key.strip(), value.strip())
    return entry


_STRING_ESCAPES = {"s": " ", "n": "\n", "t": "\t", "r": "\r", "\\": "\\"}


def split_exec(value: str) -> list[tuple[str, bool]]:
    """Exec value → [(argument, quoted)] per the Desktop Entry Specification:
    the string escapes first, then the Exec quoting rules."""
    out, i = [], 0
    while i < len(value):
        if value[i] == "\\" and i + 1 < len(value) and value[i + 1] in _STRING_ESCAPES:
            out.append(_STRING_ESCAPES[value[i + 1]])
            i += 2
        else:
            out.append(value[i])
            i += 1
    s = "".join(out)
    args, i, n = [], 0, len(s)
    while i < n:
        if s[i] == " ":
            i += 1
            continue
        if s[i] == '"':
            i += 1
            buf = []
            while True:
                if i >= n:
                    raise ValueError("unterminated quoted argument in Exec")
                if s[i] == "\\" and i + 1 < n and s[i + 1] in '"`$\\':
                    buf.append(s[i + 1])
                    i += 2
                elif s[i] == '"':
                    i += 1
                    break
                else:
                    buf.append(s[i])
                    i += 1
            args.append(("".join(buf), True))
        else:
            j = s.find(" ", i)
            j = n if j < 0 else j
            args.append((s[i:j], False))
            i = j
    return args


def exec_argv(text: str, desktop: Path) -> list[str]:
    """argv a desktop builds from Exec= on a double click (no files passed)."""
    entry = desktop_entry(text)
    codes = {"%": "%", "k": str(desktop), "c": entry.get("Name", "")}
    argv = []
    for arg, quoted in split_exec(entry["Exec"]):
        if quoted:
            argv.append(arg)
        elif arg in ("%f", "%F", "%u", "%U"):
            continue
        elif arg == "%i":
            argv += ["--icon", entry["Icon"]] if entry.get("Icon") else []
        else:
            argv.append(re.sub(r"%(.)", lambda m: codes.get(m.group(1), ""), arg))
    return argv


def corrupt_payload(text: str, how: str) -> str:
    """The same installer with a damaged payload that still decodes as base64."""
    lines = text.split("\n")
    payload = [i for i, line in enumerate(lines) if line.startswith("#P ")]
    if len(payload) < 3:
        raise AssertionError('the installer has too few "#P " lines to corrupt')
    i = payload[len(payload) // 2]
    if how == "changed-byte":
        line = lines[i]
        pos = 3 + (len(line) - 3) // 2
        lines[i] = line[:pos] + ("A" if line[pos] != "A" else "B") + line[pos + 1:]
    elif how == "missing-line":
        del lines[i]
    else:
        raise ValueError(how)
    return "\n".join(lines)


# ── sandbox ───────────────────────────────────────────────────────────────────

@dataclass
class Run:
    rc: int | None
    out: str
    err: str
    timed_out: bool
    calls: list[list[str]]
    home_before: dict
    home_after: dict

    @property
    def text(self) -> str:
        return self.out + self.err

    def called(self, *tools: str) -> list[list[str]]:
        return [call for call in self.calls if call and call[0] in tools]

    def report(self) -> str:
        return (f"exit code {self.rc}{' (killed after the timeout)' if self.timed_out else ''}\n"
                f"--- stdout ---\n{self.out}\n--- stderr ---\n{self.err}\n"
                "--- fake commands called ---\n" + ("\n".join(map(repr, self.calls)) or "(none)"))


_WORK: Path | None = None
_RUNS: dict[tuple, Run] = {}
_USERNS: list[str] | None = None


def work_dir() -> Path:
    global _WORK
    if _WORK is None:
        _WORK = Path(tempfile.mkdtemp(prefix="dvpn-itest-"))
    return _WORK


def tearDownModule():
    global _WORK
    _RUNS.clear()
    if _WORK is not None:
        shutil.rmtree(_WORK, ignore_errors=True)
        _WORK = None


def userns_prefix() -> list[str]:
    """`unshare --user --map-current-user` if it works here (same uid inside), else []."""
    global _USERNS
    if _USERNS is None:
        _USERNS = []
        tool = shutil.which("unshare")
        if tool:
            cmd = [tool, "--user", "--map-current-user"]
            try:
                probe = subprocess.run(cmd + ["id", "-u"], capture_output=True, text=True, timeout=10)
                if probe.returncode == 0 and probe.stdout.strip() == str(os.getuid()):
                    _USERNS = cmd
            except (OSError, subprocess.SubprocessError):
                pass
    return _USERNS


def make_fakes(fakebin: Path, calls: Path) -> None:
    exe = sys.executable
    shebang = f"#!{exe}" if exe and os.path.isabs(exe) and " " not in exe else "#!/usr/bin/env python3"
    body = (f"{shebang}\n"
            "# Test double: records its argv and fails, so nothing privileged can happen.\n"
            "import json, os, sys\n"
            f"with open({str(calls)!r}, 'a', encoding='utf-8') as log:\n"
            "    log.write(json.dumps([os.path.basename(sys.argv[0])] + sys.argv[1:]) + '\\n')\n"
            "sys.exit(1)\n")
    fakebin.mkdir(parents=True)
    for tool in FAKE_TOOLS:
        path = fakebin / tool
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)


def sandbox_env(home: Path, fakebin: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in DROPPED_ENV}
    env["HOME"] = str(home)
    env["PATH"] = f"{fakebin}{os.pathsep}{os.environ.get('PATH') or '/usr/local/bin:/usr/bin:/bin'}"
    env["DBUS_SYSTEM_BUS_ADDRESS"] = DEAD_BUS
    env["DBUS_SESSION_BUS_ADDRESS"] = DEAD_BUS
    env.setdefault("USER", getpass.getuser())
    return env


def check_sandbox(argv: list[str], env: dict[str, str], fakebin: Path) -> None:
    """Refuse to start anything unless the fakes shadow every privileged command."""
    if os.geteuid() == 0:
        raise AssertionError("refusing to run the installer as the real root")
    if "--root-phase" in argv:
        raise AssertionError("the user-phase tests never run --root-phase")
    for tool in FAKE_TOOLS:
        found = shutil.which(tool, path=env["PATH"])
        if found != str(fakebin / tool):
            raise AssertionError(f"{tool} resolves to {found}, not to the fake")
    if env.get("DISPLAY") or env.get("WAYLAND_DISPLAY"):
        raise AssertionError("a display is visible to the installer")
    home = Path(env["HOME"]).resolve()
    if home == Path(pwd.getpwuid(os.getuid()).pw_dir).resolve() or not home.is_relative_to(work_dir().resolve()):
        raise AssertionError(f"HOME={home} is not a fake home")


def make_home(home: Path, *, homebrew: bool, loader: bool, installed: str | None) -> Path:
    (home / "Downloads").mkdir(parents=True)
    (home / ".bashrc").write_text("# fake home of the installer tests\n", encoding="utf-8")
    brew = home / "homebrew"
    if homebrew or loader:
        for sub in ("plugins", "settings", "data", "logs", "services"):
            (brew / sub).mkdir(parents=True, exist_ok=True)
    if loader:
        plugin_loader = brew / "services" / "PluginLoader"
        plugin_loader.write_bytes(b"#!/bin/sh\nexit 0\n")
        plugin_loader.chmod(0o755)
    if installed is not None:
        plugin = brew / "plugins" / "decky-vpn"
        plugin.mkdir(parents=True)
        (plugin / "package.json").write_text(installed_package_json(installed), encoding="utf-8")
        (plugin / "plugin.json").write_text(
            '{"name": "decky-vpn", "flags": ["root"], "api_version": 1}\n', encoding="utf-8")
    return home


def snapshot(root: Path) -> dict[str, tuple]:
    state = {}
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames + filenames:
            path = Path(dirpath, name)
            st = path.lstat()
            rel = str(path.relative_to(root))
            if stat.S_ISLNK(st.st_mode):
                state[rel] = ("link", os.readlink(path))
            elif stat.S_ISDIR(st.st_mode):
                state[rel] = ("dir", stat.S_IMODE(st.st_mode))
            else:
                state[rel] = ("file", stat.S_IMODE(st.st_mode), st.st_size,
                              hashlib.sha256(path.read_bytes()).hexdigest())
    return state


def tmp_entries() -> set[str]:
    return {p for pattern in TMP_GLOBS for p in glob(pattern)}


def remove_new_tmp_entries(before: set[str]) -> None:
    for path in sorted(tmp_entries() - before):
        try:
            if os.lstat(path).st_uid != os.getuid():
                continue
            if os.path.isdir(path) and not os.path.islink(path):
                shutil.rmtree(path, ignore_errors=True)
            else:
                os.unlink(path)
        except OSError:
            pass


def run_process(cmd: list[str], env: dict[str, str], cwd: Path, answers: str):
    before = tmp_entries()
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env, cwd=cwd, start_new_session=True)
    timed_out = False
    try:
        try:
            out, err = proc.communicate(answers.encode("utf-8"), timeout=RUN_TIMEOUT)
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
        remove_new_tmp_entries(before)
    return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace"), timed_out


def read_calls(path: Path) -> list[list[str]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def scenario(installer: Path, *, homebrew: bool = True, loader: bool = True,
             installed: str | None = None, answers: str = "n\n",
             payload: str = "intact", via_exec: bool = False) -> Run:
    """Runs the user phase once per distinct setup (cached for the module)."""
    key = (str(installer), homebrew, loader, installed, answers, payload, via_exec)
    if key in _RUNS:
        return _RUNS[key]

    base = Path(tempfile.mkdtemp(prefix="case-", dir=work_dir()))
    home = make_home(base / "home", homebrew=homebrew, loader=loader, installed=installed)
    original = installer.read_bytes()
    text = original.decode("utf-8")
    media = base / "media"            # outside ~/Downloads: only the given path leads to it
    media.mkdir()
    desktop = media / installer.name
    if payload == "intact":
        desktop.write_bytes(original)
    else:
        text = corrupt_payload(text, payload)
        desktop.write_text(text, encoding="utf-8")
    desktop.chmod(0o755)

    fakebin, calls = base / "fakebin", base / "calls.jsonl"
    make_fakes(fakebin, calls)
    env = sandbox_env(home, fakebin)
    if via_exec:
        argv = exec_argv(text, desktop)
    else:
        script = base / "installer.sh"
        script.write_text(embedded_script(text), encoding="utf-8")
        argv = [shutil.which("bash") or "/bin/bash", str(script), str(desktop)]
    check_sandbox(argv, env, fakebin)

    home_before = snapshot(home)
    rc, out, err, timed_out = run_process(userns_prefix() + argv, env, home, answers)
    run = Run(rc, out, err, timed_out, read_calls(calls), home_before, snapshot(home))
    _RUNS[key] = run
    return run


class UserPhaseTestCase(unittest.TestCase):
    def setUp(self):
        value = os.environ.get(ENV_PATH)
        if not value:
            self.skipTest(f"{ENV_PATH} is not set: no built installer to run (SPEC §14)")
        if os.geteuid() == 0:
            self.skipTest("refusing to run the installer as the real root")
        self.installer = Path(value)
        self.assertTrue(self.installer.is_file(), f"{ENV_PATH}={value} is not a file")
        self.version = os.environ.get(ENV_VERSION) or project_version()
        self.assertRegex(self.version, r"^\d+\.\d+\.\d+$")

    def run_case(self, **kwargs) -> Run:
        run = scenario(self.installer, **kwargs)
        self.assertFalse(run.timed_out, f"the installer did not finish within {RUN_TIMEOUT} s\n{run.report()}")
        return run

    def installed_states(self) -> list[str | None]:
        older, newer = version_cases(self.version)
        return [None, self.version, *older, *newer]

    def assertNotCalled(self, run: Run, tools, why: str) -> None:
        self.assertEqual(run.called(*tools), [], f"{why}\n{run.report()}")


# ── SPEC-14.7 ─────────────────────────────────────────────────────────────────

class DeckyLoaderMissingTest(UserPhaseTestCase):
    # Were it to go on anyway, a "yes" would take it to sudo — which the fakes record.
    ANSWERS = "y\n" * 3

    def check(self, run: Run) -> None:
        self.assertNotEqual(run.rc, 0, run.report())
        self.assertRegex(PRODUCT_NAME.sub("", run.text), r"(?i)decky",
                         "no message about Decky (beyond the product name)\n" + run.report())
        self.assertEqual(run.home_after, run.home_before, "the fake HOME changed\n" + run.report())
        self.assertNotCalled(run, PRIVILEGED + ("systemctl",), "privileged commands were called")

    def test_no_homebrew_at_all(self):
        """SPEC-14.7: no ~/homebrew at all → exit code ≠ 0, a message about Decky,
        nothing changed."""
        self.check(self.run_case(homebrew=False, loader=False, answers=self.ANSWERS))

    def test_homebrew_without_plugin_loader(self):
        """SPEC-14.7: ~/homebrew with an old decky-vpn but no services/PluginLoader →
        exit code ≠ 0, a message about Decky, nothing changed."""
        self.check(self.run_case(homebrew=True, loader=False, installed="1.0.0", answers=self.ANSWERS))


# ── SPEC-14.8 ─────────────────────────────────────────────────────────────────

class CorruptedPayloadTest(UserPhaseTestCase):
    # Were it to go on anyway, "yes" answers would take it to the password step.
    ANSWERS = "y\n" * 5

    def check(self, run: Run) -> None:
        self.assertNotEqual(run.rc, 0, run.report())
        self.assertRegex(run.text, CHECKSUM_MESSAGE, "no message about the checksum mismatch\n" + run.report())
        self.assertNotCalled(run, PRIVILEGED, "went on to sudo/passwd with a corrupted payload")
        self.assertNotRegex(run.text, PASSWORD_PROMPT, "asked for a password\n" + run.report())

    def test_changed_byte(self):
        """SPEC-14.8: one changed base64 character in the payload → exit code ≠ 0,
        a checksum-mismatch message, no password request."""
        self.check(self.run_case(payload="changed-byte", answers=self.ANSWERS))

    def test_missing_line(self):
        """SPEC-14.8: a payload line missing → exit code ≠ 0, a checksum-mismatch
        message, no password request."""
        self.check(self.run_case(payload="missing-line", answers=self.ANSWERS))


# ── SPEC-14.9 ─────────────────────────────────────────────────────────────────

class QuestionTest(UserPhaseTestCase):
    def test_not_installed_asks_to_install(self):
        """SPEC-14.9: no plugin installed → «Установить …»."""
        run = self.run_case(installed=None)
        self.assertIn("Установить", run.text, run.report())
        for word in ("Переустановить", "Обновить"):
            self.assertNotIn(word, run.text, run.report())
        self.assertNotRegex(run.text, NEWER_WARNING, run.report())

    def test_same_version_asks_to_reinstall(self):
        """SPEC-14.9: the same version installed → «Переустановить»."""
        run = self.run_case(installed=self.version)
        self.assertIn("Переустановить", run.text, run.report())
        self.assertNotIn("Обновить", run.text, run.report())
        self.assertNotRegex(run.text, NEWER_WARNING, run.report())

    def test_older_version_asks_to_update(self):
        """SPEC-14.9: an older version installed → «Обновить <old> → <new>»,
        older by semantic comparison."""
        older, _ = version_cases(self.version)
        self.assertTrue(older)
        for old in older:
            with self.subTest(installed=old):
                run = self.run_case(installed=old)
                self.assertRegex(run.text, rf"Обновить[^\n]*{version_re(old)}\s*→\s*{version_re(self.version)}",
                                 run.report())
                self.assertNotRegex(run.text, NEWER_WARNING, run.report())

    def test_newer_version_warns_about_replacing_it(self):
        """SPEC-14.9: a newer version installed → a warning that a newer version will
        be replaced, newer by semantic comparison (1.10.0 is newer than 1.9.0)."""
        _, newer = version_cases(self.version)
        for new in newer:
            with self.subTest(installed=new):
                run = self.run_case(installed=new)
                self.assertRegex(run.text, NEWER_WARNING, "no warning about a newer version\n" + run.report())
                self.assertNotIn("Обновить", run.text, run.report())


# ── SPEC-14.10 ────────────────────────────────────────────────────────────────

class ConsentTest(UserPhaseTestCase):
    def test_refusal_exits_0_without_sudo_or_passwd(self):
        """SPEC-14.10: answering "no" → exit code 0, and sudo / passwd were never
        called — whatever version is installed."""
        for installed in self.installed_states():
            with self.subTest(installed=installed):
                run = self.run_case(installed=installed, answers="n\n")
                self.assertNotCalled(run, PRIVILEGED, "sudo/passwd before the user confirmed")
                self.assertEqual(run.rc, 0, run.report())

    def test_no_answer_no_sudo_or_passwd(self):
        """SPEC-14.10: no answer at all (stdin closed) is no confirmation → no sudo / passwd."""
        run = self.run_case(installed=None, answers="")
        self.assertNotCalled(run, PRIVILEGED, "sudo/passwd without a confirmation")

    def test_control_confirmation_reaches_sudo(self):
        """SPEC-14.10, control for the tests above: after "yes" the installer does go
        on to sudo / passwd, and the fakes see it — so "not called" above is not an
        artefact of the sandbox."""
        run = self.run_case(installed=None, answers="y\n")
        self.assertTrue(run.called(*PRIVILEGED),
                        "no sudo/passwd/pkexec call recorded after confirming\n" + run.report())


# ── SPEC-14.11 ────────────────────────────────────────────────────────────────

class TerminalModeTest(UserPhaseTestCase):
    def test_question_is_printed_to_stdout(self):
        """SPEC-14.11: without DISPLAY / WAYLAND_DISPLAY the question goes to stdout."""
        run = self.run_case(installed=None, answers="n\n")
        self.assertIn("Установить", run.out, "the question is not on stdout\n" + run.report())

    def test_answer_is_read_from_stdin(self):
        """SPEC-14.11: the answer comes from stdin — "n" stops before sudo, "y" goes on."""
        no = self.run_case(installed=None, answers="n\n")
        yes = self.run_case(installed=None, answers="y\n")
        self.assertNotCalled(no, PRIVILEGED, 'went on after "n" on stdin')
        self.assertTrue(yes.called(*PRIVILEGED), 'did not go on after "y" on stdin\n' + yes.report())

    def test_no_dialogs_without_a_display(self):
        """SPEC-14.11: in terminal mode no zenity / kdialog dialog is opened."""
        runs = {f"installed={v}": self.run_case(installed=v, answers="n\n") for v in self.installed_states()}
        runs["answer y"] = self.run_case(installed=None, answers="y\n")
        for name, run in runs.items():
            with self.subTest(name):
                dialogs = [c for c in run.called(*DIALOGS) if c[1:] not in (["--version"], ["--help"])]
                self.assertEqual(dialogs, [], run.report())


# ── SPEC-14.2 + 14.11: the Exec line, end to end ──────────────────────────────

class ExecLineTest(UserPhaseTestCase):
    def test_exec_line_starts_the_embedded_installer(self):
        """SPEC-14.2 / SPEC-14.11: Exec= run the way a desktop runs it on a double
        click (%k → the file's own path; the file is not in ~/Downloads, so only %k
        can lead to it) starts the embedded installer, which asks its question in
        the terminal; "n" → exit code 0, no sudo."""
        run = self.run_case(installed=None, answers="n\n", via_exec=True)
        self.assertIn("Установить", run.out, run.report())
        self.assertEqual(run.rc, 0, run.report())
        self.assertNotCalled(run, PRIVILEGED, "sudo/passwd before the user confirmed")


if __name__ == "__main__":
    unittest.main()
