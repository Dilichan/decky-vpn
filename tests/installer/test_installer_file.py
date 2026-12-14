"""SPEC-14.1 … SPEC-14.6: the built installer file itself (tests/SPEC.md §14).

The installer is one .desktop file: lines starting with "#S " carry the
installer script, lines starting with "#P " the plugin payload (base64 of a
tar.gz). The file comes from $DECKYVPN_INSTALLER and its version from
$DECKYVPN_INSTALLER_VERSION; without the variable every test is skipped — that
is how they run inside tests/run_all.sh, before a build exists.

Nothing here executes the installer: these tests only read the file (plus
`desktop-file-validate` and `bash -n`, which do not run it).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path, PurePosixPath

ENV_PATH = "DECKYVPN_INSTALLER"
ENV_VERSION = "DECKYVPN_INSTALLER_VERSION"
ROOT = Path(__file__).resolve().parents[2]
TIMEOUT = 60

TOP = "decky-vpn"
# SPEC-14.5: the runtime files of the plugin, relative to decky-vpn/.
RUNTIME_FILES = (
    "plugin.json", "package.json", "main.py", "tray_agent.py",
    "LICENSE", "README.md", "dist/index.js", "assets/io.github.Dilichan.DeckyVPN.desktop", "assets/decky-vpn.svg",
    "THIRD_PARTY.md", "licenses/amneziawg-go.txt", "licenses/GPL-2.0.txt",
)
TRAY_ICONS = ("connected", "disconnected", "busy", "warning", "disabled")  # SPEC-12.9
BINARIES = ("awg", "awg-quick", "amneziawg-go", "wg", "wg-quick", "resolvconf")
EXCLUDED_DIRS = ("node_modules", "src", "tests", "docs", "bin-paused")

# A sha256 written out in hex, not part of a longer hex run.
SHA256_HEX = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")
# An unfilled build placeholder such as @VERSION@.
PLACEHOLDER = re.compile(r"@[A-Za-z_][A-Za-z0-9_]*@")


def project_version() -> str:
    return json.loads((ROOT / "package.json").read_text(encoding="utf-8"))["version"]


def expected_payload_files() -> set[str]:
    """SPEC-14.5: exactly these regular files, relative to decky-vpn/."""
    files = set(RUNTIME_FILES)
    files |= {f"decky_vpn_core/{p.name}" for p in (ROOT / "decky_vpn_core").glob("*.py") if p.is_file()}
    files |= {f"assets/tray/{name}.svg" for name in TRAY_ICONS}
    files |= {f"bin/{name}" for name in BINARIES}
    return files


def version_pattern(version: str) -> str:
    """The version as a whole token: 1.1.0 must not match inside 11.1.0 or 1.1.0.1."""
    return rf"(?<![0-9.]){re.escape(version)}(?!\.?[0-9])"


# ── .desktop parsing (Desktop Entry Specification) ───────────────────────────

def desktop_entry(header_lines: list[str]) -> dict[str, str]:
    """Keys of the [Desktop Entry] group; '#' lines are comments."""
    group, entry = None, {}
    for line in header_lines:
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


def unescape_string(value: str) -> str:
    """The escape rule for values of type string (applied before Exec quoting)."""
    out, i = [], 0
    while i < len(value):
        if value[i] == "\\" and i + 1 < len(value) and value[i + 1] in _STRING_ESCAPES:
            out.append(_STRING_ESCAPES[value[i + 1]])
            i += 2
        else:
            out.append(value[i])
            i += 1
    return "".join(out)


def split_exec(value: str) -> list[tuple[str, bool]]:
    """Exec value → [(argument, quoted)] per the spec's section "The Exec key"."""
    s = unescape_string(value)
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
            if i < n and s[i] != " ":
                raise ValueError("a quoted Exec argument must be a whole argument")
            args.append(("".join(buf), True))
        else:
            j = s.find(" ", i)
            j = n if j < 0 else j
            args.append((s[i:j], False))
            i = j
    return args


def field_codes(argument: str) -> list[str]:
    """Field codes (letters after '%') in an unquoted argument; '%%' is a literal %."""
    return [m.group(1) for m in re.finditer(r"%(.)", argument) if m.group(1) != "%"]


# ── the installer file ────────────────────────────────────────────────────────

class InstallerFile:
    def __init__(self, path: Path):
        self.path = path
        lines = path.read_bytes().decode("utf-8").split("\n")
        self.script = "".join(line[3:] + "\n" for line in lines if line.startswith("#S "))
        self.payload_text = "".join(line[3:] for line in lines if line.startswith("#P "))
        self.header_lines = [line for line in lines if not line.startswith(("#S ", "#P "))]
        self.entry = desktop_entry(self.header_lines)
        self._payload: bytes | None = None
        self._members: list[tuple[str, tarfile.TarInfo, bytes | None]] | None = None

    def payload(self) -> bytes:
        if self._payload is None:
            self._payload = base64.b64decode(self.payload_text, validate=True)
        return self._payload

    def members(self) -> list[tuple[str, tarfile.TarInfo, bytes | None]]:
        """[(normalized name, member, content of a regular file)] in archive order."""
        if self._members is None:
            members = []
            with tarfile.open(fileobj=io.BytesIO(self.payload()), mode="r:gz") as tar:
                for member in tar.getmembers():
                    name = member.name
                    while name.startswith("./"):
                        name = name[2:]
                    name = name.rstrip("/")
                    data = tar.extractfile(member).read() if member.isreg() else None
                    members.append((name, member, data))
            self._members = members
        return self._members

    def payload_files(self) -> dict[str, tuple[tarfile.TarInfo, bytes]]:
        """Regular files, relative to decky-vpn/."""
        prefix = TOP + "/"
        return {name[len(prefix):]: (m, data) for name, m, data in self.members()
                if m.isreg() and name.startswith(prefix)}


_CACHE: dict[str, InstallerFile] = {}


class InstallerFileTestCase(unittest.TestCase):
    def setUp(self):
        value = os.environ.get(ENV_PATH)
        if not value:
            self.skipTest(f"{ENV_PATH} is not set: no built installer to check (SPEC §14)")
        path = Path(value)
        self.assertTrue(path.is_file(), f"{ENV_PATH}={value} is not a file")
        if value not in _CACHE:
            _CACHE[value] = InstallerFile(path)
        self.inst = _CACHE[value]
        self.version = os.environ.get(ENV_VERSION) or project_version()


# ── SPEC-14.1 ─────────────────────────────────────────────────────────────────

class NameAndVersionTest(InstallerFileTestCase):
    def test_file_name_has_package_json_version(self):
        """SPEC-14.1: the file is named DeckyVPN-<version>.desktop, version from package.json."""
        self.assertEqual(self.inst.path.name, f"DeckyVPN-{project_version()}.desktop")

    def test_env_version_is_package_json_version(self):
        """SPEC-14.1 / §14: DECKYVPN_INSTALLER_VERSION is the version from package.json."""
        self.assertEqual(os.environ.get(ENV_VERSION), project_version(),
                         f"{ENV_VERSION} must be the version from package.json")

    def test_name_contains_version(self):
        """SPEC-14.1: Name in the file contains the version (localized Name[..] too, if any)."""
        self.assertIn("Name", self.inst.entry, "no Name key in [Desktop Entry]")
        for key in sorted(k for k in self.inst.entry if k == "Name" or k.startswith("Name[")):
            with self.subTest(key=key):
                self.assertRegex(self.inst.entry[key], version_pattern(project_version()))


# ── SPEC-14.2 ─────────────────────────────────────────────────────────────────

class DesktopEntryTest(InstallerFileTestCase):
    def test_desktop_file_validate(self):
        """SPEC-14.2: the file passes desktop-file-validate."""
        tool = shutil.which("desktop-file-validate")
        if not tool:
            self.skipTest("desktop-file-validate is not installed")
        result = subprocess.run([tool, str(self.inst.path)], capture_output=True, text=True,
                                timeout=TIMEOUT)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_type_application(self):
        """SPEC-14.2: Type=Application."""
        self.assertEqual(self.inst.entry.get("Type"), "Application")

    def test_terminal_true(self):
        """SPEC-14.2: Terminal=true."""
        self.assertEqual(self.inst.entry.get("Terminal"), "true")

    def test_exec_has_k_field_code(self):
        """SPEC-14.2: Exec contains the field code %k (path of the file itself),
        unquoted — inside a quoted argument a field code is not expanded."""
        self.assertIn("Exec", self.inst.entry, "no Exec key in [Desktop Entry]")
        args = split_exec(self.inst.entry["Exec"])
        codes = [code for arg, quoted in args if not quoted for code in field_codes(arg)]
        self.assertIn("k", codes, f"Exec arguments: {args!r}")


# ── SPEC-14.3 ─────────────────────────────────────────────────────────────────

class EmbeddedScriptTest(InstallerFileTestCase):
    def test_script_is_valid_bash(self):
        """SPEC-14.3: the embedded "#S " script is valid bash (bash -n)."""
        self.assertTrue(self.inst.script.strip(), 'no "#S " lines in the installer')
        with tempfile.TemporaryDirectory(prefix="dvpn-itest-") as tmp:
            script = Path(tmp, "installer.sh")
            script.write_text(self.inst.script, encoding="utf-8")
            result = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True,
                                    timeout=TIMEOUT)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_no_unfilled_placeholders(self):
        """SPEC-14.3: no unfilled @…@ placeholders in the embedded script
        (nor in the .desktop header)."""
        self.assertTrue(self.inst.script.strip(), 'no "#S " lines in the installer')
        self.assertEqual(PLACEHOLDER.findall(self.inst.script), [], "embedded script")
        self.assertEqual(PLACEHOLDER.findall("\n".join(self.inst.header_lines)), [], ".desktop header")


# ── SPEC-14.4 ─────────────────────────────────────────────────────────────────

class PayloadChecksumTest(InstallerFileTestCase):
    def test_payload_decodes(self):
        """SPEC-14.4: the "#P " payload is valid base64 of a readable tar.gz."""
        self.assertTrue(self.inst.payload_text, 'no "#P " lines in the installer')
        try:
            data = self.inst.payload()
        except binascii.Error as e:
            self.fail(f"payload is not valid base64: {e}")
        self.assertTrue(data)
        try:
            self.inst.members()
        except (tarfile.TarError, OSError, EOFError) as e:
            self.fail(f"payload is not a readable tar.gz: {e}")

    def test_sha256_matches_the_checksum_in_the_script(self):
        """SPEC-14.4: sha256 of the decoded payload equals the checksum written in
        the embedded script (the one sha256 there)."""
        actual = hashlib.sha256(self.inst.payload()).hexdigest()
        recorded = {h.lower() for h in SHA256_HEX.findall(self.inst.script)}
        self.assertEqual(recorded, {actual},
                         "sha256 values in the embedded script vs sha256 of the payload")


# ── SPEC-14.5 ─────────────────────────────────────────────────────────────────

class PayloadContentsTest(InstallerFileTestCase):
    def test_single_top_level_directory(self):
        """SPEC-14.5: everything in the archive is inside one top-level directory decky-vpn/."""
        members = self.inst.members()
        self.assertTrue(members, "empty archive")
        for name, member, _ in members:
            with self.subTest(member=member.name):
                parts = PurePosixPath(name).parts
                self.assertFalse(member.name.startswith("/"), "absolute path")
                self.assertNotIn("..", parts)
                self.assertTrue(parts and parts[0] == TOP, f"outside {TOP}/")
                if name == TOP:
                    self.assertTrue(member.isdir(), f"{TOP} is not a directory")

    def test_exactly_the_runtime_files(self):
        """SPEC-14.5: decky-vpn/ holds exactly the runtime files — no more, no fewer,
        all regular files, no empty extra directories."""
        members = self.inst.members()
        names = [name for name, _, _ in members]
        self.assertEqual(sorted({n for n in names if names.count(n) > 1}), [], "duplicate entries")

        expected = expected_payload_files()
        actual = set(self.inst.payload_files())
        self.assertEqual(sorted(expected - actual), [], "missing from the payload")
        self.assertEqual(sorted(actual - expected), [], "unexpected files in the payload")

        others = [m.name for _, m, _ in members if not (m.isreg() or m.isdir())]
        self.assertEqual(others, [], "entries that are not regular files or directories")

        allowed_dirs = {TOP}
        for rel in expected:
            parent = PurePosixPath(TOP, rel).parent
            while str(parent) not in ("", "."):
                allowed_dirs.add(str(parent))
                parent = parent.parent
        dirs = {name for name, m, _ in members if m.isdir()}
        self.assertEqual(sorted(dirs - allowed_dirs), [], "extra directories")

    def test_no_development_files(self):
        """SPEC-14.5: nothing from node_modules/, src/, tests/, docs/, bin-paused/;
        no .map, __pycache__ or .pyc."""
        offending = []
        for name, member, _ in self.inst.members():
            parts = PurePosixPath(name).parts[1:]
            dirs = parts if member.isdir() else parts[:-1]
            if (any(part in EXCLUDED_DIRS for part in dirs)
                    or "__pycache__" in parts
                    or name.endswith((".map", ".pyc"))):
                offending.append(name)
        self.assertEqual(offending, [])


# ── SPEC-14.6 ─────────────────────────────────────────────────────────────────

class PayloadMatchesProjectTest(InstallerFileTestCase):
    def test_files_identical_to_project(self):
        """SPEC-14.6: every file in the archive is byte-for-byte the project file
        (what gets installed is exactly what passed the tests)."""
        files = self.inst.payload_files()
        self.assertTrue(files, "no files in the payload")
        for rel, (_, data) in sorted(files.items()):
            with self.subTest(file=rel):
                project_file = ROOT / rel
                self.assertTrue(project_file.is_file(), f"{rel} does not exist in the project")
                expected = project_file.read_bytes()
                self.assertTrue(
                    data == expected,
                    f"{rel}: payload {len(data)} bytes sha256 {hashlib.sha256(data).hexdigest()[:16]}…, "
                    f"project {len(expected)} bytes sha256 {hashlib.sha256(expected).hexdigest()[:16]}…")

    def test_bin_files_are_executable(self):
        """SPEC-14.6: bin/* in the archive have the executable bit."""
        bins = {rel: m for rel, (m, _) in self.inst.payload_files().items() if rel.startswith("bin/")}
        self.assertTrue(bins, "no bin/ files in the payload")
        for rel, member in sorted(bins.items()):
            with self.subTest(file=rel):
                self.assertTrue(member.mode & 0o100, f"{rel} has mode {member.mode:04o}")


if __name__ == "__main__":
    unittest.main()
