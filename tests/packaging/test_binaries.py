"""Packaging: the tools bundled in bin/ — spec: tests/SPEC.md §12 (SPEC-12.1 … SPEC-12.5).

The expectations come from SPEC.md and from upstream sources:
  * amneziawg-tools v3.1.20260812, src/wg.c:
        printf("amneziawg-tools v%s - https://amnezia.org\\n", WIREGUARD_TOOLS_VERSION);
    and src/wg-quick/linux.bash (SELF/PATH idiom, `awg` calls, amneziawg-go fallback);
  * amneziawg-go, main.go:
        fmt.Printf("amneziawg-go %s\\n\\n...", Version, ...)
    where the Makefile writes Version from `git describe --tags` (e.g. "v3.1.20260812");
  * ELF layout: System V gABI + GNU symbol versioning (DT_VERNEED / Elf_Verneed / Elf_Vernaux).

Running `--version` only prints and exits (upstream checks argv before anything
else), so it is safe: no root, no interfaces touched.
"""

from tests.support import env  # noqa: F401  (must stay the first import — SPEC-12.5 reads plugin state)

import os
import re
import stat
import struct
import subprocess
import unittest
from pathlib import Path

from decky_vpn_core import core

PROJECT_DIR = Path(__file__).resolve().parents[2]
BIN_DIR = PROJECT_DIR / "bin"

REQUIRED_TOOLS = ("awg", "awg-quick", "amneziawg-go", "wg", "wg-quick", "resolvconf")  # SPEC-12.1
MIN_AWG_VERSION = (3, 1)  # SPEC-12.2: AWG 3 (the user's server runs AmneziaWG 3)

ALLOWED_NEEDED = {"libc.so.6", "ld-linux-x86-64.so.2"}  # SPEC-12.3
ALLOWED_INTERPRETER = "ld-linux-x86-64.so.2"            # SPEC-12.3
MAX_GLIBC = (2, 38)                                     # SPEC-12.3

ELF_MAGIC = b"\x7fELF"
C_LOCALE = {**os.environ, "LC_ALL": "C", "LANG": "C"}


def _run(argv, timeout=30):
    return subprocess.run(
        [str(a) for a in argv], stdin=subprocess.DEVNULL, capture_output=True,
        text=True, errors="replace", timeout=timeout, env=C_LOCALE, cwd=str(BIN_DIR),
    )


def _version_tuple(text):
    return tuple(int(p) for p in text.split("."))


# ── Minimal ELF reader (stdlib only; works on stripped binaries) ──────────────

_PT_LOAD, _PT_DYNAMIC, _PT_INTERP = 1, 2, 3
_DT_NULL, _DT_NEEDED, _DT_STRTAB = 0, 1, 5
_DT_VERNEED, _DT_VERNEEDNUM = 0x6FFFFFFE, 0x6FFFFFFF


class ElfInfo:
    def __init__(self, interpreter, needed, versions):
        self.interpreter = interpreter  # PT_INTERP path or None
        self.needed = needed            # DT_NEEDED sonames
        self.versions = versions        # [(soname, version name)] from DT_VERNEED

    @property
    def is_static(self):
        return self.interpreter is None and not self.needed


def read_elf(path):
    """Program interpreter, DT_NEEDED and required symbol versions of an ELF file.

    Reads the dynamic segment (not section headers), per the System V gABI and
    the GNU symbol-versioning extension, so stripped binaries work too.
    """
    data = Path(path).read_bytes()
    if data[:4] != ELF_MAGIC:
        raise ValueError("not an ELF file")
    ei_class, ei_data = data[4], data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        raise ValueError(f"unsupported ELF class/encoding {ei_class}/{ei_data}")
    e = "<" if ei_data == 1 else ">"
    if ei_class == 2:  # ELF64
        ehdr = struct.unpack_from(e + "HHIQQQIHHHHHH", data, 16)
        ph_fmt, dyn_fmt = e + "IIQQQQQQ", e + "qQ"

        def phdr(off):
            p_type, _fl, p_offset, p_vaddr, _pa, p_filesz, _mem, _al = struct.unpack_from(ph_fmt, data, off)
            return p_type, p_offset, p_vaddr, p_filesz
    else:  # ELF32
        ehdr = struct.unpack_from(e + "HHIIIIIHHHHHH", data, 16)
        ph_fmt, dyn_fmt = e + "IIIIIIII", e + "iI"

        def phdr(off):
            p_type, p_offset, p_vaddr, _pa, p_filesz, _mem, _fl, _al = struct.unpack_from(ph_fmt, data, off)
            return p_type, p_offset, p_vaddr, p_filesz

    e_phoff, e_phentsize, e_phnum = ehdr[4], ehdr[8], ehdr[9]
    if e_phnum == 0xFFFF:
        raise ValueError("PN_XNUM program header count is not supported")
    segments = [phdr(e_phoff + i * e_phentsize) for i in range(e_phnum)]
    loads = [(off, vaddr, size) for (t, off, vaddr, size) in segments if t == _PT_LOAD]

    def file_offset(vaddr):
        for off, start, size in loads:
            if start <= vaddr < start + size:
                return off + (vaddr - start)
        raise ValueError(f"address {vaddr:#x} is outside every PT_LOAD segment")

    interpreter = None
    for t, off, _vaddr, size in segments:
        if t == _PT_INTERP:
            interpreter = data[off:off + size].split(b"\0", 1)[0].decode()

    needed_offsets, strtab_vaddr, verneed_vaddr, verneed_num = [], None, None, 0
    dynamic = [(off, size) for (t, off, _v, size) in segments if t == _PT_DYNAMIC]
    if dynamic:
        off, size = dynamic[0]
        entsize = struct.calcsize(dyn_fmt)
        for pos in range(off, off + size - entsize + 1, entsize):
            tag, val = struct.unpack_from(dyn_fmt, data, pos)
            if tag == _DT_NULL:
                break
            if tag == _DT_NEEDED:
                needed_offsets.append(val)
            elif tag == _DT_STRTAB:
                strtab_vaddr = val
            elif tag == _DT_VERNEED:
                verneed_vaddr = val
            elif tag == _DT_VERNEEDNUM:
                verneed_num = val

    needed, versions = [], []
    if needed_offsets or verneed_vaddr is not None:
        if strtab_vaddr is None:
            raise ValueError("dynamic segment has no DT_STRTAB")
        strtab = file_offset(strtab_vaddr)

        def string(offset):
            start = strtab + offset
            return data[start:data.index(b"\0", start)].decode()

        needed = [string(o) for o in needed_offsets]
        if verneed_vaddr is not None:
            pos = file_offset(verneed_vaddr)
            for _ in range(verneed_num):
                _ver, vn_cnt, vn_file, vn_aux, vn_next = struct.unpack_from(e + "HHIII", data, pos)
                soname, aux = string(vn_file), pos + vn_aux
                for _ in range(vn_cnt):
                    _hash, _flags, _other, vna_name, vna_next = struct.unpack_from(e + "IHHII", data, aux)
                    versions.append((soname, string(vna_name)))
                    if not vna_next:
                        break
                    aux += vna_next
                if not vn_next:
                    break
                pos += vn_next
    return ElfInfo(interpreter, needed, versions)


def elf_files_in_bin():
    """Every ELF file under bin/ (symlinks followed), as (name relative to bin/, path)."""
    found, seen = [], set()
    for root, _dirs, files in os.walk(BIN_DIR):
        for name in sorted(files):
            path = Path(root) / name
            real = path.resolve()
            if not real.is_file() or real in seen:
                continue
            with open(real, "rb") as fh:
                if fh.read(4) != ELF_MAGIC:
                    continue
            seen.add(real)
            found.append((str(path.relative_to(BIN_DIR)), real))
    return found


# ── SPEC-12.1 ─────────────────────────────────────────────────────────────────


class RequiredToolsTest(unittest.TestCase):
    def test_required_tools_are_shipped_and_executable(self):
        """SPEC-12.1: bin/ contains executable awg, awg-quick, amneziawg-go, wg, wg-quick, resolvconf.

        "Executable" = a regular file (symlinks are followed but must stay inside
        the plugin, i.e. be part of the delivery), with the x permission, in a
        format the kernel can exec (ELF or a #! script).
        """
        project = PROJECT_DIR.resolve()
        for name in REQUIRED_TOOLS:
            with self.subTest(tool=name):
                path = BIN_DIR / name
                self.assertTrue(os.path.lexists(path), f"bin/{name} is missing")
                real = path.resolve()
                self.assertTrue(real.is_relative_to(project),
                                f"bin/{name} points outside the plugin ({real}); it would not ship")
                self.assertTrue(real.is_file(), f"bin/{name} is not a regular file")
                self.assertTrue(stat.S_ISREG(real.stat().st_mode))
                self.assertTrue(os.access(real, os.X_OK), f"bin/{name} is not executable (mode {oct(real.stat().st_mode)})")
                with open(real, "rb") as fh:
                    head = fh.read(4)
                self.assertTrue(head == ELF_MAGIC or head[:2] == b"#!",
                                f"bin/{name} is neither an ELF binary nor a #! script (starts with {head!r})")


# ── SPEC-12.2 ─────────────────────────────────────────────────────────────────


class ToolVersionsTest(unittest.TestCase):
    def _version_output(self, name):
        proc = _run([BIN_DIR / name, "--version"])
        self.assertEqual(proc.returncode, 0,
                         f"bin/{name} --version exited {proc.returncode}: {proc.stderr.strip() or proc.stdout.strip()}")
        return proc.stdout + proc.stderr

    def test_awg_is_amneziawg_tools_3_1_or_newer(self):
        """SPEC-12.2: `bin/awg --version` reports amneziawg-tools v3.1 or newer.

        Upstream format (amneziawg-tools src/wg.c): "amneziawg-tools v%s - https://amnezia.org".
        """
        out = self._version_output("awg")
        m = re.search(r"^amneziawg-tools v(\d+)\.(\d+)\b", out, re.MULTILINE)
        self.assertIsNotNone(m, f"bin/awg --version does not identify as amneziawg-tools: {out!r}")
        version = (int(m.group(1)), int(m.group(2)))
        self.assertGreaterEqual(version, MIN_AWG_VERSION,
                                f"bin/awg is amneziawg-tools v{version[0]}.{version[1]}, need v3.1+ (AWG 3): {out.strip()!r}")

    def test_amneziawg_go_is_3_1_or_newer(self):
        """SPEC-12.2: `bin/amneziawg-go --version` reports v3.1 or newer.

        Upstream format (amneziawg-go main.go): "amneziawg-go %s", Version taken from
        `git describe --tags` by the Makefile (tags v3.1.2026xxxx for AWG 3).
        """
        out = self._version_output("amneziawg-go")
        m = re.search(r"^amneziawg-go v?(\d+)\.(\d+)\b", out, re.MULTILINE)
        self.assertIsNotNone(m, f"bin/amneziawg-go --version does not identify as amneziawg-go: {out!r}")
        version = (int(m.group(1)), int(m.group(2)))
        self.assertGreaterEqual(version, MIN_AWG_VERSION,
                                f"bin/amneziawg-go is v{version[0]}.{version[1]}, need v3.1+ (AWG 3): "
                                f"{out.strip().splitlines()[0]!r}")


# ── SPEC-12.3 ─────────────────────────────────────────────────────────────────


class ElfPortabilityTest(unittest.TestCase):
    def setUp(self):
        self.elves = elf_files_in_bin()
        # awg and amneziawg-go are compiled programs upstream (C and Go), so an
        # empty list means the scan is broken, not that the rule holds.
        self.assertTrue(self.elves, "no ELF files found in bin/")

    def test_every_elf_is_linux_x86_64_compatible(self):
        for name, path in self.elves:
            with self.subTest(elf=name), path.open("rb") as binary:
                header = binary.read(20)
                self.assertEqual(header[4:6], b"\x02\x01", "expected little-endian ELF64")
                self.assertEqual(struct.unpack_from("<H", header, 18)[0], 62, "expected EM_X86_64")

    def test_every_elf_is_static_or_needs_only_libc_and_loader(self):
        """SPEC-12.3: each ELF in bin/ is static or depends only on libc.so.6 and ld-linux-x86-64.so.2."""
        for name, path in self.elves:
            with self.subTest(elf=name):
                info = read_elf(path)
                if info.is_static:
                    continue
                extra = sorted(set(info.needed) - ALLOWED_NEEDED)
                self.assertEqual(extra, [], f"bin/{name} needs libraries besides libc/ld-linux: {extra}")
                if info.interpreter is not None:
                    self.assertEqual(os.path.basename(info.interpreter), ALLOWED_INTERPRETER,
                                     f"bin/{name} uses program interpreter {info.interpreter}")

    def test_every_elf_requires_glibc_at_most_2_38(self):
        """SPEC-12.3: the highest GLIBC_x.y symbol version any ELF in bin/ requires is <= 2.38."""
        for name, path in self.elves:
            with self.subTest(elf=name):
                info = read_elf(path)
                required = sorted(
                    (_version_tuple(m.group(1)), f"{lib}:{ver}")
                    for lib, ver in info.versions
                    if (m := re.fullmatch(r"GLIBC_(\d+(?:\.\d+)*)", ver))
                )
                if not required:
                    continue  # static, or no versioned glibc symbols
                highest, label = required[-1]
                self.assertLessEqual(highest, MAX_GLIBC,
                                     f"bin/{name} requires {label} (> GLIBC_2.38): not portable to older SteamOS/other handhelds")


# ── SPEC-12.4 ─────────────────────────────────────────────────────────────────


AWG_QUICK = BIN_DIR / "awg-quick"
# wg(8)/awg(8) sub-commands, as used by upstream wg-quick (`cmd awg setconf …`, `awg show …`).
_SUBCOMMANDS = r"(?:show|showconf|set|setconf|addconf|syncconf|genkey|genpsk|pubkey)"
_AWG_CALL = re.compile(r"(?<![\w-])awg\s+" + _SUBCOMMANDS + r"\b")
_WG_CALL = re.compile(r"(?<![\w-])wg\s+" + _SUBCOMMANDS + r"\b")


class AwgQuickScriptTest(unittest.TestCase):
    def setUp(self):
        self.assertTrue(AWG_QUICK.is_file(), "bin/awg-quick is missing")
        self.lines = AWG_QUICK.read_text(encoding="utf-8", errors="replace").splitlines()
        # Full-line comments are not code; everything else is (heredoc text included —
        # the patterns below only match real command invocations).
        self.code = [(n, line) for n, line in enumerate(self.lines, 1) if not line.lstrip().startswith("#")]

    def test_is_a_bash_script(self):
        """SPEC-12.4: bin/awg-quick is a bash script (bash shebang, parses with `bash -n`).

        Upstream awg-quick runs `shopt -s extglob` before the rest of the file is
        parsed; `bash -n` does not execute it, so extglob is enabled up front.
        """
        shebang = self.lines[0] if self.lines else ""
        self.assertRegex(shebang, r"^#!\s*(?:\S*/)?(?:env\s+(?:-\S+\s+)*)?bash(?:\s|$)",
                         f"bin/awg-quick shebang is not bash: {shebang!r}")
        proc = _run(["bash", "-O", "extglob", "-n", AWG_QUICK])
        self.assertEqual(proc.returncode, 0, f"bin/awg-quick has bash syntax errors:\n{proc.stderr}")

    def test_exports_own_directory_first_in_path(self):
        """SPEC-12.4: awg-quick contains export PATH="${SELF%/*}:$PATH" (finds the sibling binaries).

        As upstream (linux.bash), SELF must be the script's own path, set before the
        export — otherwise ${SELF%/*} is empty and PATH gets an empty (= cwd) entry.
        """
        export = 'export PATH="${SELF%/*}:$PATH"'
        export_lines = [n for n, line in self.code if export in line]
        self.assertTrue(export_lines, f"bin/awg-quick has no active `{export}` line")
        self_lines = [n for n, line in self.code
                      if re.match(r"\s*(?:readonly\s+|declare\s+(?:-\w+\s+)*)?SELF=.*(?:BASH_SOURCE|\$0\b|\$\{0\})", line)]
        self.assertTrue(self_lines and min(self_lines) < min(export_lines),
                        "SELF is not set to the script's own path (BASH_SOURCE/$0) before the PATH export")

    def test_calls_awg_not_wg(self):
        """SPEC-12.4: awg-quick invokes `awg` (awg setconf/show/…), never `wg`."""
        awg_calls = [n for n, line in self.code if _AWG_CALL.search(line)]
        wg_calls = [f"{n}: {line.strip()}" for n, line in self.code if _WG_CALL.search(line)]
        self.assertTrue(awg_calls, "bin/awg-quick never invokes awg")
        self.assertEqual(wg_calls, [], "bin/awg-quick invokes wg instead of awg:\n" + "\n".join(wg_calls))

    def test_can_fall_back_to_amneziawg_go(self):
        """SPEC-12.4: awg-quick can fall back to the userspace amneziawg-go.

        Upstream: cmd "${WG_QUICK_USERSPACE_IMPLEMENTATION:-amneziawg-go}" "$INTERFACE".
        A mention inside an echo/printf message does not count.
        """
        # `(?<!\w)` (not `[\w-]`): the default-value form "${VAR:-amneziawg-go}" puts a '-' right before the name.
        uses = [n for n, line in self.code
                if re.search(r"(?<!\w)amneziawg-go(?![\w-])", line) and not re.match(r"\s*(?:echo|printf)\b", line)]
        self.assertTrue(uses, "bin/awg-quick never runs amneziawg-go as a userspace fallback")


# ── SPEC-12.5 ─────────────────────────────────────────────────────────────────


class ProxyPauseTest(unittest.TestCase):
    def test_no_proxy_binaries_while_paused(self):
        """SPEC-12.5: while the §7 pause is on (core.PROXY_PROTOCOLS_ENABLED false), bin/ has no hysteria / sing-box.

        Any file named like them (hysteria2, sing-box-linux-amd64, …) counts: the
        point is that the proxy binaries are not shipped in bin/.
        """
        if core.PROXY_PROTOCOLS_ENABLED:
            self.skipTest("Hysteria 2 / sing-box pause is lifted (PROXY_PROTOCOLS_ENABLED is true)")
        for exact in ("hysteria", "sing-box"):
            self.assertFalse(os.path.lexists(BIN_DIR / exact), f"bin/{exact} is shipped during the pause")
        offenders = sorted(
            str((Path(root) / name).relative_to(BIN_DIR))
            for root, dirs, files in os.walk(BIN_DIR)
            for name in dirs + files
            if re.match(r"(?:hysteria|sing[-_]?box)", name, re.IGNORECASE)
        )
        self.assertEqual(offenders, [], f"proxy binaries in bin/ during the pause: {offenders}")


if __name__ == "__main__":
    unittest.main()
