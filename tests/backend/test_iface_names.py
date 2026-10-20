"""SPEC §5 — core._iface_from_name(name): config file name -> network interface name.

The rule comes from amneziawg-tools v3.1.20260812, src/wg-quick/linux.bash,
parse_options():

    [[ $CONFIG_FILE =~ (^|/)([a-zA-Z0-9_=+.-]{1,15})\\.conf$ ]] ||
        die "The config file must be a valid interface name, followed by .conf"
    INTERFACE="${BASH_REMATCH[2]}"

i.e. 1-15 characters from [a-zA-Z0-9_=+.-] (ASCII only). SPEC-5.1 also excludes
"." and "..", which the kernel refuses as device names.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import json
import os
import re
import subprocess
import sys
import unittest

from decky_vpn_core import core

IFACE_RE = re.compile(r"[a-zA-Z0-9_=+.-]{1,15}")  # use with fullmatch(); ranges are ASCII-only


def is_valid_iface(value) -> bool:
    return isinstance(value, str) and IFACE_RE.fullmatch(value) is not None and value not in (".", "..")


# Extensions a saved config can have: .conf for WireGuard/AmneziaWG (SPEC-6.3),
# .yaml/.yml/.json for Hysteria 2 / sing-box (SPEC-7.2).
SAVED_EXTENSIONS = (".conf", ".yaml", ".yml", ".json")

# SPEC-5.3 (WireGuard/AmneziaWG names: `.conf` or no extension): a stem that already
# satisfies SPEC-5.1 is used as is.
VALID_STEMS = {
    "home.conf": "home",
    "wg0.conf": "wg0",
    "HOME.conf": "HOME",
    "a.conf": "a",
    "v1.2.conf": "v1.2",
    "my-vpn_2.conf": "my-vpn_2",
    "x=y+z.conf": "x=y+z",
    "wg=home+work.conf": "wg=home+work",
    "abcdefghijklmno.conf": "abcdefghijklmno",   # exactly 15 characters
    "amnezia_de-fra1.conf": "amnezia_de-fra1",   # exactly 15 characters
    "home": "home",                              # no extension: the stem is the whole name
}

# SPEC-5.4: every name inside (and across) these groups must get its own interface.
DISTINCT_GROUPS = {
    "cyrillic (the ____ bug)": [
        "Дека.conf", "Мама.conf", "Папа.conf", "Дом.conf", "Работа.conf", "дека.conf", "ДЕКА.conf",
        "Дека2.conf", "Дека 2.conf", "____.conf", "___.conf", "Deka.conf", "Mama.conf",
    ],
    "long names with a common start": [
        "Netherlands-Amsterdam-01.conf", "Netherlands-Amsterdam-02.conf", "Netherlands-Ams.conf",
        "abcdefghijklmnop.conf", "abcdefghijklmnoq.conf", "abcdefghijklmno.conf",
        "Домашний роутер.conf", "Домашний роутер 2.conf", "Домашний роутер (старый).conf",
    ],
    "only replaceable characters differ": [
        "my vpn.conf", "my_vpn.conf", "my-vpn.conf", "my.vpn.conf", "my@vpn.conf", "my:vpn.conf",
        "my!vpn.conf", "my  vpn.conf", "my (vpn).conf", "my_(vpn).conf",
    ],
    "same stem, different extensions": [
        stem + ext for stem in ("home", "wg0", "abcdefghijklmno", "Дека", "my vpn") for ext in SAVED_EXTENSIONS
    ],
}

AWKWARD_NAMES = [
    # other scripts, spaces, punctuation, emoji
    "日本語.conf", "مرحبا.conf", "Ελλάδα.conf", "my vpn (work).conf", "🚀 fast.conf", "vpn#1.conf",
    "50% off.conf", "semi;colon.conf", "quote'n\"dq.conf", "back\\slash.conf", "dollar$HOME.conf",
    "star*.conf", "tilde~.conf",
    # accepted by str.isalnum() / \w, rejected by the ASCII rule
    "ｆｕｌｌｗｉｄｔｈ.conf", "٣٤٥.conf", "²³.conf", "ß.conf", "é.conf", "e\u0301cole.conf",
    # invisible and control characters
    "zero\u200bwidth.conf", "nbsp\u00a0name.conf", "tab\there.conf", "new\nline.conf", "cr\rname.conf",
    # length
    "x" * 16 + ".conf", "z" * 64 + ".conf", "Очень длинное имя конфигурации для теста.conf",
    # dots and empty stems
    "", ".", "..", "...", ".conf", "..conf", "...conf", " .conf", ". .conf", "a..conf",
    # paths and other extensions
    "slash/inside.conf", "../../etc/passwd", "/etc/amnezia/amneziawg/awg0.conf",
    "office.yaml", "proxy.json", "home.conf.conf", "UPPER.CONF",
]

ALL_NAMES = list(VALID_STEMS) + [n for group in DISTINCT_GROUPS.values() for n in group] + AWKWARD_NAMES

_CHILD = (
    "import json, sys\n"
    "from tests.support import env  # noqa: F401\n"
    "from decky_vpn_core import core\n"
    "names = json.loads(sys.stdin.read())\n"
    "print('RESULT:' + json.dumps([core._iface_from_name(n) for n in names]))\n"
)


def iface_names_in_fresh_interpreter(names, hashseed: str):
    """Run _iface_from_name in a new Python process (env bootstrap first, as always)."""
    child_env = dict(os.environ, PYTHONHASHSEED=hashseed, PYTHONDONTWRITEBYTECODE="1",
                     PYTHONIOENCODING="utf-8")
    child_env["PYTHONPATH"] = os.pathsep.join(
        p for p in (str(env.PROJECT_DIR), os.environ.get("PYTHONPATH")) if p)
    proc = subprocess.run([sys.executable, "-c", _CHILD], input=json.dumps(names),
                          capture_output=True, text=True, encoding="utf-8",
                          cwd=str(env.PROJECT_DIR), env=child_env, timeout=120)
    if proc.returncode != 0:
        raise AssertionError(f"child interpreter failed ({proc.returncode}):\n{proc.stderr}")
    for line in proc.stdout.splitlines():
        if line.startswith("RESULT:"):
            return json.loads(line[len("RESULT:"):])
    raise AssertionError(f"no RESULT line from child:\n{proc.stdout}\n{proc.stderr}")


def collisions(names):
    by_iface = {}
    for name in names:
        by_iface.setdefault(core._iface_from_name(name), []).append(name)
    return {iface: group for iface, group in by_iface.items() if len(group) > 1}


class ValidInterfaceNameTests(unittest.TestCase):
    def setUp(self):
        env.reset_state()

    def test_result_is_always_a_valid_interface_name(self):
        """SPEC-5.1: result matches ^[a-zA-Z0-9_=+.-]{1,15}$ and is never "." or ".."."""
        for name in ALL_NAMES:
            with self.subTest(name=name):
                iface = core._iface_from_name(name)
                self.assertTrue(is_valid_iface(iface), f"{name!r} -> {iface!r}")

    def test_dot_stems_are_not_used_as_is(self):
        """SPEC-5.1: "..conf" / "...conf" have stems "." / ".." -> must not become the name."""
        for name in (".", "..", "..conf", "...conf"):
            with self.subTest(name=name):
                self.assertNotIn(core._iface_from_name(name), (".", ".."))


class DeterminismTests(unittest.TestCase):
    def setUp(self):
        env.reset_state()

    def test_same_result_on_every_call(self):
        """SPEC-5.2: repeated calls in one process give the same name."""
        for name in ALL_NAMES:
            with self.subTest(name=name):
                first = core._iface_from_name(name)
                for _ in range(3):
                    self.assertEqual(core._iface_from_name(name), first)

    def test_same_result_in_other_interpreters(self):
        """SPEC-5.2: stable across processes and hash seeds (plugin restarts, SPEC-5.3 rationale)."""
        here = [core._iface_from_name(n) for n in ALL_NAMES]
        for seed in ("0", "1", "4242"):
            with self.subTest(PYTHONHASHSEED=seed):
                there = iface_names_in_fresh_interpreter(ALL_NAMES, seed)
                mismatches = [(n, a, b) for n, a, b in zip(ALL_NAMES, here, there) if a != b]
                self.assertEqual(mismatches, [])


class ValidStemKeptTests(unittest.TestCase):
    def setUp(self):
        env.reset_state()

    def test_valid_stem_is_used_unchanged(self):
        """SPEC-5.3: valid stem of a `.conf` / extension-less name is kept: `home.conf` -> `home`."""
        for name, expected in VALID_STEMS.items():
            with self.subTest(name=name):
                self.assertEqual(core._iface_from_name(name), expected)


class DistinctNamesTests(unittest.TestCase):
    def setUp(self):
        env.reset_state()

    def test_cyrillic_names_do_not_merge(self):
        """SPEC-5.4: `Дека.conf` and `Мама.conf` must not both become `____` (the original bug)."""
        self.assertNotEqual(core._iface_from_name("Дека.conf"), core._iface_from_name("Мама.conf"))

    def test_same_stem_different_extensions(self):
        """SPEC-5.4: `home.conf`, `home.yaml`, `home.json` get three different interfaces."""
        self.assertEqual(collisions(["home.conf", "home.yaml", "home.json"]), {})
        for stem in ("home", "wg0", "abcdefghijklmno", "Дека", "my vpn"):
            with self.subTest(stem=stem, extensions=SAVED_EXTENSIONS):
                self.assertEqual(collisions([stem + ext for ext in SAVED_EXTENSIONS]), {})

    def test_each_group_is_collision_free(self):
        """SPEC-5.4: Cyrillic, long common start, replaced chars, same stem + other extension."""
        for label, names in DISTINCT_GROUPS.items():
            with self.subTest(group=label):
                self.assertEqual(collisions(names), {})

    def test_all_names_are_collision_free(self):
        """SPEC-5.4: no two different saved-config names from this suite share an interface name."""
        # Saved-config names only (SAVED_EXTENSIONS, no path). Extension-less names are left out:
        # SPEC-5.3 deliberately gives `home` and `home.conf` the same interface `home`.
        names = [n for n in dict.fromkeys(ALL_NAMES) if n.endswith(SAVED_EXTENSIONS) and "/" not in n]
        self.assertEqual(collisions(names), {})


if __name__ == "__main__":
    unittest.main()
