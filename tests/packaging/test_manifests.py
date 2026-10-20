"""Packaging: plugin manifests and the Decky entry point — spec: tests/SPEC.md §12 (SPEC-12.6 … SPEC-12.8).

Upstream references:
  * SemVer 2.0.0 — the regular expression suggested at https://semver.org/
    ("Is there a suggested regular expression (RegEx) to check a SemVer string?").
  * decky-loader backend/decky_loader/plugin/sandboxed_plugin.py loads main.py with
        spec = spec_from_file_location("_", self.file); module = module_from_spec(spec)
        spec.loader.exec_module(module)
    then, for api_version > 0, does `self.Plugin = module.Plugin()` and runs
    `self.Plugin._main()` on load and `await self.Plugin._unload()` on unload.
"""

from tests.support import env  # noqa: F401  (must stay the first import — SPEC-12.8 imports the plugin)

import importlib.util
import inspect
import json
import re
import unittest
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[2]

# https://semver.org/ — suggested regex, verbatim (re.ASCII: \d must not match non-ASCII digits).
SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$",
    re.ASCII,
)


def _reject_constant(name):
    raise ValueError(f"{name} is not valid JSON (RFC 8259)")


def load_strict_json(path):
    """Parse a file as RFC 8259 JSON: UTF-8 without BOM, no NaN/Infinity."""
    text = Path(path).read_bytes().decode("utf-8")  # a BOM stays and makes json.loads fail, as it does for Decky
    return json.loads(text, parse_constant=_reject_constant)


class PluginJsonTest(unittest.TestCase):
    def setUp(self):
        path = PROJECT_DIR / "plugin.json"
        self.assertTrue(path.is_file(), "plugin.json is missing")
        try:
            self.manifest = load_strict_json(path)
        except ValueError as exc:  # JSONDecodeError and UnicodeDecodeError are ValueErrors
            self.fail(f"SPEC-12.6: plugin.json is not valid JSON: {exc}")
        self.assertIsInstance(self.manifest, dict, "plugin.json must be a JSON object")

    def test_name(self):
        """SPEC-12.6: plugin.json name == "decky-vpn"."""
        self.assertEqual(self.manifest.get("name"), "decky-vpn")

    def test_flags_contain_root(self):
        """SPEC-12.6: plugin.json flags (a list) contains "root"."""
        flags = self.manifest.get("flags")
        self.assertIsInstance(flags, list, f"flags must be a JSON array, got {flags!r}")
        self.assertIn("root", flags)

    def test_api_version_is_1(self):
        """SPEC-12.6: plugin.json api_version == 1 (a JSON number, not a string or boolean)."""
        api = self.manifest.get("api_version")
        self.assertFalse(isinstance(api, bool), f"api_version must be a number, got {api!r}")
        self.assertIsInstance(api, (int, float), f"api_version must be a number, got {api!r}")
        self.assertEqual(api, 1)


class PackageJsonTest(unittest.TestCase):
    def setUp(self):
        path = PROJECT_DIR / "package.json"
        self.assertTrue(path.is_file(), "package.json is missing")
        try:
            self.package = load_strict_json(path)
        except ValueError as exc:
            self.fail(f"SPEC-12.7: package.json is not valid JSON: {exc}")
        self.assertIsInstance(self.package, dict, "package.json must be a JSON object")

    def test_name(self):
        """SPEC-12.7: package.json name == "decky-vpn"."""
        self.assertEqual(self.package.get("name"), "decky-vpn")

    def test_version_is_semver(self):
        """SPEC-12.7: package.json version is a SemVer 2.0.0 string."""
        version = self.package.get("version")
        self.assertIsInstance(version, str, f"version must be a string, got {version!r}")
        self.assertIsNotNone(SEMVER_RE.fullmatch(version), f"version {version!r} is not SemVer (MAJOR.MINOR.PATCH[-pre][+build])")

    def test_semver_pattern_self_check(self):
        """SPEC-12.7 (self-check): the SemVer pattern accepts/rejects the examples from semver.org."""
        for good in ("1.0.0", "0.1.0", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-0.3.7", "1.0.0-x.7.z.92",
                     "1.0.0-alpha+001", "1.0.0+20130313144700", "1.0.0-beta+exp.sha.5114f85"):
            self.assertIsNotNone(SEMVER_RE.fullmatch(good), good)
        for bad in ("1", "1.0", "v1.0.0", "01.0.0", "1.0.0-01", "1.0.0.0", "1.0.0-", "1.0.0\n", " 1.0.0", "1.0.0+"):
            self.assertIsNone(SEMVER_RE.fullmatch(bad), repr(bad))


class EntryPointTest(unittest.TestCase):
    def _load_main_like_decky(self):
        """Load main.py exactly as decky-loader does (by file path, module name "_")."""
        spec = importlib.util.spec_from_file_location("_", PROJECT_DIR / "main.py")
        self.assertIsNotNone(spec, "main.py cannot be loaded")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_main_exposes_plugin_class(self):
        """SPEC-12.8: importing main.py yields a class named Plugin."""
        module = self._load_main_like_decky()
        self.assertTrue(hasattr(module, "Plugin"), "main.py defines no Plugin")
        self.assertTrue(inspect.isclass(module.Plugin), f"main.Plugin is not a class: {module.Plugin!r}")

    def test_plugin_main_and_unload_are_coroutines(self):
        """SPEC-12.8: Plugin._main and Plugin._unload are coroutine functions (Decky awaits them on load/unload).

        With api_version 1 Decky calls them on `module.Plugin()`, so the bound
        methods of a no-argument instance are checked too (nothing is awaited here).
        """
        plugin_cls = self._load_main_like_decky().Plugin
        for name in ("_main", "_unload"):
            with self.subTest(method=name):
                self.assertTrue(hasattr(plugin_cls, name), f"Plugin has no {name}")
                self.assertTrue(inspect.iscoroutinefunction(getattr(plugin_cls, name)),
                                f"Plugin.{name} is not an async def coroutine function")
        instance = plugin_cls()
        for name in ("_main", "_unload"):
            with self.subTest(bound=name):
                self.assertTrue(inspect.iscoroutinefunction(getattr(instance, name)),
                                f"Plugin().{name} is not a coroutine method")


if __name__ == "__main__":
    unittest.main()
