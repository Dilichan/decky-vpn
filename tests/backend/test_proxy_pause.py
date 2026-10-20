"""
Hysteria 2 / sing-box pause: SPEC-7.1 ... SPEC-7.4 (tests/SPEC.md section 7).

Proxy configs are recognised by content (SPEC-1.3 / 1.4 / 1.5), so the pause
must also hold for a proxy config that arrives under a `.conf` name or no
extension at all.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import contextlib
import json
import re
import shutil
import unittest

from decky_vpn_core import core

GAMING_MODE = {
    "gaming": True, "gamescope": ["1200:gamescope"], "desktop": [],
    "steam": ["1300:steam"], "source": "test", "session": {},
}

# Hysteria 2 client config, layout from the official client docs
# (v2.hysteria.network/docs/getting-started/Client/): top-level server + auth.
HYSTERIA_YAML = """\
server: hy2.example.com:443

auth: Se7RAuFZ8Lzg

bandwidth:
  up: 20 mbps
  down: 100 mbps

socks5:
  listen: 127.0.0.1:1080
"""

# sing-box config with the documented top-level sections
# (sing-box.sagernet.org/configuration/: inbounds, outbounds, route).
SINGBOX_JSON = json.dumps({
    "log": {"level": "info"},
    "inbounds": [{"type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"],
                  "auto_route": True, "strict_route": True}],
    "outbounds": [
        {"type": "hysteria2", "tag": "proxy", "server": "203.0.113.7",
         "server_port": 443, "password": "secret"},
        {"type": "direct", "tag": "direct"},
    ],
    "route": {"auto_detect_interface": True, "final": "proxy"},
}, indent=2)
SINGBOX_OUTBOUNDS_ONLY = json.dumps({"outbounds": [{"type": "direct", "tag": "direct"}]})
SINGBOX_INBOUNDS_ONLY = json.dumps({"inbounds": [{"type": "tun", "tag": "tun-in"}]})
SINGBOX_ROUTE_ONLY = json.dumps({"route": {"final": "direct"}})

WG_CONF = """\
[Interface]
Address = 10.200.100.8/24
PrivateKey = oK56DE9Ue9zK76rAc8pBl6opph+1v36lm7cXXsQKrQM=

[Peer]
PublicKey = GtL7fZc/bLnqZldpVofMCD6hDjrK28SsdLxevJ+qtKU=
AllowedIPs = 0.0.0.0/0
Endpoint = demo.wireguard.com:51820
"""

PROXY_IMPORTS = [
    ("hy2.yaml", HYSTERIA_YAML),
    ("hy2.yml", HYSTERIA_YAML),
    ("hy2-noext", HYSTERIA_YAML),
    ("hy2-named.conf", HYSTERIA_YAML),
    ("sb.json", SINGBOX_JSON),
    ("sb-noext", SINGBOX_JSON),
    ("sb-named.conf", SINGBOX_JSON),
    ("sb-outbounds.json", SINGBOX_OUTBOUNDS_ONLY),
    ("sb-inbounds.json", SINGBOX_INBOUNDS_ONLY),
    ("sb-route.json", SINGBOX_ROUTE_ONLY),
]


class ProxyPauseTest(unittest.TestCase):
    def setUp(self):
        env.reset_state()
        self.plugin = env.make_plugin()
        self.commands = []
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        # System state is simulated; every command the plugin runs is recorded.
        stack.enter_context(env.patched("_run", self._run))
        stack.enter_context(env.patched("_get_active_ifaces", lambda *a, **k: set()))
        stack.enter_context(env.patched("_mode_evidence", lambda *a, **k: dict(GAMING_MODE)))
        stack.enter_context(env.patched("_tool_available", lambda *a, **k: True))

    def _run(self, cmd, *args, **kwargs):
        self.commands.append([str(part) for part in cmd])
        return 0, "", ""

    def plugin_files(self):
        """Every file in the configs, run-configs and proxy-state directories."""
        found = []
        for folder in (core.CONFIGS_DIR, core.RUN_CONFIGS_DIR, core.PROXY_STATE_DIR):
            if folder.exists():
                found += sorted(str(p) for p in folder.rglob("*") if not p.is_dir())
        return found

    def assert_paused(self, res):
        self.assertIsInstance(res, dict)
        self.assertIs(res.get("ok"), False, res)
        self.assertEqual(res.get("error"), core.PROXY_PAUSED_ERROR)


class PauseFlag(ProxyPauseTest):
    def test_proxy_protocols_are_paused(self):
        """Section 7 preamble: support is paused, core.PROXY_PROTOCOLS_ENABLED is False."""
        self.assertIs(core.PROXY_PROTOCOLS_ENABLED, False)


class ImportRefused(ProxyPauseTest):
    def test_add_config_refuses_proxy_configs_and_writes_nothing(self):
        """SPEC-7.1: Hysteria YAML / sing-box JSON -> {"ok": False, "error": PROXY_PAUSED_ERROR}, no file."""
        for name, content in PROXY_IMPORTS:
            with self.subTest(name=name):
                self.assert_paused(env.run(self.plugin.add_config(name, content)))
                self.assertEqual(self.plugin_files(), [])

    def test_import_from_path_refuses_proxy_configs_and_writes_nothing(self):
        """SPEC-7.1 via import_config_from_path."""
        src = env.RUNTIME_DIR.parent / "proxy-src"
        src.mkdir(exist_ok=True)
        self.addCleanup(shutil.rmtree, src, True)
        for name, content in (("client.yaml", HYSTERIA_YAML), ("client.yml", HYSTERIA_YAML),
                              ("singbox.json", SINGBOX_JSON), ("client.conf", HYSTERIA_YAML)):
            with self.subTest(name=name):
                (src / name).write_text(content)
                self.assert_paused(env.run(self.plugin.import_config_from_path(str(src / name))))
                self.assertEqual(self.plugin_files(), [])


class HiddenFromList(ProxyPauseTest):
    def test_list_configs_hides_proxy_files_without_deleting_them(self):
        """SPEC-7.2: .yaml/.yml/.json in the configs dir are not listed, and stay on disk."""
        home = env.run(self.plugin.add_config("home.conf", WG_CONF))
        self.assertIs(home.get("ok"), True, home)
        stray = {"hy2.yaml": HYSTERIA_YAML, "hy2-alt.yml": HYSTERIA_YAML, "sb.json": SINGBOX_JSON}
        for name, content in stray.items():
            (core.CONFIGS_DIR / name).write_text(content)
        self.assertEqual(env.run(self.plugin.list_configs()), [home["name"]])
        for name, content in stray.items():
            path = core.CONFIGS_DIR / name
            self.assertTrue(path.is_file(), f"{name} was deleted")
            self.assertEqual(path.read_text(), content)


class ConnectRefused(ProxyPauseTest):
    def test_vpn_up_refuses_proxy_config_and_starts_no_process(self):
        """SPEC-7.3: vpn_up on a proxy config -> ok False with PROXY_PAUSED_ERROR, no process started.

        Interface and mode queries are simulated (system state); every other
        command goes through the recording _run, and direct subprocess use is
        caught by the env guard (BLOCKED_CALLS).
        """
        leftovers = {
            "hy2.yaml": HYSTERIA_YAML, "hy2-alt.yml": HYSTERIA_YAML, "sb.json": SINGBOX_JSON,
            "hy2-named.conf": HYSTERIA_YAML, "sb-named.conf": SINGBOX_JSON,  # listed, content decides
        }
        for name, content in leftovers.items():
            (core.CONFIGS_DIR / name).write_text(content)
        for name in leftovers:
            with self.subTest(name=name):
                self.commands.clear()
                env.BLOCKED_CALLS.clear()
                self.assert_paused(env.run(self.plugin.vpn_up(name)))
                self.assertEqual(self.commands, [])
                self.assertEqual(env.BLOCKED_CALLS, [])
                pidfiles = list(core.PROXY_STATE_DIR.glob("*.pid")) if core.PROXY_STATE_DIR.exists() else []
                self.assertEqual(pidfiles, [])


class PausedMessage(ProxyPauseTest):
    # Product names and acronyms may stay in Latin script inside Russian text.
    PROPER_NAMES = re.compile(r"(?i)\b(hysteria(\s*2)?|sing-?box|hy2|amneziawg|wireguard|awg|wg|vpn)\b")

    def test_paused_error_is_russian(self):
        """SPEC-7.4: PROXY_PAUSED_ERROR is Russian text (only product names in Latin)."""
        text = core.PROXY_PAUSED_ERROR
        self.assertIsInstance(text, str)
        self.assertRegex(text, r"[А-Яа-яЁё]")
        self.assertNotRegex(self.PROPER_NAMES.sub("", text), r"[A-Za-z]")


if __name__ == "__main__":
    unittest.main()
