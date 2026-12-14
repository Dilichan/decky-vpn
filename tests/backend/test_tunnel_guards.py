"""
Connect / disconnect guards: SPEC-8.1, SPEC-8.2, SPEC-8.3 (tests/SPEC.md section 8).

The host is simulated by FakeSystem: a set of up interfaces plus the
documented behaviour of wg-quick(8) (`up|down CONFIG_FILE`, the interface is
the config file's basename without `.conf`) and `ip link delete dev IFACE`.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import contextlib
import os
import unittest
from pathlib import Path

from decky_vpn_core import core

GAMING_MODE = {
    "gaming": True, "gamescope": ["1200:gamescope"], "desktop": [],
    "steam": ["1300:steam"], "source": "test", "session": {},
}

WG_CONF = """\
[Interface]
Address = 10.200.100.8/24
DNS = 10.200.100.1
PrivateKey = oK56DE9Ue9zK76rAc8pBl6opph+1v36lm7cXXsQKrQM=

[Peer]
PublicKey = GtL7fZc/bLnqZldpVofMCD6hDjrK28SsdLxevJ+qtKU=
AllowedIPs = 0.0.0.0/0
Endpoint = demo.wireguard.com:51820
"""


def quick_iface(arg):
    """wg-quick(8): a CONFIG_FILE path names the interface after its basename
    minus `.conf`; a bare argument is the interface name itself."""
    base = os.path.basename(arg)
    if "/" in arg or base.endswith(".conf"):
        return base[: -len(".conf")] if base.endswith(".conf") else base
    return arg


class FakeSystem:
    QUICK_TOOLS = ("wg-quick", "awg-quick")

    def __init__(self, ifaces=()):
        self.ifaces = set(ifaces)
        self.owned_ifaces = set()
        self.commands = []

    def run(self, cmd, *args, **kwargs):
        argv = [str(part) for part in cmd]
        self.commands.append(argv)
        tool = os.path.basename(argv[0]) if argv else ""
        if tool in self.QUICK_TOOLS and len(argv) >= 3 and argv[1] in ("up", "down"):
            iface = quick_iface(argv[2])
            if argv[1] == "up":
                if iface in self.ifaces:
                    return 1, "", f"{tool}: `{iface}' already exists"
                self.ifaces.add(iface)
                if env.OWNERSHIP_HOOK in Path(argv[2]).read_text().splitlines():
                    self.owned_ifaces.add(iface)
                return 0, "", ""
            if iface not in self.ifaces:
                return 1, "", f"{tool}: `{iface}' is not a WireGuard interface"
            self.ifaces.discard(iface)
            self.owned_ifaces.discard(iface)
            return 0, "", ""
        if tool == "ip" and "link" in argv and ("delete" in argv or "del" in argv):
            iface = argv[argv.index("dev") + 1] if "dev" in argv[:-1] else argv[-1]
            if iface not in self.ifaces:
                return 1, "", f'Cannot find device "{iface}"'
            self.ifaces.discard(iface)
            self.owned_ifaces.discard(iface)
            return 0, "", ""
        return 0, "", ""

    def active_ifaces(self, *args, **kwargs):
        return set(self.ifaces)

    def commands_touching(self, iface):
        return [c for c in self.commands if any(iface in part for part in c)]

    def commands_bringing_up(self):
        return [c for c in self.commands
                if len(c) >= 2 and os.path.basename(c[0]) in self.QUICK_TOOLS and c[1] == "up"]

    def install(self, stack):
        stack.enter_context(env.patched("_run", self.run))
        stack.enter_context(env.patched("_get_active_ifaces", self.active_ifaces))
        stack.enter_context(env.patched("_is_owned_vpn_iface", lambda iface: iface in self.owned_ifaces and iface in self.ifaces))
        stack.enter_context(env.patched("_mode_evidence", lambda *a, **k: dict(GAMING_MODE)))
        stack.enter_context(env.patched("_tool_available", lambda *a, **k: True))
        return self


class GuardTest(unittest.TestCase):
    def setUp(self):
        env.reset_state()
        self.plugin = env.make_plugin()
        self.system = FakeSystem()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.system.install(stack)

    def add(self, name, content=WG_CONF):
        res = env.run(self.plugin.add_config(name, content))
        self.assertIs(res.get("ok"), True, f"precondition: add_config({name!r}) -> {res}")
        return res["name"]


class DisabledPlugin(unittest.TestCase):
    def setUp(self):
        env.reset_state()
        self.plugin = env.make_plugin()

    def test_vpn_up_when_disabled_fails_and_runs_no_commands(self):
        """SPEC-8.1: plugin_enabled = False -> vpn_up returns ok False and executes no command.

        During the vpn_up call only _run is replaced (by a recorder), so an
        interface scan or a mode probe would be recorded as a command too.
        """
        with contextlib.ExitStack() as stack:
            FakeSystem().install(stack)
            res = env.run(self.plugin.add_config("home.conf", WG_CONF))
            self.assertIs(res.get("ok"), True, res)
            name = res["name"]
            env.run(self.plugin.set_plugin_enabled(False))
        self.assertIs(env.run(self.plugin.get_plugin_enabled()).get("enabled"), False, "precondition")

        executed = []

        def record(cmd, *args, **kwargs):
            executed.append([str(part) for part in cmd])
            return 0, "", ""

        env.BLOCKED_CALLS.clear()
        with env.patched("_run", record):
            res = env.run(self.plugin.vpn_up(name))
        self.assertIsInstance(res, dict)
        self.assertIs(res.get("ok"), False, res)
        self.assertEqual(executed, [])
        self.assertEqual(env.BLOCKED_CALLS, [])


class UnknownConfig(GuardTest):
    def setUp(self):
        super().setUp()
        self.add("home.conf")

    def test_vpn_up_unknown_config(self):
        """SPEC-8.2: vpn_up for a config that does not exist -> ok False."""
        res = env.run(self.plugin.vpn_up("missing.conf"))
        self.assertIs(res.get("ok"), False, res)

    def test_vpn_down_unknown_config(self):
        """SPEC-8.2: vpn_down for a config that does not exist -> ok False."""
        res = env.run(self.plugin.vpn_down("missing.conf"))
        self.assertIs(res.get("ok"), False, res)

    def test_file_outside_configs_dir_is_not_a_config(self):
        """SPEC-8.2 (with SPEC-6.2/6.8): a file outside the configs dir is not an existing config."""
        outside = core.CONFIGS_DIR.parent / "outside.conf"
        outside.write_text(WG_CONF)
        self.addCleanup(lambda: outside.unlink(missing_ok=True))
        for name in ("../outside.conf", str(outside)):
            with self.subTest(name=name):
                self.system.commands.clear()
                self.assertIs(env.run(self.plugin.vpn_up(name)).get("ok"), False)
                self.assertEqual(self.system.commands_bringing_up(), [])
                self.assertEqual(self.system.ifaces, set())
                self.assertIs(env.run(self.plugin.vpn_down(name)).get("ok"), False)


class ForeignInterface(GuardTest):
    def test_foreign_vpn_blocks_connect_and_is_left_alone(self):
        """SPEC-8.3: with a foreign VPN interface up, vpn_up -> ok False naming it, and never touches it."""
        home = self.add("home.conf")
        for foreign in ("amn0", "wg0"):
            with self.subTest(foreign=foreign):
                self.system.ifaces = {foreign}
                self.system.commands.clear()
                env.BLOCKED_CALLS.clear()
                res = env.run(self.plugin.vpn_up(home))
                self.assertIs(res.get("ok"), False, res)
                self.assertIn(foreign, str(res.get("error", "")))
                self.assertEqual(self.system.commands_touching(foreign), [])
                # ok False: the foreign interface is still up and no plugin tunnel came up
                self.assertEqual(self.system.ifaces, {foreign})
                self.assertEqual(env.BLOCKED_CALLS, [])


if __name__ == "__main__":
    unittest.main()
