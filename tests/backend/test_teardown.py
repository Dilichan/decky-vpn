"""
Teardown of plugin tunnels: SPEC-8.4 (tests/SPEC.md section 8).

core._teardown_plugin_tunnels removes only the plugin's own interfaces and
never a foreign one such as AmneziaVPN's amn0 (user requirement: the
AmneziaVPN desktop app must keep working).

The host is simulated by FakeSystem: a set of up interfaces plus the
documented behaviour of wg-quick(8) (`up|down CONFIG_FILE`, the interface is
the config file's basename without `.conf`) and `ip link delete dev IFACE`.
The plugin's tunnel is brought up through the public vpn_up(), and "not
touched" means no executed command mentions the foreign interface at all
(no `ip link delete`, no `resolvconf -d`, no `wg-quick down`).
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
        self.fail_quick_down = False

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
            if self.fail_quick_down:
                return 1, "", "RTNETLINK answers: Operation not permitted (simulated)"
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

    def install(self, stack):
        stack.enter_context(env.patched("_run", self.run))
        stack.enter_context(env.patched("_get_active_ifaces", self.active_ifaces))
        stack.enter_context(env.patched("_is_owned_vpn_iface", lambda iface: iface in self.owned_ifaces and iface in self.ifaces))
        stack.enter_context(env.patched("_mode_evidence", lambda *a, **k: dict(GAMING_MODE)))
        stack.enter_context(env.patched("_tool_available", lambda *a, **k: True))
        return self


class TeardownSparesForeignInterfaces(unittest.TestCase):
    def setUp(self):
        env.reset_state()
        self.plugin = env.make_plugin()
        self.system = FakeSystem()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.system.install(stack)
        self.home = self.add("home.conf")

    def add(self, name):
        res = env.run(self.plugin.add_config(name, WG_CONF))
        self.assertIs(res.get("ok"), True, f"precondition: add_config({name!r}) -> {res}")
        return res["name"]

    def connect(self, name):
        """Bring a plugin tunnel up through the public API; return the interface it created."""
        before = set(self.system.ifaces)
        res = env.run(self.plugin.vpn_up(name))
        self.assertIs(res.get("ok"), True, f"precondition: vpn_up({name!r}) -> {res}")
        created = self.system.ifaces - before
        self.assertEqual(len(created), 1, f"precondition: vpn_up created {created}")
        return created.pop()

    def foreign_up(self, *names):
        """Another VPN app brings its interfaces up after the plugin connected."""
        self.system.ifaces.update(names)
        self.system.commands.clear()

    def assert_untouched(self, *names):
        for name in names:
            self.assertIn(name, self.system.ifaces, f"foreign interface {name} was removed")
            self.assertEqual(self.system.commands_touching(name), [],
                             f"teardown ran commands against foreign interface {name}")

    def check_teardown(self, quick):
        own = self.connect(self.home)
        self.foreign_up("amn0")
        core._teardown_plugin_tunnels("test.spec-8.4", quick=quick)
        self.assert_untouched("amn0")
        self.assertNotIn(own, self.system.ifaces, "the plugin's own tunnel was left up")

    def test_full_teardown_removes_own_tunnel_and_spares_amn0(self):
        """SPEC-8.4 (quick=False)"""
        self.check_teardown(quick=False)

    def test_quick_teardown_removes_own_tunnel_and_spares_amn0(self):
        """SPEC-8.4 (quick=True)"""
        self.check_teardown(quick=True)

    def test_teardown_when_wg_quick_down_fails_still_spares_amn0(self):
        """SPEC-8.4: if `wg-quick down` fails, the fallback still removes only the plugin's interface."""
        own = self.connect(self.home)
        self.foreign_up("amn0")
        self.system.fail_quick_down = True
        core._teardown_plugin_tunnels("test.spec-8.4.fallback", quick=False)
        self.assert_untouched("amn0")
        self.assertNotIn(own, self.system.ifaces, "the plugin's own tunnel was left up")

    def test_teardown_after_profile_switch_in_ui(self):
        """SPEC-8.4: the connected tunnel is still torn down after another profile is selected; foreign ones stay."""
        work = self.add("work.conf")
        own = self.connect(self.home)
        env.run(self.plugin.set_active_config(work))
        self.foreign_up("amn0", "wg0")
        core._teardown_plugin_tunnels("test.spec-8.4.selection", quick=True)
        self.assert_untouched("amn0", "wg0")
        self.assertNotIn(own, self.system.ifaces, "the plugin's own tunnel was left up")

    def test_teardown_with_only_foreign_interfaces_touches_nothing(self):
        """SPEC-8.4: nothing of the plugin's is up -> foreign interfaces are left completely alone."""
        env.run(self.plugin.set_active_config(self.home))
        self.foreign_up("amn0", "wg0")
        for quick in (False, True):
            with self.subTest(quick=quick):
                core._teardown_plugin_tunnels("test.spec-8.4.foreign-only", quick=quick)
                self.assert_untouched("amn0", "wg0")
                self.assertEqual(self.system.ifaces, {"amn0", "wg0"})

    def test_disabling_plugin_cleans_up_without_touching_amn0(self):
        """SPEC-8.4 through a public path: set_plugin_enabled(False) runs the cleanup."""
        own = self.connect(self.home)
        self.foreign_up("amn0")
        env.run(self.plugin.set_plugin_enabled(False))
        self.assert_untouched("amn0")
        self.assertNotIn(own, self.system.ifaces, "the plugin's own tunnel was left up")


if __name__ == "__main__":
    unittest.main()
