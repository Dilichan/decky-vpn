"""
get_status(): SPEC-9.1, SPEC-9.2, SPEC-9.3 (tests/SPEC.md section 9).

get_status() -> {"connected", "active_config", "active_ifaces",
"external_ifaces", "has_wg", "has_awg"}. The set of up interfaces is
simulated; for "home.conf" the plugin's interface is "home" (SPEC-5.3), and
for names where that is not obvious the tunnel is brought up through
vpn_up() against a fake wg-quick(8) (interface = config basename without
`.conf`), so the test does not need to know the naming rule.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import contextlib
import os
import unittest
from pathlib import Path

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

STATUS_KEYS = {"connected", "active_config", "active_ifaces", "external_ifaces", "has_wg", "has_awg"}


def quick_iface(arg):
    """wg-quick(8): a CONFIG_FILE path names the interface after its basename minus `.conf`."""
    base = os.path.basename(arg)
    if "/" in arg or base.endswith(".conf"):
        return base[: -len(".conf")] if base.endswith(".conf") else base
    return arg


class FakeSystem:
    QUICK_TOOLS = ("wg-quick", "awg-quick")

    def __init__(self):
        self.ifaces = set()
        self.owned_ifaces = set()

    def run(self, cmd, *args, **kwargs):
        argv = [str(part) for part in cmd]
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

    def install(self, stack):
        stack.enter_context(env.patched("_run", self.run))
        stack.enter_context(env.patched("_get_active_ifaces", self.active_ifaces))
        stack.enter_context(env.patched("_is_owned_vpn_iface", lambda iface: iface in self.owned_ifaces and iface in self.ifaces))
        stack.enter_context(env.patched("_mode_evidence", lambda *a, **k: dict(GAMING_MODE)))
        stack.enter_context(env.patched("_tool_available", lambda *a, **k: True))
        return self


class StatusTest(unittest.TestCase):
    def setUp(self):
        env.reset_state()
        self.plugin = env.make_plugin()
        self.system = FakeSystem()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.system.install(stack)

    def add(self, name):
        res = env.run(self.plugin.add_config(name, WG_CONF))
        self.assertIs(res.get("ok"), True, f"precondition: add_config({name!r}) -> {res}")
        return res["name"]

    def status(self):
        st = env.run(self.plugin.get_status())
        self.assertIsInstance(st, dict)
        self.assertLessEqual(STATUS_KEYS, set(st), f"missing keys: {STATUS_KEYS - set(st)}")
        return st


class NothingUp(StatusTest):
    def test_nothing_up_without_configs(self):
        """SPEC-9.3: nothing up -> connected False, both lists empty."""
        st = self.status()
        self.assertIs(st["connected"], False)
        self.assertEqual(st["active_ifaces"], [])
        self.assertEqual(st["external_ifaces"], [])

    def test_nothing_up_with_saved_and_selected_config(self):
        """SPEC-9.3: a saved, selected config does not make the status connected."""
        home = self.add("home.conf")
        self.add("work.conf")
        env.run(self.plugin.set_active_config(home))
        st = self.status()
        self.assertIs(st["connected"], False)
        self.assertEqual(st["active_ifaces"], [])
        self.assertEqual(st["external_ifaces"], [])


class ForeignOnly(StatusTest):
    def test_only_amn0_up(self):
        """SPEC-9.1: only a foreign interface (amn0) is up -> connected False, amn0 in external_ifaces."""
        home = self.add("home.conf")
        env.run(self.plugin.set_active_config(home))
        self.system.ifaces = {"amn0"}
        st = self.status()
        self.assertIs(st["connected"], False)
        self.assertIn("amn0", st["external_ifaces"])


class PluginInterfaceUp(StatusTest):
    def test_plugin_interface_up(self):
        """SPEC-9.2 (+SPEC-5.3: home.conf -> interface home)."""
        home = self.add("home.conf")
        self.add("work.conf")
        self.system.ifaces = {"home"}
        self.system.owned_ifaces = {"home"}
        st = self.status()
        self.assertIs(st["connected"], True)
        self.assertEqual(st["active_config"], home)
        self.assertNotIn("home", st["external_ifaces"])

    def test_plugin_interface_up_while_other_profile_selected(self):
        """SPEC-9.2: active_config is the config whose interface is up, not merely the selected one."""
        home = self.add("home.conf")
        work = self.add("work.conf")
        env.run(self.plugin.set_active_config(work))
        self.system.ifaces = {"home"}
        self.system.owned_ifaces = {"home"}
        st = self.status()
        self.assertIs(st["connected"], True)
        self.assertEqual(st["active_config"], home)
        self.assertNotIn("home", st["external_ifaces"])

    def test_plugin_and_foreign_interfaces_up(self):
        """SPEC-9.2 with amn0 also up: still connected to home.conf; only amn0 is external (SPEC-9.1)."""
        home = self.add("home.conf")
        self.system.ifaces = {"home", "amn0"}
        self.system.owned_ifaces = {"home"}
        st = self.status()
        self.assertIs(st["connected"], True)
        self.assertEqual(st["active_config"], home)
        self.assertNotIn("home", st["external_ifaces"])
        self.assertIn("amn0", st["external_ifaces"])

    def test_tunnel_brought_up_by_vpn_up_is_reported(self):
        """SPEC-9.2 end to end: whatever interface vpn_up creates is recognised as the plugin's."""
        for name in ("Дека.conf", "a-rather-long-profile-name.conf"):
            with self.subTest(name=name):
                self.system.ifaces = set()
                saved = self.add(name)
                other = self.add("other.conf")
                res = env.run(self.plugin.vpn_up(saved))
                self.assertIs(res.get("ok"), True, f"precondition: vpn_up -> {res}")
                self.assertEqual(len(self.system.ifaces), 1, "precondition: one tunnel up")
                (iface,) = self.system.ifaces
                env.run(self.plugin.set_active_config(other))  # UI selection moves on
                st = self.status()
                self.assertIs(st["connected"], True)
                self.assertEqual(st["active_config"], saved)
                self.assertNotIn(iface, st["external_ifaces"])


if __name__ == "__main__":
    unittest.main()
