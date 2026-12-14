"""
Living next to another VPN: SPEC-8.6 and SPEC-15.4 (tests/SPEC.md sections 8, 15).

SPEC-8.6: while another VPN is up, `wg-quick down` for the plugin's tunnel
(from vpn_down and from the cleanup of SPEC-8.4) must get a config file with
`Table = off` in [Interface] and no other Table line. Reason, del_if in
wg-quick/linux.bash (also bin/wg-quick, bin/awg-quick): when TABLE is empty
or `auto` and the tunnel had a default route, `down` deletes every
`ip rule ... lookup <its table>` and every `from all lookup main
suppress_prefixlength 0` rule — the identical rules of the other VPN
included. Without another VPN, down gets the profile's own config. The
private-key copy must not stay in the run/ directory after the command.

The fake wg-quick reads the file at the moment the command runs; the text is
parsed the way wg-quick's parse_options reads it: `#` starts a comment, keys
and section names compare case-insensitively (shopt -s nocasematch), spaces
around `=` are trimmed. The interface is the file's basename minus `.conf`.

SPEC-15.4: when the watchdog sees another VPN interface while the plugin's
tunnel is up or the switch is on, the plugin steps aside: its tunnel goes
down (the other VPN untouched), the switch turns off, `state` becomes
`blocked`, and it does not reconnect by itself later. One pass is
Plugin._watchdog_tunnel_step().
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import unittest

from decky_vpn_core import core
from tests.support.fake_host import (
    AWG_CONF, DESKTOP_MODE, GAMING_MODE, PRIVATE_KEY, WG_CONF, HostTestCase,
)

WATCH = 600  # virtual seconds of watchdog activity to look at

PROFILES = {
    "home.conf": WG_CONF,  # no Table line (Table = auto by default)
    "auto.conf": WG_CONF.replace(
        "[Interface]\n", "[Interface]\n# routing: Table = auto is the default\nTable = auto\n"),
    "lower.conf": WG_CONF.replace("DNS = 10.200.100.1\n", "DNS = 10.200.100.1\ntable=auto\n"),
    "awghome.conf": AWG_CONF,  # AmneziaWG: awg-quick down, same del_if
}


def wg_quick_entries(text):
    """[(section, key, value)] for every `Key = value` line, read like wg-quick's parse_options."""
    section = None
    entries = []
    for line in text.splitlines():
        stripped = line.split("#", 1)[0]
        key, sep, value = stripped.partition("=")
        key, value = key.strip(), value.strip()
        if key.startswith("["):
            section = key.lower()
            continue
        if sep:
            entries.append((section, key.lower(), value))
    return entries


def key_copies(directory):
    """Regular files (not symlinks) under `directory` that contain the private key."""
    found = []
    if directory.exists():
        for path in directory.rglob("*"):
            if path.is_symlink() or not path.is_file():
                continue
            try:
                if PRIVATE_KEY in path.read_text(errors="replace"):
                    found.append(str(path))
            except OSError:
                continue
    return found


class DownConfigTest(HostTestCase):
    def setup_profile(self, name):
        """A fresh plugin with one profile; returns (saved name, its saved text)."""
        self.fresh()
        saved = self.add(name, PROFILES[name])
        return saved, (core.CONFIGS_DIR / saved).read_text()

    def own_downs(self, mark, own):
        downs = self.host.downs_since(mark)
        self.assertTrue([c for c in downs if c.iface == own],
                        f"no wg-quick/awg-quick down for the plugin's interface {own}: {downs}")
        return downs

    def assert_keeps_other_vpn_rules(self, call, profile):
        """SPEC-8.6: `Table = off` in [Interface], no other Table line, otherwise the profile's config."""
        self.assertIsNotNone(call.content, f"{call.tool} down got a file that does not exist: {call.arg}")
        entries = wg_quick_entries(call.content)
        tables = [(section, value) for section, key, value in entries if key == "table"]
        self.assertEqual(tables, [("[interface]", "off")],
                         f"{call.tool} down {call.arg} got Table lines {tables}:\n{call.content}")
        self.assertEqual([e for e in entries if e[1] != "table"],
                         [e for e in wg_quick_entries(profile) if e[1] != "table"],
                         f"apart from Table, {call.tool} down did not get the profile's config:\n{call.content}")

    def assert_plain_profile(self, call, profile):
        """SPEC-8.6: without another VPN, down gets the profile's own config (its Table lines as they are)."""
        self.assertIsNotNone(call.content, f"{call.tool} down got a file that does not exist: {call.arg}")
        self.assertEqual(wg_quick_entries(call.content), wg_quick_entries(profile),
                         f"{call.tool} down did not get the profile's config:\n{call.content}")

    def assert_no_key_copy_in_run_dir(self):
        self.assertEqual(key_copies(core.RUN_CONFIGS_DIR), [],
                         "a copy of the config with the private key stayed in run/")


class DownWithForeignVpn(DownConfigTest):
    def check(self, take_down, names=tuple(PROFILES)):
        for name in names:
            with self.subTest(profile=name):
                saved, profile = self.setup_profile(name)
                own = self.connect(saved)
                self.host.ifaces.add("amn0")
                mark = self.host.mark()
                take_down(saved)
                self.assertNotIn(own, self.host.ifaces, "the plugin's tunnel was left up")
                for call in self.own_downs(mark, own):
                    self.assert_keeps_other_vpn_rules(call, profile)
                self.assert_no_key_copy_in_run_dir()
                self.assert_untouched("amn0")

    def test_vpn_down(self):
        """SPEC-8.6 (vpn_down): with amn0 up, down gets `Table = off`; no key copy stays in run/."""
        def take_down(name):
            res = env.run(self.plugin.vpn_down(name))
            self.assertIs(res.get("ok"), True, res)
        self.check(take_down)

    def test_teardown(self):
        """SPEC-8.6 (cleanup of SPEC-8.4, quick and full): with amn0 up, down gets `Table = off`."""
        for quick in (False, True):
            with self.subTest(quick=quick):
                self.check(lambda name: core._teardown_plugin_tunnels("test.spec-8.6", quick=quick))

    def test_disabling_the_plugin(self):
        """SPEC-8.6 through set_plugin_enabled(False), which runs the cleanup (SPEC-10.3)."""
        self.check(lambda name: env.run(self.plugin.set_plugin_enabled(False)),
                   names=("home.conf", "awghome.conf"))

    def test_unload(self):
        """SPEC-8.6 through _unload, which runs the cleanup (SPEC-10.4)."""
        self.check(lambda name: env.run(self.plugin._unload()), names=("home.conf", "awghome.conf"))

    def test_no_key_copy_left_when_down_fails(self):
        """SPEC-8.6: the private-key copy does not stay in run/ even when wg-quick down fails."""
        paths = {
            "vpn_down": lambda name: env.run(self.plugin.vpn_down(name)),
            "teardown": lambda name: core._teardown_plugin_tunnels("test.spec-8.6.fail", quick=False),
        }
        for label, take_down in paths.items():
            for link_delete_fails in (False, True):  # the `ip link delete` fallback fails as well
                with self.subTest(path=label, link_delete_fails=link_delete_fails):
                    saved, profile = self.setup_profile("home.conf")
                    self.connect(saved)
                    self.host.ifaces.add("amn0")
                    self.host.fail_down = True
                    self.host.fail_link_delete = link_delete_fails
                    take_down(saved)
                    self.assert_no_key_copy_in_run_dir()
                    self.assert_untouched("amn0")


class DownWithoutForeignVpn(DownConfigTest):
    def check(self, take_down):
        for name in PROFILES:
            with self.subTest(profile=name):
                saved, profile = self.setup_profile(name)
                own = self.connect(saved)
                mark = self.host.mark()
                take_down(saved)
                self.assertNotIn(own, self.host.ifaces, "the plugin's tunnel was left up")
                for call in self.own_downs(mark, own):
                    self.assert_plain_profile(call, profile)
                self.assert_no_key_copy_in_run_dir()

    def test_vpn_down(self):
        """SPEC-8.6 (vpn_down): no other VPN -> down gets the ordinary profile config."""
        def take_down(name):
            res = env.run(self.plugin.vpn_down(name))
            self.assertIs(res.get("ok"), True, res)
        self.check(take_down)

    def test_teardown(self):
        """SPEC-8.6 (cleanup of SPEC-8.4): no other VPN -> down gets the ordinary profile config."""
        for quick in (False, True):
            with self.subTest(quick=quick):
                self.check(lambda name: core._teardown_plugin_tunnels("test.spec-8.6.plain", quick=quick))


class InterfaceOwnership(HostTestCase):
    def test_saved_name_and_settings_cannot_adopt_an_external_tunnel(self):
        name = self.add("wg0.conf")
        self.host.ifaces.add("wg0")
        core._setting_set("active_config", name)
        core._setting_set("active_iface", "wg0")

        status = self.status()
        self.assertEqual(status["external_ifaces"], ["wg0"])
        self.assertFalse(status["connected"])
        mark = self.host.mark()
        self.assertFalse(env.run(self.plugin.vpn_on(name))["ok"])
        self.assertTrue(env.run(self.plugin.vpn_off())["ok"])
        self.assertTrue(env.run(self.plugin.vpn_down(name))["ok"])
        env.run(self.plugin.set_plugin_enabled(False))
        env.run(self.plugin._unload())
        self.assertEqual(self.host.tunnel_commands(mark), [])
        self.assertIn("wg0", self.host.ifaces)

    def test_replacement_with_the_same_name_is_foreign(self):
        name = self.add("wg0.conf")
        self.connect(name)
        self.assertTrue(self.status()["connected"])
        self.host.drop("wg0")
        self.host.ifaces.add("wg0")

        mark = self.host.mark()
        env.run(self.plugin._watchdog_tunnel_step())
        self.assertEqual(self.host.tunnel_commands(mark), [])
        self.assertEqual(self.status()["external_ifaces"], ["wg0"])
        self.assertFalse(self.status()["vpn_on"])


class StepAside(DownConfigTest):
    def setUp(self):
        super().setUp()
        self.home = self.add("home.conf")
        self.profile = (core.CONFIGS_DIR / self.home).read_text()

    def step(self):
        env.run(self.plugin._watchdog_tunnel_step())

    def assert_stepped_aside(self, *foreign):
        st = self.status()
        self.assertIs(st["vpn_on"], False, "the switch is still on")
        self.assertEqual(st["state"], "blocked")
        self.assertEqual([i for i in self.host.ifaces if i not in foreign], [], "the plugin's tunnel is still up")
        self.assert_untouched(*foreign)

    def test_tunnel_up_when_another_vpn_starts(self):
        """SPEC-15.4: tunnel up + amn0 -> tunnel down (amn0 untouched, down keeps its rules), switch off, blocked."""
        own = self.connect(self.home)
        self.host.ifaces.add("amn0")
        mark = self.host.mark()
        self.step()
        self.assertNotIn(own, self.host.ifaces)
        for call in self.host.downs_since(mark):
            self.assert_keeps_other_vpn_rules(call, self.profile)  # SPEC-8.6
        self.assert_no_key_copy_in_run_dir()
        self.assert_stepped_aside("amn0")

    def test_switch_on_with_dropped_tunnel_when_another_vpn_starts(self):
        """SPEC-15.4: switch on, tunnel dropped, amn0 up -> switch off, blocked, no connect attempt."""
        self.host.drop(self.connect(self.home))
        self.host.ifaces.add("amn0")
        mark = self.host.mark()
        self.step()
        self.assertEqual(self.host.ups_since(mark), [])
        self.assert_stepped_aside("amn0")

    def test_tunnel_up_with_switch_off_when_another_vpn_starts(self):
        """SPEC-15.4: "tunnel up OR switch on": a plugin tunnel that is up with the switch off goes down too.

        The plugin has already reported this tunnel as its own in get_status()
        (SPEC-9.2; the panel and the tray poll it), so SPEC-15.5 ("switch off
        and no plugin tunnel -> no commands") does not apply to this pass.
        """
        self.host.ifaces = {"home"}  # the plugin's interface (SPEC-5.3), with the switch off
        self.host.owned_ifaces = {"home"}
        st = self.status()
        self.assertIs(st["connected"], True, "precondition: get_status reports the plugin's tunnel")
        self.assertIs(st["vpn_on"], False, "precondition: the switch is off")
        self.host.ifaces.add("amn0")
        self.step()
        self.assertNotIn("home", self.host.ifaces, "the plugin's tunnel stayed up next to amn0")
        self.assert_stepped_aside("amn0")

    def test_does_not_reconnect_by_itself(self):
        """SPEC-15.4: after stepping aside the plugin does not reconnect, neither while amn0 is up nor after it quits."""
        self.connect(self.home)
        self.host.ifaces.add("amn0")
        mark = self.host.mark()
        self.step()
        for mode in (GAMING_MODE, DESKTOP_MODE):
            self.host.mode = mode
            self.run_watchdog(WATCH, dict(mode))
        self.host.drop("amn0")
        for mode in (GAMING_MODE, DESKTOP_MODE):
            self.host.mode = mode
            self.run_watchdog(WATCH, dict(mode))
        self.assertEqual(self.host.ups_since(mark), [], "the plugin reconnected by itself")
        st = self.status()
        self.assertIs(st["vpn_on"], False)
        self.assertEqual(st["state"], "off")
        self.assertEqual(self.host.touching("amn0"), [])

    def test_watchdog_steps_aside_in_desktop_mode(self):
        """SPEC-15.4 in the watchdog loop, Desktop Mode: AmneziaVPN starts while the plugin's tunnel is up."""
        own = self.connect(self.home)
        self.host.mode = DESKTOP_MODE
        self.host.at(self.clock.now + 30, lambda: self.host.ifaces.add("amn0"))
        mark = self.host.mark()
        self.run_watchdog(90, dict(DESKTOP_MODE))
        self.assertNotIn(own, self.host.ifaces)
        self.assertEqual(self.host.ups_since(mark), [])
        for call in self.host.downs_since(mark):
            self.assert_keeps_other_vpn_rules(call, self.profile)  # SPEC-8.6
        self.assert_stepped_aside("amn0")


if __name__ == "__main__":
    unittest.main()
