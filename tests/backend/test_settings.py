"""
Settings: SPEC-10.1 ... SPEC-10.4 (tests/SPEC.md section 10).

The only setting is plugin_enabled (get_/set_plugin_enabled, answer
{ok, enabled}); there is no separate Desktop Mode setting any more. Turning
the plugin off takes the VPN down and turns the VPN switch off; unloading the
plugin takes the tunnel down but keeps the switch, so the watchdog brings the
VPN back after the next start.

The host is simulated (tests/support/fake_host.py): wg-quick(8) semantics,
a virtual clock for the watchdog loop, and "a new start" is a fresh Plugin
instance after the settings file is re-read (SettingsManager.read()), then
_main() as Decky Loader calls it.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import asyncio
import math
import unittest

from decky_vpn_core import core
from decky_vpn_core.plugin import Plugin
from tests.support.fake_host import DESKTOP_MODE, GAMING_MODE, HorizonReached, HostTestCase

WATCH = 600  # virtual seconds of watchdog activity to look at


class SettingsTest(HostTestCase):
    def enabled(self, plugin=None):
        res = env.run((plugin or self.plugin).get_plugin_enabled())
        self.assertIsInstance(res, dict)
        self.assertIn("enabled", res)
        return res["enabled"]

    def set_enabled(self, value, plugin=None):
        res = env.run((plugin or self.plugin).set_plugin_enabled(value))
        self.assertIsInstance(res, dict)
        self.assertIs(res.get("ok"), True, f"set_plugin_enabled({value}) -> {res}")
        return res

    def reread_settings_file(self):
        self.assertTrue(core._HAS_SETTINGS, "precondition: settings manager available")
        core._settings.settings = {}  # forget the in-memory copy ...
        core._settings.read()         # ... and load what was written (SettingsManager.read())


class Defaults(SettingsTest):
    def test_plugin_enabled_defaults_to_true(self):
        """SPEC-10.1: plugin_enabled defaults to True."""
        self.assertIs(self.enabled(), True)

    def test_there_is_no_desktop_mode_setting(self):
        """SPEC-10.1: Plugin has no get_desktop_cleanup_enabled / set_desktop_cleanup_enabled."""
        for name in ("get_desktop_cleanup_enabled", "set_desktop_cleanup_enabled"):
            with self.subTest(method=name):
                self.assertFalse(hasattr(Plugin, name), f"Plugin still has {name}")
                self.assertFalse(hasattr(self.plugin, name), f"the plugin instance still has {name}")


class StoredValues(SettingsTest):
    def test_plugin_enabled_is_stored(self):
        """SPEC-10.1: set_plugin_enabled / get_plugin_enabled."""
        for value in (False, True, False):
            with self.subTest(value=value):
                res = self.set_enabled(value)
                self.assertIs(res.get("enabled"), value)
                self.assertIs(self.enabled(), value)


class Persistence(SettingsTest):
    def test_values_survive_rereading_settings_file(self):
        """SPEC-10.2: values survive SettingsManager.read()."""
        for value in (False, True, False):
            with self.subTest(plugin_enabled=value):
                self.set_enabled(value)
                self.reread_settings_file()
                self.assertIs(self.enabled(), value)

    def test_new_plugin_instance_sees_persisted_values(self):
        """SPEC-10.2: after a restart (fresh instance, settings re-read) the stored value is back."""
        self.set_enabled(False)
        self.reread_settings_file()
        self.assertIs(self.enabled(self.new_plugin()), False)


class DisablingThePlugin(SettingsTest):
    def setUp(self):
        super().setUp()
        self.home = self.add("home.conf")

    def assert_stays_off(self, *modes):
        """After re-enabling, nothing brings the VPN up by itself (watchdog in each mode)."""
        mark = self.host.mark()
        for mode in modes:
            self.host.mode = mode
            self.run_watchdog(WATCH, dict(mode))
        self.assertEqual(self.host.ups_since(mark), [], "the VPN came back up by itself after re-enabling")
        st = self.status()
        self.assertIs(st["vpn_on"], False)
        self.assertIs(st["connected"], False)

    def test_disabling_takes_the_tunnel_down_and_spares_foreign_vpn(self):
        """SPEC-10.3: set_plugin_enabled(False) takes the plugin tunnel down; amn0 is not touched (SPEC-8.4)."""
        own = self.connect(self.home)
        self.host.ifaces.add("amn0")
        self.set_enabled(False)
        self.assertNotIn(own, self.host.ifaces, "the plugin's tunnel was left up")
        self.assert_untouched("amn0")
        self.assertIs(self.enabled(), False)

    def test_disabling_turns_the_switch_off(self):
        """SPEC-10.3: set_plugin_enabled(False) turns the VPN switch off."""
        self.connect(self.home)
        self.assertIs(self.status()["vpn_on"], True, "precondition: vpn_up turned the switch on (SPEC-8.7)")
        self.set_enabled(False)
        self.assertIs(self.status()["vpn_on"], False)

    def test_vpn_does_not_come_back_after_reenabling(self):
        """SPEC-10.3: after set_plugin_enabled(True) again the VPN does not come up by itself."""
        self.connect(self.home)
        self.set_enabled(False)
        mark = self.host.mark()
        self.set_enabled(True)
        self.assertEqual(self.host.ups_since(mark), [], "set_plugin_enabled(True) brought the VPN up")
        self.assert_stays_off(GAMING_MODE, DESKTOP_MODE)

    def test_switch_on_with_dropped_tunnel_is_turned_off_too(self):
        """SPEC-10.3: the switch goes off even when the tunnel had already dropped; no reconnect after re-enabling."""
        own = self.connect(self.home)
        self.host.drop(own)
        self.set_enabled(False)
        self.set_enabled(True)
        self.assert_stays_off(GAMING_MODE, DESKTOP_MODE)


class SwitchSurvivesUnload(SettingsTest):
    def setUp(self):
        super().setUp()
        self.home = self.add("home.conf")
        self.own = self.connect(self.home)
        env.run(self.plugin._unload())

    def test_unload_takes_the_tunnel_down(self):
        """SPEC-10.4: _unload takes the plugin's tunnel down."""
        self.assertNotIn(self.own, self.host.ifaces, "the plugin's tunnel outlived _unload")

    def test_switch_stays_on_after_unload(self):
        """SPEC-10.4: after _unload, vpn_on in the status is still True (also for the next instance)."""
        self.assertIs(self.status()["vpn_on"], True)
        self.reread_settings_file()
        self.assertIs(self.status(self.new_plugin())["vpn_on"], True)

    def restart(self, mode):
        """A new start: settings re-read, a fresh Plugin, _main(); the watchdog it starts runs for a while."""
        self.reread_settings_file()
        self.host.mode = mode
        restarted = self.new_plugin()
        mark = self.host.mark()

        async def start():
            self.clock.end = self.clock.now + 120
            try:
                try:
                    await restarted._main()
                except HorizonReached:
                    pass
                others = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
                await asyncio.gather(*others, return_exceptions=True)
            finally:
                self.clock.end = math.inf

        env.run(start())
        return restarted, mark

    def check_vpn_comes_back(self, mode):
        restarted, mark = self.restart(mode)
        ups = [c for c in self.host.ups_since(mark) if c.rc == 0]
        self.assertTrue(ups, "the VPN did not come back after the new start")
        self.assertIn(self.own, self.host.ifaces)
        st = self.status(restarted)
        self.assertIs(st["connected"], True)
        self.assertEqual(st["active_config"], self.home)
        self.assertIs(st["vpn_on"], True)

    def test_watchdog_brings_vpn_back_after_restart_in_gaming_mode(self):
        """SPEC-10.4: after a new start the watchdog brings the VPN up again (Gaming Mode)."""
        self.check_vpn_comes_back(GAMING_MODE)

    def test_watchdog_brings_vpn_back_after_restart_in_desktop_mode(self):
        """SPEC-10.4 (+SPEC-8.5: the same in Desktop Mode): the VPN comes back after a new start."""
        self.check_vpn_comes_back(DESKTOP_MODE)


if __name__ == "__main__":
    unittest.main()
