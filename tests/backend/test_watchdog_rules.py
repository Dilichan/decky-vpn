"""
Watchdog rules: SPEC-8.8, SPEC-15.5, SPEC-15.6, SPEC-15.8.

SPEC-8.8: the watchdog does not bring the tunnel up if, by the time of the
attempt, the switch is already off, the plugin is off, or another VPN is up.
"By the time of the attempt" is staged with the tunnel lock (the one vpn_up
uses; the watchdog reconnects under it, SPEC-8.5): the test holds the lock,
lets the watchdog run until it waits for it, changes the situation, lets go.
When the change is made by a plugin call (vpn_off, set_plugin_enabled), the
strict "no `up`" check applies only if the change has taken effect while the
watchdog still waits (read through get_status/get_plugin_enabled); if the
call itself queues behind the watchdog on the lock, the watchdog may still
connect first, and only the final state is checked.

SPEC-15.5 / 15.6: "no commands" means no _run() call, no interface scan and
no mode poll (the real _get_active_ifaces/_mode_evidence run `ip`, `wg show`
and `loginctl`), and nothing reaching the subprocess guard (env.BLOCKED_CALLS
— the tray agent is started with subprocess.Popen).

SPEC-15.8: Plugin._tray_should_run(mode).
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import asyncio
import unittest

from tests.support.fake_host import (
    DESKTOP_MODE, GAMING_MODE, HostTestCase, settle, watchdog_for,
)

WATCH = 600  # virtual seconds of watchdog activity to look at
NOTHING = {"commands": [], "interface_scans": 0, "mode_polls": 0}


class WatchdogRulesTest(HostTestCase):
    def setUp(self):
        super().setUp()
        self.home = self.add("home.conf")
        self.work = self.add("work.conf")


class NoConnectWhenNotWanted(WatchdogRulesTest):
    """SPEC-8.8 without a race: the situation is already so when the watchdog runs."""

    def watch(self, mark):
        for mode in (GAMING_MODE, DESKTOP_MODE):
            self.host.mode = mode
            self.run_watchdog(WATCH, dict(mode))
        self.assertEqual(self.host.ups_since(mark), [], "the watchdog brought a tunnel up")

    def test_switch_off(self):
        """SPEC-8.8: the switch is off (VPN turned off after a connect) -> no `up`."""
        self.connect(self.home)
        self.assertIs(env.run(self.plugin.vpn_off()).get("ok"), True)
        self.watch(self.host.mark())

    def test_plugin_off(self):
        """SPEC-8.8: the plugin is off -> no `up`."""
        self.connect(self.home)
        env.run(self.plugin.set_plugin_enabled(False))
        self.watch(self.host.mark())

    def test_foreign_vpn_up(self):
        """SPEC-8.8: the switch is on, the tunnel dropped, another VPN is up -> no `up`."""
        self.host.drop(self.connect(self.home))
        self.host.ifaces.add("amn0")
        self.watch(self.host.mark())
        self.assertEqual(self.host.touching("amn0"), [])


class ReconnectRace(WatchdogRulesTest):
    """SPEC-8.8: the watchdog has decided to reconnect and waits for the tunnel lock; then things change."""

    def setUp(self):
        super().setUp()
        self.own = self.connect(self.home)
        self.host.drop(self.own)  # dropped: the switch is on, the watchdog wants to reconnect
        self.mark = self.host.mark()

    def race(self, change, took_effect):
        """change() -> None or an awaitable (a plugin call, run concurrently); took_effect() -> bool."""
        lock = self.plugin._tunnel_lock  # env.make_plugin(): the lock vpn_up / vpn_down use
        found = {"task": None}

        async def scenario():
            await lock.acquire()
            try:
                watchdog = asyncio.ensure_future(
                    watchdog_for(self.plugin, self.clock, WATCH, dict(GAMING_MODE)))
                await settle()
                found["waiting"] = not watchdog.done()
                found["ups_while_held"] = self.host.ups_since(self.mark)
                pending = change()
                if pending is not None:
                    found["task"] = asyncio.ensure_future(pending)
                await settle()
                found["effective"] = await took_effect()
            finally:
                lock.release()
            if found["task"] is not None:
                found["result"] = await asyncio.wait_for(found["task"], 10)
            await watchdog

        env.run(scenario())
        self.assertEqual(found["ups_while_held"], [], "the watchdog ran `up` while the tunnel lock was held")
        self.assertTrue(found["waiting"], "precondition: the watchdog waits for the tunnel lock to reconnect")
        return found

    async def switch_is_off(self):
        try:
            st = await asyncio.wait_for(self.plugin.get_status(), 2)
        except asyncio.TimeoutError:
            return False
        return st.get("vpn_on") is False

    async def plugin_is_off(self):
        try:
            res = await asyncio.wait_for(self.plugin.get_plugin_enabled(), 2)
        except asyncio.TimeoutError:
            return False
        return res.get("enabled") is False

    async def always(self):
        return True

    def test_switch_turned_off_while_watchdog_waits(self):
        """SPEC-8.8: the switch is off by the time of the attempt -> no `up`; in the end the VPN is off."""
        found = self.race(lambda: self.plugin.vpn_off(), self.switch_is_off)
        if found["effective"]:
            self.assertEqual(self.host.ups_since(self.mark), [], "the watchdog reconnected after the switch went off")
        self.assertNotIn(self.own, self.host.ifaces)
        self.assertIs(self.status()["vpn_on"], False)

    def test_plugin_turned_off_while_watchdog_waits(self):
        """SPEC-8.8: the plugin is off by the time of the attempt -> no `up`; in the end no tunnel is up."""
        found = self.race(lambda: self.plugin.set_plugin_enabled(False), self.plugin_is_off)
        if found["effective"]:
            self.assertEqual(self.host.ups_since(self.mark), [], "the watchdog reconnected after the plugin went off")
        self.assertNotIn(self.own, self.host.ifaces)
        self.assertIs(env.run(self.plugin.get_plugin_enabled())["enabled"], False)

    def test_foreign_vpn_started_while_watchdog_waits(self):
        """SPEC-8.8: another VPN is up by the time of the attempt -> no `up`, and amn0 is not touched."""
        self.race(lambda: self.host.ifaces.add("amn0"), self.always)
        self.assertEqual(self.host.ups_since(self.mark), [], "the watchdog connected next to another VPN")
        self.assertNotIn(self.own, self.host.ifaces)
        self.assertEqual(self.host.touching("amn0"), [])


class QuietWhenOff(WatchdogRulesTest):
    """SPEC-15.5: switch off and no plugin tunnel -> _watchdog_tunnel_step() runs no command."""

    def assert_step_is_quiet(self):
        env.BLOCKED_CALLS.clear()
        mark = self.host.mark()
        for _ in range(3):
            env.run(self.plugin._watchdog_tunnel_step())
        self.assertEqual(self.host.activity_since(mark), NOTHING)
        self.assertEqual(env.BLOCKED_CALLS, [])

    def test_never_connected(self):
        """SPEC-15.5: fresh plugin with profiles, switch off."""
        self.assert_step_is_quiet()

    def test_without_profiles(self):
        """SPEC-15.5: no profiles at all."""
        self.fresh()
        self.assert_step_is_quiet()

    def test_after_vpn_down(self):
        """SPEC-15.5: after vpn_up + vpn_down."""
        self.connect(self.home)
        self.assertIs(env.run(self.plugin.vpn_down(self.home)).get("ok"), True)
        self.assert_step_is_quiet()

    def test_after_vpn_off(self):
        """SPEC-15.5: after vpn_on + vpn_off."""
        self.assertIs(env.run(self.plugin.vpn_on()).get("ok"), True)
        self.assertIs(env.run(self.plugin.vpn_off()).get("ok"), True)
        self.assert_step_is_quiet()

    def test_with_foreign_vpn_up(self):
        """SPEC-15.5: another VPN is up, but the switch is off and no plugin tunnel exists."""
        self.host.ifaces = {"amn0"}
        self.assert_step_is_quiet()

    def test_after_stepping_aside(self):
        """SPEC-15.5 after SPEC-15.4: once the plugin stepped aside, further passes are quiet while amn0 runs."""
        self.connect(self.home)
        self.host.ifaces.add("amn0")
        env.run(self.plugin._watchdog_tunnel_step())
        self.assertIs(self.status()["vpn_on"], False, "precondition: the plugin stepped aside (SPEC-15.4)")
        self.assert_step_is_quiet()

    def test_after_plugin_off_and_on(self):
        """SPEC-15.5 after SPEC-10.3: disabling and re-enabling leaves the switch off -> quiet."""
        self.connect(self.home)
        env.run(self.plugin.set_plugin_enabled(False))
        env.run(self.plugin.set_plugin_enabled(True))
        self.assert_step_is_quiet()


class DisabledPluginLoop(WatchdogRulesTest):
    """SPEC-15.6: with the plugin off, _vpn_watchdog() runs no commands: no mode poll, no scan, no tray."""

    def setUp(self):
        super().setUp()
        self.use_real_tray_agent()
        env.run(self.plugin.set_plugin_enabled(False))

    def use_real_tray_agent(self):
        """The class's _ensure_tray_agent (it must not start the agent); the socket server stays stubbed."""
        del self.plugin._ensure_tray_agent

    def assert_loop_is_quiet(self, *initial_mode):
        env.BLOCKED_CALLS.clear()
        mark = self.host.mark()
        self.run_watchdog(WATCH, *initial_mode)
        self.assertEqual(self.host.activity_since(mark), NOTHING)
        self.assertEqual(env.BLOCKED_CALLS, [], "a process was started (e.g. the tray agent)")

    def test_called_without_argument(self):
        """SPEC-15.6: _vpn_watchdog() without an argument does not even poll the mode."""
        self.assert_loop_is_quiet()

    def test_called_without_argument_in_desktop_mode(self):
        """SPEC-15.6: without an argument, in Desktop Mode: still nothing (no tray)."""
        self.host.mode = DESKTOP_MODE
        self.assert_loop_is_quiet()

    def test_started_in_gaming_mode(self):
        """SPEC-15.6: _vpn_watchdog(Gaming Mode evidence) runs no commands."""
        self.assert_loop_is_quiet(dict(GAMING_MODE))

    def test_started_in_desktop_mode(self):
        """SPEC-15.6: _vpn_watchdog(Desktop Mode evidence) runs no commands and starts no tray."""
        self.host.mode = DESKTOP_MODE
        self.assert_loop_is_quiet(dict(DESKTOP_MODE))

    def test_disabled_after_being_connected(self):
        """SPEC-15.6: after the plugin was on and connected, then turned off, the loop is quiet."""
        self.fresh()
        self.use_real_tray_agent()
        self.connect(self.add("home.conf"))
        env.run(self.plugin.set_plugin_enabled(False))
        self.assert_loop_is_quiet(dict(GAMING_MODE))
        self.host.mode = DESKTOP_MODE
        self.assert_loop_is_quiet(dict(DESKTOP_MODE))


class TrayShouldRun(WatchdogRulesTest):
    """SPEC-15.8: the Desktop Mode tray runs whenever the plugin is on."""

    def should_run(self, mode):
        return self.plugin._tray_should_run(dict(mode))

    def test_desktop_mode_plugin_on(self):
        """SPEC-15.8: Desktop Mode + plugin on -> True, whatever the VPN is doing."""
        self.assertIs(self.should_run(DESKTOP_MODE), True, "switch off")
        self.connect(self.home)
        self.assertIs(self.should_run(DESKTOP_MODE), True, "connected")
        self.host.drop("home")
        self.assertIs(self.should_run(DESKTOP_MODE), True, "switch on, tunnel dropped")
        self.host.ifaces.add("amn0")
        self.assertIs(self.should_run(DESKTOP_MODE), True, "another VPN up")

    def test_desktop_mode_without_profiles(self):
        """SPEC-15.8: Desktop Mode + plugin on -> True even without profiles."""
        self.fresh()
        self.assertIs(self.should_run(DESKTOP_MODE), True)

    def test_gaming_mode(self):
        """SPEC-15.8: Gaming Mode -> False (plugin on or off)."""
        self.assertIs(self.should_run(GAMING_MODE), False)
        self.connect(self.home)
        self.assertIs(self.should_run(GAMING_MODE), False)
        env.run(self.plugin.set_plugin_enabled(False))
        self.assertIs(self.should_run(GAMING_MODE), False)

    def test_plugin_off(self):
        """SPEC-15.8: plugin off -> False, also in Desktop Mode."""
        env.run(self.plugin.set_plugin_enabled(False))
        self.assertIs(self.should_run(DESKTOP_MODE), False)


if __name__ == "__main__":
    unittest.main()
