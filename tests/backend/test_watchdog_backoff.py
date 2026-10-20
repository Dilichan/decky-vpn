"""
Watchdog auto-reconnect: SPEC-8.5 (tests/SPEC.md section 8).

After a failed attempt the next one is delayed exponentially (6 s, 12 s,
24 s ...) up to a 300 s ceiling; the counter resets after a successful
connection and when the Gaming/Desktop mode changes. Reconnecting works the
same in Gaming and in Desktop Mode. The attempts are the `wg-quick up` /
`awg-quick up` commands the watchdog runs: it brings the tunnel up under the
same lock as vpn_up (with a re-check, SPEC-8.8), not through the public
vpn_up().

Plugin._vpn_watchdog() runs on a virtual clock (tests/support/fake_host.py):
every sleep moves virtual time forward by exactly the requested amount, and
the loop is stopped once a time horizon is passed. The tunnel was connected
through the public vpn_up() and has dropped since; from then on the fake host
answers every `up` as scripted (connects or not) and records its virtual
time. A tunnel that connects stays up for UP_FOR seconds and drops again.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import asyncio
import math
import unittest

from tests.support.fake_host import (
    DESKTOP_MODE, GAMING_MODE, HostTestCase, VirtualClock, settle, watchdog_for,
)

BASE_DELAY = 6     # SPEC-8.5: 6 s, 12 s, 24 s, ...
DELAY_CAP = 300    # SPEC-8.5: ceiling
# The watchdog polls, so a retry can land somewhat after the exact delay.
# One base step of slack still tells 6 from 12 and 300 from 384.
SLACK = BASE_DELAY
UP_FOR = 90        # how long a successful reconnect stays up before dropping again


def expected_delay(consecutive_failures):
    return min(BASE_DELAY * 2 ** (consecutive_failures - 1), DELAY_CAP)


class WatchdogBackoff(HostTestCase):
    def setUp(self):
        super().setUp()
        self.start_mode = GAMING_MODE
        self.mode_changes = []  # (virtual time, mode) from that moment on
        self.host.mode = self._mode_now
        # The user connected once through the public API ...
        self.name = self.add("home.conf")
        self.iface = self.connect(self.name)
        # ... and the tunnel has dropped since.
        self.host.drop(self.iface)

    def _mode_now(self):
        mode = self.start_mode
        for when, changed in self.mode_changes:
            if self.clock.now >= when:
                mode = changed
        return mode

    # driver ---------------------------------------------------------------

    def drive(self, horizon, succeeds, on_attempt=None, start_mode=GAMING_MODE):
        """Run the watchdog for `horizon` virtual seconds; return the reconnect attempt times.

        succeeds(n) says whether the n-th attempt (1-based) connects;
        on_attempt(n, now) is called just before it is answered.
        """
        self.start_mode = start_mode
        first = len(self.host.ups())
        self.host.up_script = succeeds
        self.host.up_script_count = 0
        self.host.up_lifetime = UP_FOR
        self.host.on_up = on_attempt
        self.run_watchdog(horizon, dict(start_mode))
        return [c.at - VirtualClock.MONOTONIC_START for c in self.host.ups()[first:]]

    def assert_gap(self, gap, consecutive_failures, attempts):
        want = expected_delay(consecutive_failures)
        self.assertGreaterEqual(
            gap, want,
            f"retry after failure #{consecutive_failures} came after {gap:g} s, "
            f"expected >= {want} s; attempts at {attempts}")
        self.assertLess(
            gap, want + SLACK,
            f"retry after failure #{consecutive_failures} came after {gap:g} s, "
            f"expected ~{want} s; attempts at {attempts}")

    def assert_doubling(self, attempts):
        self.assertGreaterEqual(len(attempts), 9, f"too few reconnect attempts: {attempts}")
        for k, (a, b) in enumerate(zip(attempts, attempts[1:]), start=1):
            self.assert_gap(b - a, k, attempts)

    # tests ----------------------------------------------------------------

    def test_delay_doubles_from_6s_up_to_300s_cap(self):
        """SPEC-8.5: consecutive failures are retried after 6, 12, 24, 48, 96, 192, 300, 300 ... s."""
        self.assert_doubling(self.drive(horizon=1600, succeeds=lambda n: False))

    def test_same_backoff_in_desktop_mode(self):
        """SPEC-8.5: reconnecting works the same in Desktop Mode: 6, 12, 24 ... s, capped at 300 s."""
        self.assert_doubling(self.drive(horizon=1600, succeeds=lambda n: False, start_mode=DESKTOP_MODE))

    def test_successful_connection_resets_counter(self):
        """SPEC-8.5: after a success the next failure is again followed by the base 6 s delay."""
        # attempts 1-3 fail, 4 connects; the tunnel drops again and 5+ fail
        attempts = self.drive(horizon=400, succeeds=lambda n: n == 4)
        self.assertGreaterEqual(len(attempts), 6, f"too few reconnect attempts: {attempts}")
        for k in (1, 2, 3):  # the delay really was growing before the success
            self.assert_gap(attempts[k] - attempts[k - 1], k, attempts)
        self.assert_gap(attempts[5] - attempts[4], 1, attempts)

    def test_mode_change_resets_counter(self):
        """SPEC-8.5: Gaming -> Desktop and Desktop -> Gaming each reset the counter; attempts go on in Desktop Mode."""
        switches = []  # virtual seconds since start

        def on_attempt(n, now):
            # four failures in a row in each mode: the next delay would be 48 s, then 96 s
            if n in (4, 8):
                self.mode_changes.append((now + 1, DESKTOP_MODE if n == 4 else GAMING_MODE))
                switches.append(now + 1 - VirtualClock.MONOTONIC_START)

        attempts = self.drive(horizon=600, succeeds=lambda n: False, on_attempt=on_attempt)
        self.assertGreaterEqual(len(switches), 1, f"precondition: four attempts in Gaming Mode: {attempts}")
        to_desktop = switches[0]
        to_gaming = switches[1] if len(switches) > 1 else math.inf

        gaming = [t for t in attempts if t < to_desktop]
        self.assertEqual(len(gaming), 4, f"attempts: {attempts}")
        for k in (1, 2, 3):
            self.assert_gap(gaming[k] - gaming[k - 1], k, attempts)

        desktop = [t for t in attempts if to_desktop <= t < to_gaming]
        self.assertGreaterEqual(len(desktop), 2, f"no reconnects go on in Desktop Mode: {attempts}")
        self.assert_gap(desktop[1] - desktop[0], 1, attempts)  # reset by Gaming -> Desktop
        self.assertEqual(len(desktop), 4, f"attempts in Desktop Mode: {desktop}; all: {attempts}")
        for k in (2, 3):
            self.assert_gap(desktop[k] - desktop[k - 1], k, attempts)

        gaming_again = [t for t in attempts if t >= to_gaming]
        self.assertGreaterEqual(len(gaming_again), 3, f"no reconnects after returning to Gaming Mode: {attempts}")
        for k in (1, 2):  # reset by Desktop -> Gaming
            self.assert_gap(gaming_again[k] - gaming_again[k - 1], k, attempts)

    def test_reconnect_does_not_go_through_public_vpn_up(self):
        """SPEC-8.5: the watchdog brings the tunnel back without calling the public vpn_up()."""
        calls = []
        public_vpn_up = self.plugin.vpn_up

        async def spy(name, *args, **kwargs):
            calls.append(name)
            return await public_vpn_up(name, *args, **kwargs)

        self.plugin.vpn_up = spy
        attempts = self.drive(horizon=60, succeeds=lambda n: True)
        self.assertGreaterEqual(len(attempts), 1, "the watchdog did not reconnect the dropped tunnel")
        self.assertEqual(calls, [], "the watchdog reconnected through the public vpn_up()")
        self.assertIn(self.iface, self.host.ifaces)

    def test_reconnect_waits_for_the_tunnel_lock(self):
        """SPEC-8.5: the reconnect runs under the same lock as vpn_up — never while that lock is held."""
        lock = self.plugin._tunnel_lock  # env.make_plugin(): the lock _main() creates
        self.host.up_script = lambda n: True
        found = {}

        async def scenario():
            # precondition: this is the lock vpn_up waits for
            before = len(self.host.ups())
            await lock.acquire()
            try:
                probe = asyncio.ensure_future(self.plugin.vpn_up(self.name))
                await settle()
                found["vpn_up_waited"] = not probe.done() and len(self.host.ups()) == before
            finally:
                lock.release()
            found["probe"] = await probe
            self.host.drop(self.iface)  # dropped again: the watchdog has work to do

            before = len(self.host.ups())
            await lock.acquire()
            try:
                watchdog = asyncio.ensure_future(
                    watchdog_for(self.plugin, self.clock, 60, dict(GAMING_MODE)))
                await settle()
                found["ups_while_held"] = self.host.ups()[before:]
            finally:
                lock.release()
            await watchdog
            found["ups_after"] = self.host.ups()[before:]

        env.run(scenario())
        self.assertTrue(found["vpn_up_waited"],
                        "precondition: plugin._tunnel_lock (set by env.make_plugin) is not the lock vpn_up waits for")
        self.assertIs(found["probe"].get("ok"), True, f"precondition: vpn_up -> {found['probe']}")
        self.assertEqual(found["ups_while_held"], [],
                         "the watchdog ran `up` while the lock vpn_up uses was held")
        self.assertTrue(found["ups_after"], "the watchdog did not reconnect once the lock was free")
        self.assertIn(self.iface, self.host.ifaces)


if __name__ == "__main__":
    unittest.main()
