"""
get_status(): switch, selection, summary state and tunnel health —
SPEC-9 (keys), SPEC-9.4, SPEC-9.5, SPEC-9.6 (tests/SPEC.md section 9).

The host is simulated (tests/support/fake_host.py): for `home.conf` the
plugin's interface is `home` (SPEC-5.3); `host.ifaces = {...}` puts
interfaces up without the plugin's help. Tunnel health comes from
`wg show IFACE latest-handshakes` (`awg show ...` for AmneziaWG), whose
output per wg(8) is one `<public key>\\t<unix time>` line per peer, `0` =
no handshake yet. Plugin time runs on a virtual clock, so "the first 15 s"
is measured exactly.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import unittest

from tests.support.fake_host import AWG_CONF, PEER_PUBLIC_KEY, HostTestCase

STATUS_KEYS = {
    "connected", "active_config", "active_ifaces", "external_ifaces", "has_wg", "has_awg",
    "plugin_enabled", "vpn_on", "profile", "state",
}
OTHER_PEER = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="
NO_HANDSHAKE_WINDOW = 15  # SPEC-9.6: `connecting` for the first 15 s


class StatusTest(HostTestCase):
    def state(self):
        return self.status()["state"]

    def handshake(self, iface, *stamps, tool="wg", rc=0):
        """What `TOOL show IFACE latest-handshakes` prints: one `<key>\\t<stamp>` line per peer."""
        keys = [PEER_PUBLIC_KEY, OTHER_PEER]
        out = "\n".join(f"{keys[i]}\t{stamp}" for i, stamp in enumerate(stamps))
        self.host.handshakes[(tool, iface)] = (rc, out)

    def recent(self, seconds_ago=5):
        return int(self.clock.wall()) - seconds_ago


class Keys(StatusTest):
    def test_status_has_all_documented_keys(self):
        """SPEC-9: get_status() has connected, active_config, active_ifaces, external_ifaces, has_wg,
        has_awg, plugin_enabled, vpn_on, profile, state."""
        situations = {
            "no profiles": lambda: None,
            "profiles, off": lambda: self.add("home.conf"),
            "connected": lambda: self.connect(self.add("home.conf")),
            "blocked": lambda: (self.add("home.conf"), self.host.ifaces.add("amn0")),
        }
        for label, prepare in situations.items():
            with self.subTest(situation=label):
                self.fresh()
                prepare()
                st = self.status()
                self.assertLessEqual(STATUS_KEYS, set(st), f"missing keys: {STATUS_KEYS - set(st)}")


class SelectedProfile(StatusTest):
    def test_no_profiles(self):
        """SPEC-9.4: no profiles -> profile None."""
        self.assertIsNone(self.status()["profile"])

    def test_first_profile_when_nothing_chosen(self):
        """SPEC-9.4: no saved choice, no tunnel up -> the first profile of the list."""
        self.add("work.conf")
        home = self.add("home.conf")
        self.assertEqual(self.status()["profile"], home)

    def test_saved_choice(self):
        """SPEC-9.4: the saved choice (set_active_config) wins, even over a profile whose tunnel is up."""
        self.add("home.conf")
        work = self.add("work.conf")
        env.run(self.plugin.set_active_config(work))
        self.assertEqual(self.status()["profile"], work)
        self.host.ifaces = {"home"}
        self.assertEqual(self.status()["profile"], work)

    def test_profile_whose_tunnel_is_up(self):
        """SPEC-9.4: no valid saved choice -> the profile whose tunnel is up."""
        self.add("home.conf")
        work = self.add("work.conf")
        self.host.ifaces = {"work"}
        self.host.owned_ifaces = {"work"}
        self.assertEqual(self.status()["profile"], work, "nothing saved")
        env.run(self.plugin.set_active_config("gone.conf"))
        self.assertEqual(self.status()["profile"], work, "saved choice is not a profile")

    def test_saved_choice_that_is_not_a_profile(self):
        """SPEC-9.4: a saved choice that is not in the list, nothing up -> the first profile."""
        home = self.add("home.conf")
        self.add("work.conf")
        env.run(self.plugin.set_active_config("gone.conf"))
        self.assertEqual(self.status()["profile"], home)


class SwitchAndPluginFields(StatusTest):
    def test_vpn_on_is_the_switch(self):
        """SPEC-9.4: vpn_on is the VPN switch: off at first, on after vpn_on(), off after vpn_off()."""
        self.add("home.conf")
        self.assertIs(self.status()["vpn_on"], False)
        self.assertIs(env.run(self.plugin.vpn_on()).get("ok"), True)
        self.assertIs(self.status()["vpn_on"], True)
        self.assertIs(env.run(self.plugin.vpn_off()).get("ok"), True)
        self.assertIs(self.status()["vpn_on"], False)

    def test_plugin_enabled_is_the_setting(self):
        """SPEC-9.4: plugin_enabled is the plugin setting."""
        self.add("home.conf")
        self.assertIs(self.status()["plugin_enabled"], True)
        env.run(self.plugin.set_plugin_enabled(False))
        self.assertIs(self.status()["plugin_enabled"], False)
        env.run(self.plugin.set_plugin_enabled(True))
        self.assertIs(self.status()["plugin_enabled"], True)


class SummaryState(StatusTest):
    """SPEC-9.5: the first matching rule from the top wins."""

    def test_plugin_tunnel_up_and_plugin_on(self):
        """SPEC-9.5 rule 1: plugin tunnel up + plugin on -> health state, before every other rule."""
        home = self.add("home.conf")
        self.connect(home)
        self.assertEqual(self.state(), "connected")
        self.host.ifaces.add("amn0")  # would be `blocked` further down
        self.assertEqual(self.state(), "connected")

    def test_plugin_tunnel_up_with_switch_off(self):
        """SPEC-9.5 rule 1 does not depend on the switch: a plugin tunnel that is up -> health state."""
        self.add("home.conf")
        self.host.ifaces = {"home"}
        self.host.owned_ifaces = {"home"}
        self.handshake("home", self.recent())
        st = self.status()
        self.assertIs(st["vpn_on"], False, "precondition")
        self.assertEqual(st["state"], "connected")

    def test_no_profiles(self):
        """SPEC-9.5 rule 2: no profiles -> no_profiles, also with the plugin off or another VPN up."""
        self.assertEqual(self.state(), "no_profiles")
        self.host.ifaces = {"amn0"}
        self.assertEqual(self.state(), "no_profiles")
        env.run(self.plugin.set_plugin_enabled(False))
        self.assertEqual(self.state(), "no_profiles")

    def test_disabled(self):
        """SPEC-9.5 rule 3: profiles, plugin off -> disabled (before blocked, and a tunnel does not count)."""
        self.add("home.conf")
        env.run(self.plugin.set_plugin_enabled(False))
        self.assertEqual(self.state(), "disabled")
        self.host.ifaces = {"amn0"}
        self.assertEqual(self.state(), "disabled")
        self.host.ifaces = {"home"}  # a plugin interface up while the plugin is off
        self.assertEqual(self.state(), "disabled")

    def test_blocked(self):
        """SPEC-9.5 rule 4: another VPN up -> blocked, with the switch off or on (before reconnecting)."""
        home = self.add("home.conf")
        self.host.ifaces = {"amn0"}
        self.assertEqual(self.state(), "blocked")
        self.host.ifaces = set()
        self.host.drop(self.connect(home))  # switch on, tunnel dropped
        self.host.ifaces.add("amn0")
        self.assertEqual(self.state(), "blocked")

    def test_reconnecting(self):
        """SPEC-9.5 rule 5: switch on, no tunnel -> reconnecting."""
        home = self.add("home.conf")
        self.host.drop(self.connect(home))
        self.assertEqual(self.state(), "reconnecting")

    def test_off(self):
        """SPEC-9.5 rule 6: otherwise -> off (fresh, after vpn_down, after vpn_off)."""
        home = self.add("home.conf")
        self.assertEqual(self.state(), "off")
        self.connect(home)
        self.assertIs(env.run(self.plugin.vpn_down(home)).get("ok"), True)
        self.assertEqual(self.state(), "off")
        self.connect(home)
        self.assertIs(env.run(self.plugin.vpn_off()).get("ok"), True)
        self.assertEqual(self.state(), "off")


class TunnelHealth(StatusTest):
    def setUp(self):
        super().setUp()
        self.home = self.add("home.conf")

    def state_at(self, offset, since):
        self.clock.now = since + offset
        return self.state()

    def test_handshake_seen_is_connected(self):
        """SPEC-9.6: latest handshake time > 0 -> connected (a recent one, an old one, any)."""
        up_at = self.clock.now
        self.connect(self.home)
        for stamp in (self.recent(), self.recent(3600), 1):
            with self.subTest(stamp=stamp):
                self.handshake("home", stamp)
                for offset in (0, 5, NO_HANDSHAKE_WINDOW + 1, 600):
                    self.assertEqual(self.state_at(offset, up_at), "connected", f"{offset} s after up")

    def test_no_handshake_is_connecting_then_no_response(self):
        """SPEC-9.6: stamp 0 -> connecting for the first 15 s after the plugin brought the tunnel up, then no_response."""
        self.handshake("home", 0)
        up_at = self.clock.now
        self.connect(self.home)
        for offset in (0, 10, NO_HANDSHAKE_WINDOW - 1):
            self.assertEqual(self.state_at(offset, up_at), "connecting", f"{offset} s after up")
        for offset in (NO_HANDSHAKE_WINDOW + 1, 60, 3600):
            self.assertEqual(self.state_at(offset, up_at), "no_response", f"{offset} s after up")

    def test_handshake_arriving_later(self):
        """SPEC-9.6: once the server answers (stamp > 0) the state is connected, also after no_response."""
        self.handshake("home", 0)
        up_at = self.clock.now
        self.connect(self.home)
        self.assertEqual(self.state_at(NO_HANDSHAKE_WINDOW + 5, up_at), "no_response")
        self.handshake("home", self.recent(1))
        self.assertEqual(self.state_at(NO_HANDSHAKE_WINDOW + 6, up_at), "connected")

    def test_window_restarts_when_the_plugin_brings_the_tunnel_up_again(self):
        """SPEC-9.6: the 15 s count from the moment the plugin brought the tunnel up — each time."""
        self.handshake("home", 0)
        first_up = self.clock.now
        self.connect(self.home)
        self.assertEqual(self.state_at(NO_HANDSHAKE_WINDOW + 5, first_up), "no_response")
        self.assertIs(env.run(self.plugin.vpn_down(self.home)).get("ok"), True)
        self.clock.advance(100)
        second_up = self.clock.now
        self.connect(self.home)
        self.handshake("home", 0)
        self.assertEqual(self.state_at(5, second_up), "connecting")
        self.assertEqual(self.state_at(NO_HANDSHAKE_WINDOW + 1, second_up), "no_response")

    def test_window_starts_when_the_plugin_first_sees_the_tunnel(self):
        """SPEC-9.6: a marked tunnel from before a plugin restart counts from first sight."""
        self.host.ifaces = {"home"}  # already up (e.g. before a plugin restart)
        self.host.owned_ifaces = {"home"}
        self.handshake("home", 0)
        self.clock.advance(100)       # up for a while, nobody asked
        seen_at = self.clock.now
        self.assertEqual(self.state_at(0, seen_at), "connecting")
        self.assertEqual(self.state_at(NO_HANDSHAKE_WINDOW - 1, seen_at), "connecting")
        self.assertEqual(self.state_at(NO_HANDSHAKE_WINDOW + 1, seen_at), "no_response")

    def test_no_data_is_connected(self):
        """SPEC-9.6: the command failed or printed nothing -> connected (no claim of an error without data)."""
        up_at = self.clock.now
        self.connect(self.home)
        for label, (rc, out) in {"failed": (1, ""), "empty": (0, ""), "blank": (0, "\n")}.items():
            with self.subTest(output=label):
                self.host.handshakes[("wg", "home")] = (rc, out)
                self.host.handshakes[("awg", "home")] = (rc, out)
                for offset in (0, NO_HANDSHAKE_WINDOW + 1, 3600):
                    self.assertEqual(self.state_at(offset, up_at), "connected", f"{offset} s after up")

    def test_wireguard_profile_asks_wg(self):
        """SPEC-9.6: a WireGuard tunnel's handshake comes from `wg show IFACE latest-handshakes`."""
        self.handshake("home", 0, tool="wg")
        self.handshake("home", tool="awg", rc=1)  # awg does not know this interface
        up_at = self.clock.now
        self.connect(self.home)
        self.assertEqual(self.state_at(5, up_at), "connecting")
        self.assertEqual(self.state_at(NO_HANDSHAKE_WINDOW + 1, up_at), "no_response")
        asked = [c for c in self.host.commands if c[-3:] == ["show", "home", "latest-handshakes"]]
        self.assertTrue(asked and all(c[0].rsplit("/", 1)[-1] == "wg" for c in asked), asked)

    def test_amneziawg_profile_asks_awg(self):
        """SPEC-9.6: an AmneziaWG tunnel's handshake comes from `awg show IFACE latest-handshakes`."""
        awg = self.add("awghome.conf", AWG_CONF)
        self.handshake("awghome", 0, tool="awg")
        self.handshake("awghome", tool="wg", rc=1)  # wg does not know an amneziawg interface
        up_at = self.clock.now
        self.connect(awg)
        self.assertEqual(self.state_at(5, up_at), "connecting")
        self.assertEqual(self.state_at(NO_HANDSHAKE_WINDOW + 1, up_at), "no_response")
        asked = [c for c in self.host.commands if c[-3:] == ["show", "awghome", "latest-handshakes"]]
        self.assertTrue(asked and all(c[0].rsplit("/", 1)[-1] == "awg" for c in asked), asked)

    def test_latest_of_several_peers(self):
        """SPEC-9.6: the latest handshake is the newest line: one peer answered (first or second line, a
        recent or an old time) -> connected; no peer answered -> no_response after the 15 s. Each case on a
        tunnel the plugin has just brought up: after the first handshake seen on a kernel interface the plugin
        asks `wg show` again only once it brings the interface up again (or the interface is a new one)."""
        cases = (((0, self.recent()), "connected"), ((self.recent(), 0), "connected"),
                 ((0, 0), "no_response"), ((self.recent(7200), 0), "connected"))
        for stamps, expected in cases:
            with self.subTest(stamps=stamps):
                if "home" in self.host.ifaces:
                    self.assertIs(env.run(self.plugin.vpn_down(self.home)).get("ok"), True, "precondition: vpn_down")
                self.handshake("home", *stamps)
                up_at = self.clock.now
                self.connect(self.home)
                self.assertEqual(self.state_at(NO_HANDSHAKE_WINDOW + 1, up_at), expected)


if __name__ == "__main__":
    unittest.main()
