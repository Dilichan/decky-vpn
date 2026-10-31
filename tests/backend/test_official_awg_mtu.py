"""Runtime-only AWG MTU default, consistent with the desktop AmneziaVPN client."""
from tests.support import env  # noqa: F401 (import first)

import unittest
from decky_vpn_core import core
from tests.support.fake_host import AWG_CONF, WG_CONF, HostTestCase
from tests.support.fs_probes import wg_quick_entries


class AmneziaDefaultMtuTest(unittest.TestCase):
    def test_default_and_ipv6_routes(self):
        profile = AWG_CONF.replace('AllowedIPs = 0.0.0.0/0', 'AllowedIPs = 0.0.0.0/0, ::/0')
        runtime = core._awg_runtime_config(profile)
        self.assertEqual(runtime.count('MTU = 1376'), 1)
        self.assertIn('AllowedIPs = 0.0.0.0/0, ::/0', runtime)
        self.assertEqual(core._awg_runtime_config(runtime), runtime)

    def test_explicit_values_are_preserved(self):
        for mtu in (1280, 1376, 1420):
            with self.subTest(mtu=mtu):
                profile = AWG_CONF.replace('[Interface]\n', f'[Interface]\nMTU = {mtu}\n')
                self.assertEqual(core._awg_runtime_config(profile), profile)

    def test_wireguard_is_untouched(self):
        self.assertEqual(core._awg_runtime_config(WG_CONF), WG_CONF)

    def test_mtu_in_peer_section_does_not_override_interface_default(self):
        profile = AWG_CONF + '\nMTU = 1100\n'
        runtime = core._awg_runtime_config(profile)
        self.assertIn('[Interface]\nMTU = 1376\n', runtime)
        self.assertTrue(runtime.endswith('MTU = 1100\n'))


class TemporaryProfileTest(HostTestCase):
    def test_up_only_uses_default(self):
        saved = self.add('dacha.conf', AWG_CONF)
        res = env.run(self.plugin.vpn_up(saved))
        self.assertTrue(res['ok'], res)
        ups = [c for c in self.host.quick_calls if c.action == 'up']
        self.assertEqual(len(ups), 1)
        self.assertIn(('[interface]', 'mtu', '1376'), wg_quick_entries(ups[0].content))
        self.assertNotIn('MTU =', (core.CONFIGS_DIR / saved).read_text())
        res = env.run(self.plugin.vpn_down(saved))
        self.assertTrue(res['ok'], res)
        downs = [c for c in self.host.quick_calls if c.action == 'down']
        self.assertEqual(len(downs), 1)
        self.assertNotIn(('[interface]', 'mtu', '1376'), wg_quick_entries(downs[0].content))

    def test_user_defined_mtu_is_respected_during_connect(self):
        original = AWG_CONF.replace('[Interface]\n', '[Interface]\nMTU = 1280\n')
        saved = self.add('explicit.conf', original)
        result = env.run(self.plugin.vpn_up(saved))
        self.assertTrue(result['ok'], result)
        ups = [c for c in self.host.quick_calls if c.action == 'up']
        self.assertEqual(len(ups), 1)
        values = [v for sec, k, v in wg_quick_entries(ups[0].content)
                  if sec == '[interface]' and k == 'mtu']
        self.assertEqual(values, ['1280'])
        self.assertEqual((core.CONFIGS_DIR / saved).read_text(), original)


if __name__ == '__main__':
    unittest.main()
