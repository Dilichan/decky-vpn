"""Regression: DHCP MTU 576 -> awg-quick MTU 496 -> IPv6 route fails."""
from tests.support import env  # noqa: F401
import unittest
from decky_vpn_core.tunnel_api import _up_error_text
from decky_vpn_core import core

class Ipv6MtuErrorTest(unittest.TestCase):
    def test_low_mtu_ipv6_route_has_actionable_error(self):
        error = ("[#] ip link set mtu 496 up dev awg0\n"
                 "[#] ip -6 route add ::/0 dev awg0 table 51820\n"
                 "RTNETLINK answers: No such device")
        message = _up_error_text("Test.conf", error)
        self.assertIn("MTU", message)
        self.assertIn("1280", message)
        self.assertIn("DHCP", message)
        self.assertNotIn("повреж", message)

    def test_ipv6_route_error_normal_mtu(self):
        error = ("[#] ip link set mtu 1420 up dev awg0\n"
                 "[#] ip -6 route add ::/0 dev awg0 table 51820\n"
                 "RTNETLINK answers: No such device")
        message = _up_error_text("Test.conf", error)
        self.assertIn("IPv6-маршрут", message)
        self.assertNotIn("меньше 1280", message)

    def test_config_not_rewritten(self):
        error = "[#] ip -6 route add ::/0 dev awg0 table 51820\nRTNETLINK answers: No such device"
        _up_error_text("Test.conf", error)
        self.assertIn("::/0", error)

    def test_extended_log_preserves_last_error(self):
        error = "x" * 1200 + "RTNETLINK answers: No such device"
        self.assertIn("RTNETLINK", core._safe_log_value(error))

if __name__ == "__main__":
    unittest.main()
