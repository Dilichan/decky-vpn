from tests.support import env  # noqa: F401

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from decky_vpn_core import desktop_launcher


class DesktopLauncherTests(unittest.TestCase):
    def test_replaces_old_menu_link_and_creates_desktop_shortcut(self):
        plugin = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            desktop = home / "Рабочий стол"
            extra = home / "session-data"
            menu = home / ".local/share/applications" / desktop_launcher.LAUNCHER
            menu.parent.mkdir(parents=True)
            menu.symlink_to(plugin / "assets" / desktop_launcher.LAUNCHER)
            with patch.dict(os.environ, {"XDG_DATA_HOME": str(extra)}), \
                    patch.object(desktop_launcher, "_user_command", return_value=str(desktop)), \
                    patch.object(desktop_launcher.shutil, "which", return_value=None):
                desktop_launcher.install_launchers(plugin, home)
                desktop_launcher.install_launchers(plugin, home)
            for launcher in (menu, desktop / desktop_launcher.LAUNCHER,
                             extra / "applications" / desktop_launcher.LAUNCHER):
                self.assertTrue(launcher.is_file())
                self.assertFalse(launcher.is_symlink())
                self.assertEqual(launcher.stat().st_mode & 0o777, 0o755)
                entry = launcher.read_text()
                self.assertIn("Categories=Network;", entry)
                icon = plugin / "assets" / "decky-vpn.svg"
                self.assertIn(f"Icon={icon}\n", entry)
                self.assertTrue(icon.is_file())

    def test_home_is_not_used_as_a_desktop_directory(self):
        plugin = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary)
            with patch.object(desktop_launcher, "_session_data_home", return_value=""), \
                    patch.object(desktop_launcher, "_user_command", return_value=str(home)), \
                    patch.object(desktop_launcher.shutil, "which", return_value=None):
                desktop_launcher.install_launchers(plugin, home)
            self.assertFalse((home / desktop_launcher.LAUNCHER).exists())
