"""
Tray bridge protocol: SPEC-11.1 ... SPEC-11.8 (tests/SPEC.md section 11).

Plugin._handle_tray_client(reader, writer) speaks JSON lines: one line per
request, one line per response, until the client closes the connection. The
client side is a real asyncio.StreamReader fed with feed_data()/feed_eof()
(default 64 KiB limit, as asyncio.start_unix_server would create it) and a
writer that captures the bytes.

The tray's actions follow the user-level switch (section 15): select_config
behaves like select_profile, toggle like vpn_off()/vpn_on(), disable_plugin
like set_plugin_enabled(False). The host is simulated with wg-quick(8)
semantics (tests/support/fake_host.py); for `home.conf` the plugin's
interface is `home` (SPEC-5.3).
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import asyncio
import json
import os
import struct
import tempfile
from pathlib import Path
import unittest
from unittest.mock import AsyncMock, Mock, patch

from decky_vpn_core import core
from tests.support.fake_host import GAMING_MODE, WG_CONF, HostTestCase

KIB = 1024


def line(obj):
    return (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")


def log_line_of_size(total_bytes):
    """A valid `log` request whose line is exactly `total_bytes` long, newline included."""
    request = {"action": "log", "event": "pad", "details": {"pad": ""}}
    request["details"]["pad"] = "A" * (total_bytes - len(line(request)))
    data = line(request)
    assert len(data) == total_bytes
    return data


class FakeWriter:
    def __init__(self):
        self.data = bytearray()
        self.closed = False

    def write(self, chunk):
        self.data += chunk

    def writelines(self, chunks):
        for chunk in chunks:
            self.write(chunk)

    async def drain(self):
        return None

    def close(self):
        self.closed = True

    def is_closing(self):
        return self.closed

    async def wait_closed(self):
        return None

    def can_write_eof(self):
        return False

    def get_extra_info(self, name, default=None):
        return self if name == "socket" else default

    def getsockopt(self, *_):
        return struct.pack("3i", 123, os.getuid(), os.getgid())


class TrayBridgeTest(HostTestCase):
    def talk(self, *chunks, limit=None):
        """Send raw request bytes, close the client side, return the parsed response lines."""
        async def session():
            reader = asyncio.StreamReader() if limit is None else asyncio.StreamReader(limit=limit)
            for chunk in chunks:
                reader.feed_data(chunk)
            reader.feed_eof()
            writer = FakeWriter()
            await asyncio.wait_for(self.plugin._handle_tray_client(reader, writer), timeout=10)
            return bytes(writer.data)

        text = env.run(session()).decode("utf-8")
        if text:
            self.assertTrue(text.endswith("\n"), f"response is not a complete line: {text[-80:]!r}")
        responses = [json.loads(raw) for raw in text.splitlines()]
        for response in responses:
            self.assertIsInstance(response, dict)
        return responses

    def ask(self, request):
        """One request on its own connection -> its one response."""
        responses = self.talk(line(request))
        self.assertEqual(len(responses), 1, responses)
        return responses[0]

    def selected(self):
        return self.status()["profile"]


class Framing(TrayBridgeTest):
    def test_one_response_line_per_request_until_client_closes(self):
        """SPEC-11: several requests on one connection get one response line each, in order."""
        responses = self.talk(
            line({"action": "log", "event": "first"}),
            line({"action": "no-such-action"}),
            line({"action": "status"}),
        )
        self.assertEqual(len(responses), 3, responses)
        self.assertEqual(responses[0], {"ok": True})
        self.assertIs(responses[1].get("ok"), False)
        self.assertIs(responses[2].get("ok"), True)


class UnknownAction(TrayBridgeTest):
    def test_unknown_action(self):
        """SPEC-11.1: {"ok": False, "error": "unknown action: <action>"}."""
        for action in ("frobnicate", "подключить"):
            with self.subTest(action=action):
                self.assertEqual(self.talk(line({"action": action})),
                                 [{"ok": False, "error": f"unknown action: {action}"}])

    def test_quit_tray_is_an_unknown_action(self):
        """SPEC-11.1: there is no quit_tray action any more; it is answered like any unknown action."""
        self.assertEqual(self.talk(line({"action": "quit_tray"})),
                         [{"ok": False, "error": "unknown action: quit_tray"}])


class TooLarge(TrayBridgeTest):
    TOO_LARGE = {"ok": False, "error": "request too large"}

    def test_line_longer_than_64k_is_rejected(self):
        """SPEC-11.2: a line longer than 64 KiB -> {"ok": False, "error": "request too large"}."""
        for total in (64 * KIB + 2, 200 * KIB):  # 64 KiB + 1 byte of payload, and far beyond
            with self.subTest(line_bytes=total):
                responses = self.talk(log_line_of_size(total))
                self.assertGreaterEqual(len(responses), 1, "no response to an oversized request")
                self.assertEqual(responses[0], self.TOO_LARGE)

    def test_limit_is_enforced_even_with_a_roomier_reader(self):
        """SPEC-11.2: the 64 KiB rule is the handler's own, not an accident of the reader's buffer size."""
        responses = self.talk(log_line_of_size(64 * KIB + 2), limit=1024 * KIB)
        self.assertGreaterEqual(len(responses), 1, "no response to an oversized request")
        self.assertEqual(responses[0], self.TOO_LARGE)

    def test_line_just_under_64k_is_served(self):
        """SPEC-11.2 boundary: 64 KiB including the newline is not "longer than 64 KiB"."""
        self.assertEqual(self.talk(log_line_of_size(64 * KIB)), [{"ok": True}])


class InvalidJson(TrayBridgeTest):
    def test_invalid_json_is_answered_and_connection_survives(self):
        """SPEC-11.3: invalid JSON -> ok False, and the next request on the same connection is served."""
        bad = [b"this is not json\n", b'{"action": "status"\n', b"\xff\xfe{}\n"]
        chunks = []
        for chunk in bad:
            chunks += [chunk, line({"action": "log", "event": "after-bad-line"})]
        responses = self.talk(*chunks)
        self.assertEqual(len(responses), 2 * len(bad), responses)
        for i in range(len(bad)):
            with self.subTest(bad=bad[i]):
                self.assertIs(responses[2 * i].get("ok"), False)
                self.assertEqual(responses[2 * i + 1], {"ok": True})


class LogAction(TrayBridgeTest):
    def test_log_requests_are_acknowledged(self):
        """SPEC-11.4: {"action": "log", ...} -> {"ok": True}."""
        requests = [
            {"action": "log"},
            {"action": "log", "event": "agent.start"},
            {"action": "log", "event": "menu.open", "details": {"state": "Подключено", "selected": "home.conf"}},
            {"action": "log", "event": "odd", "details": "not a dict"},
        ]
        for request in requests:
            with self.subTest(request=request):
                self.assertEqual(self.talk(line(request)), [{"ok": True}])

    def test_log_with_arbitrary_detail_keys_is_acknowledged(self):
        """SPEC-11.4: the "..." of a log request is free-form, detail keys included."""
        request = {"action": "log", "event": "x", "details": {"event": "nested", "action": "status", "ok": False}}
        self.assertEqual(self.talk(line(request)), [{"ok": True}])


class StatusAction(TrayBridgeTest):
    def check_status_response(self):
        response = self.ask({"action": "status"})
        self.assertIs(response.get("ok"), True, response)
        for key in ("configs", "selected", "status", "plugin_enabled"):
            self.assertIn(key, response)
        self.assertEqual(response["status"], self.status())
        self.assertEqual(response["selected"], response["status"]["profile"])
        self.assertEqual(sorted(response["configs"]), env.run(self.plugin.list_configs()))  # the profiles
        self.assertIs(response["plugin_enabled"], env.run(self.plugin.get_plugin_enabled())["enabled"])
        return response

    def test_status_without_profiles(self):
        """SPEC-11.5: ok True with configs, selected, status (= get_status()), plugin_enabled."""
        response = self.check_status_response()
        self.assertEqual(response["configs"], [])
        self.assertIs(response["plugin_enabled"], True)  # default, SPEC-10.1

    def test_status_reports_configs_and_selection(self):
        """SPEC-11.5: selected == status["profile"], also after a selection and while connected."""
        home, work = self.add("home.conf"), self.add("work.conf")
        self.assertEqual(self.check_status_response()["selected"], home)  # first by list, SPEC-9.4
        env.run(self.plugin.set_active_config(work))
        self.assertEqual(self.check_status_response()["selected"], work)
        self.connect(home)
        response = self.check_status_response()
        self.assertIs(response["status"]["connected"], True)
        self.assertEqual(response["selected"], response["status"]["profile"])

    def test_status_reports_plugin_disabled(self):
        """SPEC-11.5: plugin_enabled follows set_plugin_enabled."""
        self.add("home.conf")
        env.run(self.plugin.set_plugin_enabled(False))
        self.assertIs(self.check_status_response()["plugin_enabled"], False)


class SelectConfig(TrayBridgeTest):
    def test_select_config_with_unknown_name_fails_and_keeps_selection(self):
        """SPEC-11.6: select_config with a name that is not a saved config -> ok False, selection kept."""
        home = self.add("home.conf")
        self.add("work.conf")
        env.run(self.plugin.set_active_config(home))
        outside = core.CONFIGS_DIR.parent / "outside.conf"
        outside.write_text(WG_CONF)
        self.addCleanup(lambda: outside.unlink(missing_ok=True))
        for name in ("nope.conf", "../outside.conf", str(outside), "/etc/passwd", ""):
            with self.subTest(name=name):
                response = self.ask({"action": "select_config", "name": name})
                self.assertIs(response.get("ok"), False, response)
                self.assertEqual(self.selected(), home)

    def test_select_config_uses_only_base_name(self):
        """SPEC-11.6: only the base part of the name is used."""
        home = self.add("home.conf")
        work = self.add("work.conf")
        env.run(self.plugin.set_active_config(work))
        response = self.ask({"action": "select_config", "name": "../../elsewhere/" + home})
        self.assertIs(response.get("ok"), True, response)
        self.assertEqual(self.selected(), home)

    def test_select_config_with_vpn_off_only_selects(self):
        """SPEC-11.6 -> SPEC-15.3: with the switch off it only selects: switched False, no tunnel commands."""
        self.add("home.conf")
        work = self.add("work.conf")
        mark = self.host.mark()
        response = self.ask({"action": "select_config", "name": work})
        self.assertIs(response.get("ok"), True, response)
        self.assertIs(response.get("switched"), False, response)
        self.assertEqual(self.selected(), work)
        self.assertEqual(self.host.tunnel_commands(mark), [])
        self.assertEqual(self.host.ifaces, set())

    def test_select_config_with_vpn_on_switches_the_tunnel(self):
        """SPEC-11.6 -> SPEC-15.3: with the switch on the tunnel moves to the new profile (switched True)."""
        home = self.add("home.conf")
        work = self.add("work.conf")
        self.connect(home)
        response = self.ask({"action": "select_config", "name": work})
        self.assertIs(response.get("ok"), True, response)
        self.assertIs(response.get("switched"), True, response)
        self.assertEqual(self.host.ifaces, {"work"})
        self.assertEqual(self.selected(), work)

    def test_select_config_that_fails_restores_previous_profile(self):
        """SPEC-11.6 -> SPEC-15.3: the new profile does not connect -> ok False, restored = previous one."""
        home = self.add("home.conf")
        work = self.add("work.conf")
        self.connect(home)
        self.host.fail_up = {"work"}
        response = self.ask({"action": "select_config", "name": work})
        self.assertIs(response.get("ok"), False, response)
        self.assertEqual(response.get("restored"), home, response)
        self.assertEqual(self.host.ifaces, {"home"})
        self.assertEqual(self.selected(), home)


class ImportConfig(TrayBridgeTest):
    def import_config(self):
        with tempfile.TemporaryDirectory(dir=core.CONFIGS_DIR.parent) as directory:
            source = Path(directory) / "new profile.conf"
            source.write_text(WG_CONF)
            return self.ask({"action": "import_config", "path": str(source)})

    def test_import_selects_saved_profile_when_vpn_is_off(self):
        original = self.add("original.conf")
        env.run(self.plugin.set_active_config(original))
        response = self.import_config()
        self.assertTrue(response["ok"], response)
        self.assertEqual(response["name"], "new_profile.conf")
        self.assertEqual(response["state"]["selected"], response["name"])
        self.assertIn(response["name"], response["state"]["configs"])
        self.assertFalse(response["state"]["status"]["vpn_on"])

    def test_import_leaves_current_connection_in_place(self):
        home = self.add("home.conf")
        self.connect(home)
        mark = self.host.mark()
        response = self.import_config()
        self.assertTrue(response["ok"], response)
        self.assertEqual(response["state"]["selected"], home)
        self.assertIn(response["name"], response["state"]["configs"])
        self.assertEqual(self.host.ifaces, {"home"})
        self.assertEqual(self.host.tunnel_commands(mark), [])

    def test_relative_file_path_is_rejected(self):
        result = self.ask({"action": "import_config", "path": "profile.conf"})
        self.assertFalse(result["ok"])
        self.assertEqual(self.status()["state"], "no_profiles")


class DeleteConfig(TrayBridgeTest):
    def test_deleting_connected_profile_updates_the_tray_and_stops_its_tunnel(self):
        home, work = self.add("home.conf"), self.add("work.conf")
        self.connect(home)
        response = self.ask({"action": "delete_config", "name": home})
        self.assertTrue(response["ok"], response)
        self.assertEqual(response["state"], self.ask({"action": "status"}))
        self.assertEqual(response["state"]["configs"], [work])
        self.assertFalse(response["state"]["status"]["vpn_on"])
        self.assertEqual(self.host.ifaces, set())

    def test_deleting_inactive_profile_leaves_connected_profile_running(self):
        home, work = self.add("home.conf"), self.add("work.conf")
        self.connect(home)
        for name in ("../" + home, "missing.conf"):
            self.assertFalse(self.ask({"action": "delete_config", "name": name})["ok"])
        response = self.ask({"action": "delete_config", "name": work})
        self.assertTrue(response["ok"], response)
        self.assertEqual(response["state"]["configs"], [home])
        self.assertEqual(self.host.ifaces, {"home"})


class Toggle(TrayBridgeTest):
    def toggle(self):
        response = self.ask({"action": "toggle"})
        self.assertIn("ok", response)
        self.assertIn("state", response, response)
        # "state" is what a `status` request answers right afterwards
        self.assertEqual(response["state"], self.ask({"action": "status"}))
        return response

    def test_toggle_turns_vpn_on_for_selected_profile(self):
        """SPEC-11.7: switch off, no tunnel -> like vpn_on() for the selected profile."""
        self.add("home.conf")
        work = self.add("work.conf")
        env.run(self.plugin.set_active_config(work))
        response = self.toggle()
        self.assertIs(response["ok"], True, response)
        self.assertEqual(self.host.ifaces, {"work"})
        self.assertIs(response["state"]["status"]["vpn_on"], True)
        self.assertEqual(response["state"]["selected"], work)

    def test_toggle_turns_connected_vpn_off(self):
        """SPEC-11.7: switch on and tunnel up -> like vpn_off(): the tunnel goes down, the switch off."""
        home = self.add("home.conf")
        self.connect(home)
        response = self.toggle()
        self.assertIs(response["ok"], True, response)
        self.assertEqual(self.host.ifaces, set())
        self.assertIs(response["state"]["status"]["vpn_on"], False)

    def test_toggle_while_reconnecting_turns_vpn_off(self):
        """SPEC-11.7: switch on but the tunnel dropped -> like vpn_off(), not another connect."""
        home = self.add("home.conf")
        self.host.drop(self.connect(home))
        mark = self.host.mark()
        response = self.toggle()
        self.assertIs(response["ok"], True, response)
        self.assertEqual(self.host.ups_since(mark), [])
        self.assertIs(response["state"]["status"]["vpn_on"], False)
        self.run_watchdog(600, dict(GAMING_MODE))
        self.assertEqual(self.host.ups_since(mark), [], "the watchdog reconnected after toggle turned the VPN off")

    def test_toggle_with_tunnel_up_and_switch_off_takes_it_down(self):
        """SPEC-11.7: a plugin tunnel that is up counts even with the switch off -> like vpn_off()."""
        self.add("home.conf")
        self.host.ifaces = {"home"}  # the plugin's interface (SPEC-5.3), not brought up by this instance
        self.host.owned_ifaces = {"home"}
        response = self.toggle()
        self.assertIs(response["ok"], True, response)
        self.assertEqual(self.host.ifaces, set())

    def test_toggle_blocked_by_foreign_vpn_reports_error(self):
        """SPEC-11.7: like vpn_on(), which fails while another VPN is up: ok False, an error, the state."""
        self.add("home.conf")
        self.host.ifaces = {"amn0"}
        mark = self.host.mark()
        response = self.toggle()
        self.assertIs(response["ok"], False, response)
        self.assert_russian(response.get("error"))
        self.assertEqual(self.host.ups_since(mark), [])
        self.assert_untouched("amn0")
        self.assertIs(response["state"]["status"]["vpn_on"], False)

    def test_toggle_without_profiles_reports_error(self):
        """SPEC-11.7: like vpn_on() without profiles: ok False with an error, no tunnel commands."""
        response = self.toggle()
        self.assertIs(response["ok"], False, response)
        self.assertTrue(response.get("error"), response)
        self.assertEqual(self.host.tunnel_commands(), [])


class DisablePlugin(TrayBridgeTest):
    def test_disable_plugin_acts_like_set_plugin_enabled_false(self):
        """SPEC-11.8: disable_plugin -> {"ok": True, ...}; tunnel down, amn0 untouched, switch and plugin off."""
        home = self.add("home.conf")
        own = self.connect(home)
        self.host.ifaces.add("amn0")
        response = self.ask({"action": "disable_plugin"})
        self.assertIs(response.get("ok"), True, response)
        self.assertNotIn(own, self.host.ifaces, "the plugin's tunnel was left up")
        self.assert_untouched("amn0")
        self.assertIs(env.run(self.plugin.get_plugin_enabled())["enabled"], False)
        self.assertIs(self.status()["vpn_on"], False)

    def test_vpn_stays_off_after_reenabling(self):
        """The desktop launcher restores the tray without starting a tunnel."""
        home = self.add("home.conf")
        self.connect(home)
        self.assertIs(self.ask({"action": "disable_plugin"}).get("ok"), True)
        mark = self.host.mark()
        for _ in range(2):
            self.assertEqual(self.ask({"action": "enable_plugin"}), {"ok": True, "enabled": True})
        self.assertEqual(self.selected(), home)
        self.run_watchdog(600, dict(GAMING_MODE))
        self.assertEqual(self.host.ups_since(mark), [])
        self.assertIs(self.status()["connected"], False)


class TrayPermissions(TrayBridgeTest):
    def test_other_local_users_cannot_read_or_control_the_plugin(self):
        peer = Mock()
        peer.getsockopt.return_value = struct.pack("3i", 123, 1001, 1001)
        with env.patched("_desktop_uid", lambda: 1000), patch.object(FakeWriter, "get_extra_info", return_value=peer):
            for action in ("status", "toggle", "select_config", "import_config", "delete_config", "enable_plugin", "disable_plugin",
                           "check_updates", "install_update", "log"):
                self.assertEqual(self.ask({"action": action}), {"ok": False, "error": "Нет доступа к Decky VPN."})

    def test_the_desktop_user_and_root_can_install_from_the_tray_socket(self):
        peer = Mock()
        request = {"action": "install_update", "version": "1.4.0"}
        install = AsyncMock(return_value={"ok": True})
        with env.patched("_desktop_uid", lambda: 1000), \
                patch.object(FakeWriter, "get_extra_info", return_value=peer), \
                patch.object(self.plugin, "install_update", install):
            peer.getsockopt.return_value = struct.pack("3i", 123, 1001, 1001)
            self.assertFalse(self.ask(request)["ok"])
            install.assert_not_awaited()
            for uid in (1000, 0):
                peer.getsockopt.return_value = struct.pack("3i", 123, uid, uid)
                self.assertTrue(self.ask(request)["ok"])
            self.assertEqual(install.await_count, 2)


if __name__ == "__main__":
    unittest.main()
