"""
Tray menu: SPEC-16, SPEC-16.1 ... SPEC-16.10 (tests/SPEC.md section 16).

tray_agent.py (project root) is loaded here with importlib as a fresh module
under a private name, with PyGObject blocked and no desktop session in the
environment (DISPLAY, WAYLAND_DISPLAY and DBUS_SESSION_BUS_ADDRESS removed).
The block is a meta-path finder that makes every import of `gi` / `gi.*` fail
the way it fails without PyGObject, and records the attempt. It stays in place
for every test in this module, so the menu logic is checked on the gi-less
copy too ("gi is loaded only in main()"). Nothing here touches D-Bus or
starts a process.

The menu input is the tray bridge's answer to {"action": "status"}
(SPEC-11.5): {"ok": True, "configs": [...], "selected": ..., "status":
<get_status()>, "plugin_enabled": ...}, with get_status() as section 9
defines it. None, or {"ok": False, "error": ...}, stands for a backend that
cannot be reached.

dbusmenu facts come from com.canonical.dbusmenu as libdbusmenu documents it
(libdbusmenu-glib/dbus-menu.xml, libdbusmenu 18.10.20180917~bzr492). "type"
is "standard" or "separator". "label" is a string in which "__" is displayed
as "_" and any other "_" is not displayed (it marks the access key).
"enabled" is a boolean. "toggle-type" "radio" marks a radio item.
"toggle-state" is an int, 0 = off and 1 = on. The libdbusmenu-glib 16.04
constants installed on the Deck (DBUSMENU_MENUITEM_PROP_*, _TOGGLE_*) have
the same names and values.
"""

import importlib.abc
import importlib.util
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

PROJECT_DIR = Path(__file__).resolve().parents[2]
TRAY_AGENT_PATH = PROJECT_DIR / "tray_agent.py"
MODULE_NAME = "_decky_vpn_tray_agent_under_test"
SESSION_VARS = ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS")

# ── Vocabulary from the spec ──────────────────────────────────────────────────

STATES = ("connecting", "connected", "no_response", "no_profiles", "disabled",
          "blocked", "reconnecting", "off")                                  # SPEC-9.5
TUNNEL_UP = ("connecting", "connected", "no_response")                        # SPEC-9.5, first rule
TURNS_OFF = ("connecting", "connected", "no_response", "reconnecting")        # SPEC-16.5
TOGGLE_OFF_LABEL = "Отключить VPN"                                            # SPEC-16.5
TOGGLE_ON_LABEL = "Подключить VPN"                                            # SPEC-16.5
ICONS = ("connected", "disconnected", "busy", "warning", "disabled")          # SPEC-12.9
ITEM_KINDS = ("status", "label", "separator", "action", "profile")                     # SPEC-16.2
ACTIONS = ("toggle", "check_updates", "install_update", "import_config", "delete_config", "disable_plugin")                       # SPEC-16.2
# SPEC-16.2: the action in progress — turn the VPN on / off, switch or select a
# profile, turn the plugin off.
BUSY = ("on", "off", "switch", "select", "import", "delete", "plugin")

# ── Backend answers ───────────────────────────────────────────────────────────

PROFILE = "Дека.conf"
PROFILE_LABEL = "Дека"            # SPEC-13.9: the name without ".conf"
SECOND = "Мама.conf"
THIRD = "Работа.conf"
FOREIGN_IFACE = "amn0"            # AmneziaVPN's own interface (SPEC-8.3, SPEC-9.1)
# Interfaces decky_vpn_core brings up for these profiles (core._iface_from_name).
# A stem that is not a valid interface name, or is too long, is replaced and
# hashed (SPEC-5.1, SPEC-5.4). A valid .conf stem is kept as it is (SPEC-5.3).
IFACE = {
    "Дека.conf": "____-8f8a79",
    "Мама.conf": "____-e612d2",
    "Работа.conf": "______-38c281",
    "Home VPN.conf": "Home_VPN-44680f",
    "Office-Moscow-22.conf": "Office-M-1058a8",
    "my_vpn.conf": "my_vpn",
    "Work.CONF": "Work",
}
# SPEC-16.3: profiles whose interface name differs from the profile name, so
# the interface name must appear in no item. For `home.conf` the interface is
# `home` itself, and the menu shows that name as the profile (SPEC-16.6/16.7).
IFACE_DIFFERS = ("Дека.conf", "Мама.conf", "Работа.conf", "Home VPN.conf", "Office-Moscow-22.conf")

UNREACHABLE = (
    ("no answer yet (None)", None),
    ("connection refused", {"ok": False, "error": "[Errno 111] Connection refused"}),
    ("socket missing", {"ok": False, "error": "[Errno 2] No such file or directory"}),
    ("timed out", {"ok": False, "error": "timed out"}),
)


def get_status(state, profile=PROFILE, external=(FOREIGN_IFACE,)):
    """get_status() as the backend answers it in `state` (section 9), `profile` selected."""
    assert state in STATES, state
    up = state in TUNNEL_UP
    return {
        "connected": up,                                        # SPEC-9.1 ... 9.3
        "active_config": profile if up else None,
        "active_ifaces": [IFACE[profile]] if up else [],
        "external_ifaces": list(external) if state == "blocked" else [],
        "has_wg": True,
        "has_awg": True,
        "plugin_enabled": state != "disabled",
        "vpn_on": state in TURNS_OFF,                           # reconnecting: switch on, no tunnel
        "profile": None if state == "no_profiles" else profile,  # SPEC-9.4
        "state": state,
    }


def bridge_status(state, configs=(PROFILE, SECOND), profile=PROFILE, external=(FOREIGN_IFACE,)):
    """The tray bridge's answer to {"action": "status"} (SPEC-11.5)."""
    configs = [] if state == "no_profiles" else list(configs)
    assert state == "no_profiles" or profile in configs, (profile, configs)
    status = get_status(state, profile, external)
    return {"ok": True, "configs": configs, "selected": status["profile"], "status": status,
            "plugin_enabled": status["plugin_enabled"]}


PROFILE_SETS = ((PROFILE,), (PROFILE, SECOND), (PROFILE, SECOND, THIRD))


def reachable_cases():
    """(description, state, busy): every state, 1-3 profiles, idle and every action in progress."""
    for state in STATES:
        for configs in (((),) if state == "no_profiles" else PROFILE_SETS):
            for busy in (None, *BUSY):
                yield (f"state={state} profiles={len(configs)} busy={busy}",
                       bridge_status(state, configs), busy)


def unreachable_cases():
    for what, state in UNREACHABLE:
        for busy in (None, *BUSY):
            yield f"backend unreachable ({what}) busy={busy}", state, busy


def all_cases():
    yield from reachable_cases()
    yield from unreachable_cases()


def dbusmenu_shown(label):
    """What a dbusmenu client displays for `label`: "__" -> "_", any other "_" is not displayed."""
    out, i = [], 0
    while i < len(label):
        if label.startswith("__", i):
            out.append("_")
            i += 2
        elif label[i] == "_":
            i += 1
        else:
            out.append(label[i])
            i += 1
    return "".join(out)


def strings_in(value):
    """Every string inside a menu item (keys and values, nested)."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from strings_in(k)
            yield from strings_in(v)
    elif isinstance(value, (list, tuple, set)):
        for v in value:
            yield from strings_in(v)


# ── Loading tray_agent.py without PyGObject ───────────────────────────────────


class _PyGObjectBlocker(importlib.abc.MetaPathFinder):
    """Every import of gi / gi.* fails as if PyGObject were not installed, and is recorded."""

    def __init__(self):
        self.attempts = []

    def find_spec(self, fullname, path=None, target=None):
        if fullname == "gi" or fullname.startswith("gi."):
            self.attempts.append(fullname)
            raise ModuleNotFoundError(f"No module named {fullname!r} (PyGObject is blocked by the test)",
                                      name=fullname)
        return None


_BLOCKER = _PyGObjectBlocker()
_SAVED_GI = {}
_AGENT = None
_LOAD_ERROR = None
_IMPORT_ATTEMPTS = []


def setUpModule():
    global _AGENT, _LOAD_ERROR
    for name in [n for n in sys.modules if n == "gi" or n.startswith("gi.")]:
        _SAVED_GI[name] = sys.modules.pop(name)
    sys.meta_path.insert(0, _BLOCKER)
    no_session = {k: v for k, v in os.environ.items() if k not in SESSION_VARS}
    dont_write_bytecode = sys.dont_write_bytecode
    sys.dont_write_bytecode = True  # no __pycache__ next to the plugin's own files
    try:
        with mock.patch.dict(os.environ, no_session, clear=True):
            spec = importlib.util.spec_from_file_location(MODULE_NAME, TRAY_AGENT_PATH)
            module = importlib.util.module_from_spec(spec)
            sys.modules[MODULE_NAME] = module
            spec.loader.exec_module(module)
        _AGENT = module
    except BaseException as exc:  # reported by the SPEC-16 import test
        sys.modules.pop(MODULE_NAME, None)
        _LOAD_ERROR = exc
    finally:
        sys.dont_write_bytecode = dont_write_bytecode
    _IMPORT_ATTEMPTS[:] = _BLOCKER.attempts


def tearDownModule():
    if _BLOCKER in sys.meta_path:
        sys.meta_path.remove(_BLOCKER)
    sys.modules.pop(MODULE_NAME, None)
    sys.modules.update(_SAVED_GI)


class TrayTestCase(unittest.TestCase):
    @property
    def tray(self):
        if _AGENT is None:
            self.fail(f"tray_agent.py cannot be imported without PyGObject / D-Bus / display: {_LOAD_ERROR!r}")
        return _AGENT

    def menu(self, state, busy=None):
        items = self.tray.menu_model(state, busy)
        self.assertIsInstance(items, list, "menu_model() must return a list of items")
        return items

    def status_line(self, items):
        """The status line as the tray host shows it (label read by dbusmenu rules)."""
        lines = [item for item in items if isinstance(item, dict) and item.get("kind") == "status"]
        self.assertEqual(len(lines), 1, f"expected exactly one status line in {items!r}")
        props = self.tray.dbusmenu_properties(lines[0])
        self.assertIsInstance(props.get("label"), str, f"status line has no dbusmenu label: {props!r}")
        return dbusmenu_shown(props["label"])

    def actions(self, items, action):
        return [i for i in items if i.get("kind") == "action" and i.get("action") == action]

    def toggle(self, items):
        found = self.actions(items, "toggle")
        self.assertEqual(len(found), 1, f"expected exactly one toggle item in {items!r}")
        return found[0]

    def profiles(self, items):
        return [i for i in items if i.get("kind") == "profile"]


# ── SPEC-16: the module imports without a desktop ─────────────────────────────


class ImportWithoutDesktop(TrayTestCase):
    def test_imports_without_pygobject_dbus_or_display(self):
        """SPEC-16: tray_agent.py imports without PyGObject (gi), without D-Bus and without a display."""
        self.assertIsNone(_LOAD_ERROR, f"importing tray_agent.py failed: {_LOAD_ERROR!r}")
        for name in ("profile_label", "menu_model", "describe", "dbusmenu_properties", "main"):
            self.assertTrue(callable(getattr(self.tray, name, None)), f"tray_agent.{name} is missing")

    def test_gi_is_not_imported_at_module_load(self):
        """SPEC-16: gi is loaded only in main(): importing the module does not even try to import it."""
        self.assertIsNone(_LOAD_ERROR, f"importing tray_agent.py failed: {_LOAD_ERROR!r}")
        self.assertEqual(_IMPORT_ATTEMPTS, [], "tray_agent.py tried to import PyGObject while being imported")


# ── SPEC-16.1 ─────────────────────────────────────────────────────────────────


class ProfileLabel(TrayTestCase):
    def test_conf_ending_removed_case_insensitive(self):
        """SPEC-16.1 (= SPEC-13.9): the name without its ".conf" ending, matched without regard to case."""
        for name, label in (("home.conf", "home"), ("Дека.conf", "Дека"), ("my_vpn.conf", "my_vpn"),
                            ("Мой VPN.conf", "Мой VPN"), ("home.v2.conf", "home.v2"),
                            ("home.CONF", "home"), ("Home.Conf", "Home"), ("ДЕКА.cOnF", "ДЕКА"),
                            ("a.conf.conf", "a.conf"), ("conf.conf", "conf")):
            with self.subTest(name=name):
                self.assertEqual(self.tray.profile_label(name), label)

    def test_other_names_unchanged(self):
        """SPEC-16.1 (= SPEC-13.9): other names are returned unchanged."""
        for name in ("home", "Дека", "home.yaml", "home.json", "home.conf.bak", "home.confx",
                     "homeconf", "home_conf", "home.con", "conf", "home.conf "):
            with self.subTest(name=name):
                self.assertEqual(self.tray.profile_label(name), name)

    def test_empty_or_none_gives_empty_string(self):
        """SPEC-16.1 (= SPEC-13.9): an empty name or None gives ""."""
        for name in ("", None):
            with self.subTest(name=name):
                self.assertEqual(self.tray.profile_label(name), "")


# ── SPEC-16.2 ... SPEC-16.4: menu structure ───────────────────────────────────


class MenuStructure(TrayTestCase):
    def test_items_have_the_documented_shape(self):
        """SPEC-16.2: a list of dicts with kind status / separator / action (action, label, enabled) /
        profile (name, label, checked, enabled)."""
        for what, state, busy in all_cases():
            with self.subTest(case=what):
                for item in self.menu(state, busy):
                    self.assertIsInstance(item, dict)
                    self.assertIn(item.get("kind"), ITEM_KINDS, f"unknown item {item!r}")
                    if item["kind"] == "action":
                        self.assertIn(item.get("action"), ACTIONS, f"unknown action in {item!r}")
                        self.assertIsInstance(item.get("label"), str, f"{item!r}: label")
                        self.assertIsInstance(item.get("enabled"), bool, f"{item!r}: enabled")
                    elif item["kind"] == "profile":
                        self.assertIsInstance(item.get("name"), str, f"{item!r}: name")
                        self.assertIsInstance(item.get("label"), str, f"{item!r}: label")
                        self.assertIsInstance(item.get("checked"), bool, f"{item!r}: checked")
                        self.assertIsInstance(item.get("enabled"), bool, f"{item!r}: enabled")

    def test_busy_defaults_to_none(self):
        """SPEC-16.2 / SPEC-16.9: menu_model(state) and describe(state) mean "no action in progress"."""
        for what, state in [(f"state={s}", bridge_status(s)) for s in STATES] + list(UNREACHABLE):
            with self.subTest(case=what):
                self.assertEqual(self.tray.menu_model(state), self.tray.menu_model(state, None))
                self.assertEqual(self.tray.describe(state), self.tray.describe(state, None))

    def test_first_item_is_the_only_status_line(self):
        """SPEC-16.3: the first item is the one and only `status` item."""
        for what, state, busy in all_cases():
            with self.subTest(case=what):
                items = self.menu(state, busy)
                self.assertTrue(items, "the menu is empty")
                self.assertEqual(items[0].get("kind"), "status", f"first item is {items[0]!r}")
                self.assertEqual(sum(1 for i in items if i.get("kind") == "status"), 1,
                                 f"more than one status line: {items!r}")

    def test_no_other_lines(self):
        """SPEC-16.3 / SPEC-16.4 / SPEC-16.6: only documented rows appear."""
        for what, state, busy in all_cases():
            with self.subTest(case=what):
                items = self.menu(state, busy)
                configs = (state or {}).get("configs") or []
                got = sorted((i.get("kind"), i.get("action") or i.get("name") or "")
                             for i in items if i.get("kind") != "separator")
                expected = sorted([("status", ""), ("action", "toggle"), ("action", "check_updates"),
                                   ("action", "disable_plugin"), ("action", "import_config")]
                                  + ([("label", ""), ("action", "delete_config")]
                                     + [("profile", c) for c in configs] if configs else []))
                self.assertEqual(got, expected)

    def test_update_check_disables_only_its_own_menu_item(self):
        state = bridge_status("off")
        checking = self.tray.menu_model(state, checking_updates=True)
        self.assertFalse(self.actions(checking, "check_updates")[0]["enabled"])
        self.assertTrue(self.actions(checking, "toggle")[0]["enabled"])

    def test_no_interface_name_of_the_plugin_tunnel(self):
        """SPEC-16.3: interface names from active_ifaces are not shown. An interface name that differs
        from the profile name (Дека.conf -> ____-8f8a79) is in no item."""
        for profile in IFACE_DIFFERS:
            iface = IFACE[profile]
            for state_name in STATES:
                configs = IFACE_DIFFERS
                for busy in (None, *BUSY):
                    state = bridge_status(state_name, configs, profile)
                    with self.subTest(profile=profile, state=state_name, busy=busy):
                        if state_name in TUNNEL_UP:  # the fixture really has the tunnel up
                            self.assertEqual(state["status"]["active_ifaces"], [iface])
                        for item in self.menu(state, busy):
                            shown = [dbusmenu_shown(p) for p in strings_in(self.tray.dbusmenu_properties(item))]
                            for text in list(strings_in(item)) + shown:
                                self.assertNotIn(iface, text, f"item {item!r} shows interface {iface}")

    def test_no_refresh_or_close_items(self):
        """SPEC-16.3: there are no «Обновить статус» and «Закрыть значок трея» items."""
        for what, state, busy in all_cases():
            with self.subTest(case=what):
                for item in self.menu(state, busy):
                    texts = list(strings_in(item))
                    props = self.tray.dbusmenu_properties(item)
                    if isinstance(props.get("label"), str):
                        texts.append(dbusmenu_shown(props["label"]))
                    for text in texts:
                        for banned in ("обновить статус", "закрыть значок трея"):
                            self.assertNotIn(banned, text.lower(), f"item {item!r}")

    def test_check_moves_to_the_top_as_install_when_a_version_is_found(self):
        state = bridge_status("off")
        items = self.menu(state)
        self.assertEqual(items[-1]["action"], "check_updates")
        self.assertFalse(self.actions(items, "install_update"))

        state["status"]["update"] = {"version": "1.4.0", "phase": None}
        items = self.menu(state)
        self.assertEqual(items[1]["action"], "install_update")
        self.assertIn("1.4.0", items[1]["label"])
        self.assertEqual(items[-1]["action"], "disable_plugin")
        self.assertFalse(self.actions(items, "check_updates"))

        state["status"]["update"]["phase"] = "installing"
        self.assertFalse(self.menu(state)[1]["enabled"])


# ── SPEC-16.5: the VPN toggle ─────────────────────────────────────────────────


class ToggleItem(TrayTestCase):
    def test_label_follows_state(self):
        """SPEC-16.5: «Отключить VPN» for connecting / connected / no_response / reconnecting,
        «Подключить VPN» otherwise and when the backend is unreachable (no action in progress)."""
        for state_name in STATES:
            with self.subTest(state=state_name):
                expected = TOGGLE_OFF_LABEL if state_name in TURNS_OFF else TOGGLE_ON_LABEL
                self.assertEqual(self.toggle(self.menu(bridge_status(state_name)))["label"], expected)
        for what, state in UNREACHABLE:
            with self.subTest(case=what):
                self.assertEqual(self.toggle(self.menu(state))["label"], TOGGLE_ON_LABEL)

    def test_label_follows_state_while_an_action_runs(self):
        """SPEC-16.5: the label is set by status.state also while an action is in progress (it does not
        change to the action that is coming)."""
        wrong = []
        for state_name in STATES:
            expected = TOGGLE_OFF_LABEL if state_name in TURNS_OFF else TOGGLE_ON_LABEL
            for busy in BUSY:
                label = self.toggle(self.menu(bridge_status(state_name), busy))["label"]
                if label != expected:
                    wrong.append(f"state={state_name} busy={busy}: «{label}», expected «{expected}»")
        for what, state in UNREACHABLE:
            for busy in BUSY:
                label = self.toggle(self.menu(state, busy))["label"]
                if label != TOGGLE_ON_LABEL:
                    wrong.append(f"{what} busy={busy}: «{label}», expected «{TOGGLE_ON_LABEL}»")
        if wrong:
            self.fail("toggle label not given by status.state while an action runs:\n  " + "\n  ".join(wrong))

    def test_unavailable_when_blocked_no_profiles_unreachable_or_busy(self):
        """SPEC-16.5: the toggle is unavailable with blocked, no_profiles, an unreachable backend and
        while an action is in progress."""
        for state_name in ("blocked", "no_profiles"):
            with self.subTest(state=state_name):
                self.assertIs(self.toggle(self.menu(bridge_status(state_name)))["enabled"], False)
        for what, state in UNREACHABLE:
            with self.subTest(case=what):
                self.assertIs(self.toggle(self.menu(state))["enabled"], False)
        for what, state, busy in reachable_cases():
            if busy is not None:
                with self.subTest(case=what):
                    self.assertIs(self.toggle(self.menu(state, busy))["enabled"], False)

    def test_available_otherwise(self):
        """SPEC-16.5: in every other state, disabled included, with no action in progress, the toggle is
        available."""
        for state_name in STATES:
            if state_name in ("blocked", "no_profiles"):
                continue
            for configs in PROFILE_SETS:
                with self.subTest(state=state_name, profiles=len(configs)):
                    self.assertIs(self.toggle(self.menu(bridge_status(state_name, configs)))["enabled"], True)


# ── SPEC-16.6: profiles ───────────────────────────────────────────────────────


class ProfileItems(TrayTestCase):
    def test_single_profile_is_visible_and_can_be_deleted(self):
        self.assertEqual(self.profiles(self.menu(bridge_status("no_profiles"))), [])
        items = self.menu(bridge_status("off", (PROFILE,)))
        profile, = self.profiles(items)
        self.assertEqual(profile["name"], PROFILE)
        self.assertTrue(profile["checked"])
        self.assertFalse(profile["enabled"])
        self.assertTrue(self.actions(items, "delete_config")[0]["enabled"])
        busy = self.menu(bridge_status("off", (PROFILE,)), "delete")
        self.assertFalse(self.actions(busy, "delete_config")[0]["enabled"])

    def test_menu_click_changes_the_profile(self):
        tray = self.tray.VpnTray.__new__(self.tray.VpnTray)
        tray.select_profile = mock.Mock()
        items = self.profiles(self.menu(bridge_status("off", (PROFILE, SECOND), PROFILE)))
        for item in items:
            tray.on_menu_click(item)
        tray.select_profile.assert_called_once_with(SECOND)

    def test_stale_menu_click_cannot_select_a_different_profile(self):
        notifier = self.tray.StatusNotifier.__new__(self.tray.StatusNotifier)
        notifier.item_ids = {}
        notifier.next_item_id = 1
        notifier.on_click = mock.Mock()
        notifier._set_items(self.menu(bridge_status("off", (PROFILE, SECOND, THIRD), PROFILE)))
        removed, = [i for i, item in notifier.items_by_id.items() if item.get("name") == SECOND]
        surviving, = [i for i, item in notifier.items_by_id.items() if item.get("name") == THIRD]
        notifier._set_items(self.menu(bridge_status("off", (PROFILE, THIRD), PROFILE)))
        notifier._activate_item(removed)
        notifier.on_click.assert_not_called()
        notifier._activate_item(surviving)
        self.assertEqual(notifier.on_click.call_args.args[0]["name"], THIRD)

    def test_delete_uses_chosen_name_and_requires_confirmation(self):
        tray = self.tray.VpnTray.__new__(self.tray.VpnTray)
        tray.state = bridge_status("off", (PROFILE, SECOND), PROFILE)
        tray.run_action = mock.Mock()
        tray.confirm = mock.Mock(side_effect=(False, True))
        tray.on_menu_click(self.actions(self.menu(tray.state), "delete_config")[0])
        self.assertEqual(tray.run_action.call_args.args[:2], ("delete", "delete_config"))
        prepare = tray.run_action.call_args.kwargs["prepare"]
        with mock.patch.object(self.tray.subprocess, "run") as run:
            run.return_value = mock.Mock(returncode=0, stdout="2\n")
            self.assertIsNone(prepare())
            self.assertEqual(prepare(), {"name": SECOND})
        self.assertIn(self.tray.profile_label(SECOND), tray.confirm.call_args.args[1])

    def test_import_is_available_with_no_profiles_and_uses_file_picker(self):
        tray = self.tray.VpnTray.__new__(self.tray.VpnTray)
        tray.run_action = mock.Mock()
        item, = self.actions(self.menu(bridge_status("no_profiles")), "import_config")
        self.assertTrue(item["enabled"])
        tray.on_menu_click(item)
        self.assertEqual(tray.run_action.call_args.args[:2], ("import", "import_config"))
        prepare = tray.run_action.call_args.kwargs["prepare"]
        with mock.patch.object(self.tray.subprocess, "run") as run:
            run.side_effect = (mock.Mock(returncode=1, stdout=""),
                               mock.Mock(returncode=0, stdout="/home/deck/Файл VPN.conf\n"))
            self.assertIsNone(prepare())
            self.assertEqual(prepare(), {"path": "/home/deck/Файл VPN.conf"})
            cmd = run.call_args.args[0]
            self.assertEqual(cmd[0], "kdialog")
            self.assertIn("--getopenfilename", cmd)

    def test_confirmation_escapes_filename_and_surfaces_dialog_failure(self):
        with mock.patch.object(self.tray.subprocess, "run") as run:
            run.return_value = mock.Mock(returncode=0, stdout="")
            self.assertTrue(self.tray.VpnTray.confirm("Удаление", "Удалить <VPN & LAN>?", "Удалить"))
            self.assertIn("<p>Удалить &lt;VPN &amp; LAN&gt;?</p>", run.call_args.args[0])
            run.return_value = mock.Mock(returncode=255, stdout="")
            with self.assertRaises(self.tray.DialogError):
                self.tray.VpnTray.confirm("Удаление", "Удалить профиль?", "Удалить")

    def test_version_is_visible_without_backend(self):
        version = self.tray.installed_version()
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")
        items = self.tray.menu_model(None, plugin_version=version)
        label, = [item for item in items if item["kind"] == "label"]
        self.assertEqual(self.tray.dbusmenu_properties(label),
                         {"label": f"Decky VPN · {version}", "enabled": False})

    def test_one_item_per_profile_in_configs_order(self):
        """SPEC-16.6: any number of profiles -> one `profile` item each, in the order of `configs`."""
        for configs in ((PROFILE, SECOND), (PROFILE, SECOND, THIRD), (THIRD, SECOND, PROFILE)):
            for state_name in STATES:
                if state_name == "no_profiles":
                    continue
                for busy in (None, *BUSY):
                    with self.subTest(configs=configs, state=state_name, busy=busy):
                        items = self.profiles(self.menu(bridge_status(state_name, configs), busy))
                        self.assertEqual([i.get("name") for i in items], list(configs))

    def test_labels_without_conf(self):
        """SPEC-16.6: a profile item's label is the name without ".conf"."""
        configs = ("Дека.conf", "my_vpn.conf", "Work.CONF", "Мой VPN.conf")
        expected = {"Дека.conf": "Дека", "my_vpn.conf": "my_vpn", "Work.CONF": "Work", "Мой VPN.conf": "Мой VPN"}
        for state_name in ("off", "connected"):
            with self.subTest(state=state_name):
                items = self.profiles(self.menu(bridge_status(state_name, configs, "Дека.conf")))
                self.assertEqual({i.get("name"): i.get("label") for i in items}, expected)

    def test_exactly_the_selected_profile_is_checked(self):
        """SPEC-16.6: exactly one profile item is checked: the selected one (status.profile)."""
        configs = (PROFILE, SECOND, THIRD)
        for selected in configs:
            for state_name in STATES:
                if state_name == "no_profiles":
                    continue
                for busy in (None, *BUSY):
                    with self.subTest(selected=selected, state=state_name, busy=busy):
                        items = self.profiles(self.menu(bridge_status(state_name, configs, selected), busy))
                        self.assertEqual([i.get("name") for i in items if i.get("checked")], [selected])


# ── SPEC-16.7: the status line ────────────────────────────────────────────────


class StatusLine(TrayTestCase):
    def test_differs_for_every_state_and_for_an_unreachable_backend(self):
        """SPEC-16.7: the status line is different for each state of section 9.5 and for an
        unreachable backend (same profile everywhere)."""
        lines = {f"state={s}": self.status_line(self.menu(bridge_status(s))) for s in STATES}
        by_line = {}
        for what, line in lines.items():
            by_line.setdefault(line, []).append(what)
        self.assertEqual({line: whats for line, whats in by_line.items() if len(whats) > 1}, {},
                         "states that share a status line")
        for what, state in UNREACHABLE:
            with self.subTest(case=what):
                line = self.status_line(self.menu(state))
                self.assertNotIn(line, by_line, f"unreachable backend reads like {by_line.get(line)}")

    def test_connected_names_the_profile_without_conf(self):
        """SPEC-16.7: with the VPN connected the status line holds the profile name without ".conf"."""
        # Names without "_" here: how "_" survives dbusmenu is SPEC-16.10 (test_profile_my_vpn_reads_as_is).
        for profile, label in ((PROFILE, PROFILE_LABEL), ("Work.CONF", "Work")):
            with self.subTest(profile=profile):
                line = self.status_line(self.menu(bridge_status("connected", (profile, SECOND), profile)))
                self.assertIn(label, line)
                self.assertNotIn(profile, line, "the file name is shown, not the name without .conf")

    def test_blocked_names_the_other_vpn_interfaces(self):
        """SPEC-16.7: with `blocked` the status line names the other VPN's interfaces."""
        for external in (("amn0",), ("amn0", "tun0")):
            with self.subTest(external=external):
                line = self.status_line(self.menu(bridge_status("blocked", external=external)))
                for iface in external:
                    self.assertIn(iface, line)


# ── SPEC-16.8: unreachable backend ────────────────────────────────────────────


class UnreachableBackend(TrayTestCase):
    def test_everything_but_status_and_separators_is_disabled(self):
        """SPEC-16.8: backend unreachable (None or ok: False) -> every item except the status line and
        separators is unavailable."""
        for what, state, busy in unreachable_cases():
            with self.subTest(case=what):
                for item in self.menu(state, busy):
                    if item.get("kind") in ("status", "separator"):
                        continue
                    self.assertIs(item.get("enabled"), False, f"{item!r} is available")
                    self.assertIs(self.tray.dbusmenu_properties(item).get("enabled"), False,
                                  f"{item!r}: dbusmenu enabled")


# ── SPEC-16.9: the icon ───────────────────────────────────────────────────────


class Icon(TrayTestCase):
    def test_icon_for_every_state(self):
        """SPEC-16.9: connected -> connected; connecting, reconnecting -> busy; no_response -> warning;
        off, blocked, no_profiles -> disconnected; disabled -> disabled."""
        expected = {"connected": "connected", "connecting": "busy", "reconnecting": "busy",
                    "no_response": "warning", "off": "disconnected", "blocked": "disconnected",
                    "no_profiles": "disconnected", "disabled": "disabled"}
        for state_name in STATES:
            for configs in (((),) if state_name == "no_profiles" else PROFILE_SETS):
                with self.subTest(state=state_name, profiles=len(configs)):
                    icon = self.tray.describe(bridge_status(state_name, configs))["icon"]
                    self.assertIn(icon, ICONS)
                    self.assertEqual(icon, expected[state_name])

    def test_busy_icon_while_an_action_runs(self):
        """SPEC-16.9: any action in progress -> busy, in every state."""
        for what, state, busy in reachable_cases():
            if busy is not None:
                with self.subTest(case=what):
                    self.assertEqual(self.tray.describe(state, busy)["icon"], "busy")

    def test_warning_icon_when_backend_unreachable(self):
        """SPEC-16.9: unreachable backend, no action in progress -> warning."""
        for what, state in UNREACHABLE:
            with self.subTest(case=what):
                self.assertEqual(self.tray.describe(state)["icon"], "warning")

    def test_action_in_progress_wins_over_a_failed_poll(self):
        """SPEC-16.9: an action in progress and an unreachable backend -> busy."""
        for what, state, busy in unreachable_cases():
            if busy is not None:
                with self.subTest(case=what):
                    self.assertEqual(self.tray.describe(state, busy)["icon"], "busy")

    def test_status_line_tells_the_action_when_a_poll_fails(self):
        """SPEC-16.9: with an action in progress and an unreachable backend the status line tells about
        the action: it is not the unreachable-backend line, it is the same whichever way the poll
        failed, and bringing the VPN up does not read like taking it down or turning the plugin off."""
        for busy in BUSY:
            with self.subTest(busy=busy):
                lines = {what: self.status_line(self.menu(state, busy)) for what, state in UNREACHABLE}
                for what, state in UNREACHABLE:
                    self.assertNotEqual(lines[what], self.status_line(self.menu(state)),
                                        f"{what}: the line talks about the failed poll, not about the action")
                self.assertEqual(len(set(lines.values())), 1, f"the line depends on how the poll failed: {lines}")
        for what, state in UNREACHABLE:
            with self.subTest(case=what):
                on = self.status_line(self.menu(state, "on"))
                for other in ("off", "plugin"):
                    self.assertNotEqual(on, self.status_line(self.menu(state, other)),
                                        f"busy on and busy {other} both read {on!r}")


# ── SPEC-16.10: dbusmenu properties ───────────────────────────────────────────


class DbusmenuProperties(TrayTestCase):
    def test_separator(self):
        """SPEC-16.10: a separator -> {"type": "separator"}."""
        self.assertEqual(self.tray.dbusmenu_properties({"kind": "separator"}), {"type": "separator"})
        for what, state, busy in all_cases():
            with self.subTest(case=what):
                for item in self.menu(state, busy):
                    if item.get("kind") == "separator":
                        self.assertEqual(self.tray.dbusmenu_properties(item), {"type": "separator"})

    def test_status_line_has_a_label_and_is_disabled(self):
        """SPEC-16.10: the status line has a string `label` and `enabled` False."""
        for what, state, busy in all_cases():
            with self.subTest(case=what):
                for item in self.menu(state, busy):
                    if item.get("kind") == "status":
                        props = self.tray.dbusmenu_properties(item)
                        self.assertIsInstance(props.get("label"), str, f"{item!r}")
                        self.assertIs(props.get("enabled"), False, f"{item!r}")

    def test_actions_and_profiles_carry_label_and_enabled(self):
        """SPEC-16.10: action and profile items -> `label` (each "_" doubled) and `enabled` (a boolean)."""
        for what, state, busy in all_cases():
            with self.subTest(case=what):
                for item in self.menu(state, busy):
                    if item.get("kind") not in ("action", "profile"):
                        continue
                    props = self.tray.dbusmenu_properties(item)
                    self.assertEqual(props.get("label"), item["label"].replace("_", "__"), f"{item!r}")
                    self.assertIs(props.get("enabled"), item["enabled"], f"{item!r}")

    def test_profiles_are_radio_items(self):
        """SPEC-16.10: profile items -> toggle-type "radio", toggle-state 1 when checked, 0 otherwise
        (an int, as dbusmenu defines toggle-state)."""
        configs = (PROFILE, SECOND, THIRD)
        for state_name in ("off", "connected", "blocked"):
            for busy in (None, *BUSY):
                with self.subTest(state=state_name, busy=busy):
                    items = self.profiles(self.menu(bridge_status(state_name, configs, SECOND), busy))
                    self.assertEqual(len(items), 3)
                    for item in items:
                        props = self.tray.dbusmenu_properties(item)
                        self.assertEqual(props.get("toggle-type"), "radio", f"{item!r}")
                        self.assertIs(type(props.get("toggle-state")), int, f"{item!r}: toggle-state must be an int")
                        self.assertEqual(props["toggle-state"], 1 if item["checked"] else 0, f"{item!r}")

    def test_items_built_by_the_spec(self):
        """SPEC-16.10 on items written as SPEC-16.2 describes them."""
        cases = (
            ({"kind": "action", "action": "toggle", "label": TOGGLE_ON_LABEL, "enabled": True},
             {"label": TOGGLE_ON_LABEL, "enabled": True}),
            ({"kind": "action", "action": "disable_plugin", "label": "a_b", "enabled": False},
             {"label": "a__b", "enabled": False}),
            ({"kind": "profile", "name": "my_vpn.conf", "label": "my_vpn", "checked": True, "enabled": True},
             {"label": "my__vpn", "enabled": True, "toggle-type": "radio", "toggle-state": 1}),
            ({"kind": "profile", "name": "__x_.conf", "label": "__x_", "checked": False, "enabled": False},
             {"label": "____x__", "enabled": False, "toggle-type": "radio", "toggle-state": 0}),
        )
        for item, expected in cases:
            with self.subTest(item=item):
                props = self.tray.dbusmenu_properties(item)
                for key, value in expected.items():
                    self.assertIn(key, props)
                    self.assertEqual(props[key], value, key)
                    self.assertIs(type(props[key]), type(value), f"{key}: {props[key]!r}")

    def test_profile_my_vpn_reads_as_is(self):
        """SPEC-16.10: underscores survive dbusmenu's access-key rule: `my_vpn` is shown as `my_vpn`,
        in its profile item and in the status line."""
        configs = ("my_vpn.conf", "__x_.conf", PROFILE)
        items = self.menu(bridge_status("connected", configs, "my_vpn.conf"))
        shown = {i["name"]: dbusmenu_shown(self.tray.dbusmenu_properties(i)["label"]) for i in self.profiles(items)}
        self.assertEqual(shown, {"my_vpn.conf": "my_vpn", "__x_.conf": "__x_", PROFILE: PROFILE_LABEL})
        self.assertIn("my_vpn", self.status_line(items))


if __name__ == "__main__":
    unittest.main()
