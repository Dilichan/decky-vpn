#!/usr/bin/env python3
"""
Desktop Mode tray agent for decky-vpn.

Runs as the deck user and delegates privileged VPN actions to the Decky backend
through a local unix socket.

The icon is a native StatusNotifierItem (org.kde.StatusNotifierItem) with a
com.canonical.dbusmenu menu, both served over the session D-Bus with Gio —
the way KDE apps and Steam (libayatana-appindicator) do it. Plasma draws the
SVG icon itself at the panel's size, so it stays sharp and keeps its colours;
the old Gtk.StatusIcon went through XEmbed and xembedsniproxy, which grabs a
small bitmap of the icon window and scales it up.

The menu shows the VPN status and actions to manage the connection, profiles
and updates. Connection monitoring and recovery stay in the backend.
"""

import argparse
import hashlib
from html import escape
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
from pathlib import Path

# GLib/Gio are loaded in main(), so the menu logic below can be imported and
# checked without a desktop session.
GLib = Gio = GdkPixbuf = None

# Self-exit if the backend stays unreachable this many consecutive periodic
# refreshes (~5s each). Prevents orphaned tray agents from accumulating when
# the plugin crashes or is reloaded without a clean _unload. A live plugin
# re-spawns the agent when it is needed again.
_BACKEND_DOWN_EXIT_STREAK = 6
_REFRESH_SEC = 5

PLUGIN_DIR = Path(__file__).resolve().parent
TRAY_ASSET_DIR = PLUGIN_DIR / "assets" / "tray"
APP_ICON = PLUGIN_DIR / "assets" / "decky-vpn.svg"
TRAY_ICON_NAMES = ("connected", "disconnected", "busy", "warning", "disabled")
# Bitmaps for hosts that cannot load the SVG by name (IconThemePath).
_PIXMAP_SIZES = (22, 32, 48, 64)

TOGGLE_ON = "Подключить VPN"
TOGGLE_OFF = "Отключить VPN"
DISABLE_PLUGIN = "Выключить плагин"
BUSY_TEXT = {"on": "Подключение…", "off": "Отключение…", "switch": "Смена профиля…", "select": "Выбор профиля…",
             "import": "Импорт профиля…", "delete": "Удаление профиля…", "plugin": "Выключение…"}
# Backend states in which the plugin's tunnel is (or is being) up.
_TUNNEL_STATES = ("connecting", "connected", "no_response", "reconnecting")


def profile_label(name: str | None) -> str:
    """Profile name as the user sees it: the file name without `.conf`."""
    if not name:
        return ""
    return name[:-5] if name.lower().endswith(".conf") else name


def _vpn_status(state: dict | None) -> dict:
    status = (state or {}).get("status")
    return status if isinstance(status, dict) else {}


def describe(state: dict | None, busy: str | None = None) -> dict:
    """
    What the tray shows for a backend `status` response:
    status line, icon, and the main action (label, enabled, turns_off).
    `busy` is the action in flight ("on", "off", "switch", "select", "import", "delete", "plugin") or None.

    Icon colour says what the plugin's own VPN is doing: green — works,
    blue — connecting, red — on but not working, white outline — off.
    """
    ok = bool(state and state.get("ok"))
    status = _vpn_status(state) if ok else {}
    name = profile_label(status.get("profile") or state.get("selected")) if ok else ""
    suffix = f" · {name}" if name else ""
    kind = status.get("state")
    if kind not in ("disabled", "no_profiles", "off", "blocked", *_TUNNEL_STATES):
        kind = "connected" if status.get("connected") else "off"
    # The main action always names what it would do in the current state;
    # while an action runs it is only unavailable (the item does not flip).
    turns_off = ok and kind in _TUNNEL_STATES
    toggle = TOGGLE_OFF if turns_off else TOGGLE_ON

    if busy:
        # An action in flight wins over a failed status poll: its own reply
        # arrives next (a poll can time out while the backend runs awg-quick).
        return {"status": BUSY_TEXT.get(busy, "Подождите…") + suffix, "icon": "busy",
                "toggle": toggle, "toggle_enabled": False, "turns_off": turns_off}
    if not ok:
        return {"status": "Decky VPN не отвечает", "icon": "warning",
                "toggle": TOGGLE_ON, "toggle_enabled": False, "turns_off": False}
    if kind in _TUNNEL_STATES:
        text, icon = {
            "connecting": ("Подключение…", "busy"),
            "connected": ("VPN включён", "connected"),
            "no_response": ("Сервер не отвечает", "warning"),
            "reconnecting": ("Переподключение…", "busy"),
        }[kind]
        return {"status": text + suffix, "icon": icon,
                "toggle": TOGGLE_OFF, "toggle_enabled": True, "turns_off": True}
    if kind == "blocked":
        others = ", ".join(status.get("external_ifaces") or [])
        return {"status": f"Работает другой VPN ({others})" if others else "Работает другой VPN",
                "icon": "disconnected", "toggle": TOGGLE_ON, "toggle_enabled": False, "turns_off": False}
    if kind == "no_profiles":
        return {"status": "Нет профилей — добавьте профиль в Gaming Mode", "icon": "disconnected",
                "toggle": TOGGLE_ON, "toggle_enabled": False, "turns_off": False}
    if kind == "disabled":
        return {"status": "Плагин выключен", "icon": "disabled",
                "toggle": TOGGLE_ON, "toggle_enabled": True, "turns_off": False}
    return {"status": "VPN выключен" + suffix, "icon": "disconnected",
            "toggle": TOGGLE_ON, "toggle_enabled": True, "turns_off": False}


def installed_version() -> str:
    try:
        version = json.loads((PLUGIN_DIR / "package.json").read_text(encoding="utf-8")).get("version")
        return version if isinstance(version, str) and version else "не определена"
    except (OSError, ValueError, AttributeError):
        return "не определена"


def menu_model(state: dict | None, busy: str | None = None, *, checking_updates: bool = False,
               plugin_version: str | None = None) -> list[dict]:
    """
    Tray menu as data, top to bottom. Profiles are radio items. Status, version
    and section labels are informational rows.
    """
    view = describe(state, busy)
    ok = bool(state and state.get("ok"))
    configs = [c for c in ((state or {}).get("configs") or []) if isinstance(c, str)]
    status = _vpn_status(state)
    selected = status.get("profile") or (state or {}).get("selected")

    items = [
        {"kind": "status", "label": view["status"]},
        {"kind": "separator"},
        {"kind": "action", "action": "toggle", "label": view["toggle"], "enabled": view["toggle_enabled"]},
    ]
    if configs:
        items.extend(({"kind": "separator"}, {"kind": "label", "label": "Профили VPN"}))
        for name in configs:
            items.append({
                "kind": "profile",
                "name": name,
                "label": profile_label(name),
                "checked": name == selected,
                "enabled": ok and not busy and name != selected,
            })
        items.append({"kind": "action", "action": "delete_config", "label": "Удалить профиль…",
                      "enabled": ok and not busy})
    items.append({"kind": "action", "action": "import_config", "label": "Добавить профиль…",
                  "enabled": ok and not busy})
    items.append({"kind": "separator"})
    items.append({
        "kind": "action",
        "action": "disable_plugin",
        "label": DISABLE_PLUGIN,
        "enabled": ok and not busy and bool((state or {}).get("plugin_enabled", True)),
    })
    if plugin_version:
        items.append({"kind": "label", "label": f"Decky VPN · {plugin_version}"})
    update = status.get("update") or {}
    version = update.get("version")
    waiting = checking_updates or bool(update.get("phase"))
    action = {
        "kind": "action",
        "action": "install_update" if version else "check_updates",
        "label": ("Обновление…" if waiting else f"Обновить до {version}") if version else
                 ("Проверяем обновления…" if waiting else "Проверить обновления"),
        "enabled": ok and not waiting,
        "version": version,
    }
    if version:
        items.insert(1, action)
    else:
        items.append(action)
    return items


def dbusmenu_properties(item: dict) -> dict:
    """com.canonical.dbusmenu properties (plain Python values) for one menu_model() item."""
    kind = item["kind"]
    if kind == "separator":
        return {"type": "separator"}
    # dbusmenu labels: "_" marks an access key and "__" is a literal underscore.
    props = {"label": str(item.get("label", "")).replace("_", "__")}
    if kind in ("status", "label"):
        props["enabled"] = False
        return props
    props["enabled"] = bool(item.get("enabled"))
    if kind == "profile":
        props["toggle-type"] = "radio"
        props["toggle-state"] = 1 if item.get("checked") else 0
    return props


class DialogError(RuntimeError):
    """The desktop dialog failed to open or complete."""


def desktop_dialog(title: str, *args: str) -> str | None:
    try:
        result = subprocess.run(
            ["kdialog", "--title", title, *args],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180,
        )
    except subprocess.TimeoutExpired as error:
        raise DialogError("Время ожидания диалога истекло.") from error
    except OSError as error:
        raise DialogError("Не удалось запустить KDialog.") from error
    if result.returncode == 1:
        return None
    if result.returncode != 0:
        raise DialogError(f"Не удалось открыть диалог KDE (код {result.returncode}).")
    return result.stdout.removesuffix("\n")


class TrayBackend:
    def __init__(self, socket_path: str):
        self.socket_path = socket_path

    def request(self, action: str, **payload) -> dict:
        message = {"action": action, **payload}
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(30)
            sock.connect(self.socket_path)
            sock.sendall((json.dumps(message, ensure_ascii=False) + "\n").encode("utf-8"))
            chunks = []
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                chunks.append(data)
                if b"\n" in data:
                    break
        lines = b"".join(chunks).splitlines()
        if not lines:
            raise ConnectionError("empty response from backend")
        return json.loads(lines[0].decode("utf-8"))

    def log(self, event: str, details: dict | None = None):
        try:
            self.request("log", event=event, details=details or {})
        except Exception:
            pass


# ── D-Bus: StatusNotifierItem + dbusmenu ──────────────────────────────────────
# Interfaces as installed by KF6 (/usr/share/dbus-1/interfaces/
# kf6_org.kde.StatusNotifierItem.xml) and as served by libdbusmenu (Steam's
# tray menu on the same Deck), trimmed to what this agent implements.

_SNI_XML = """
<node>
  <interface name="org.kde.StatusNotifierItem">
    <property name="Category" type="s" access="read"/>
    <property name="Id" type="s" access="read"/>
    <property name="Title" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="WindowId" type="i" access="read"/>
    <property name="IconThemePath" type="s" access="read"/>
    <property name="Menu" type="o" access="read"/>
    <property name="ItemIsMenu" type="b" access="read"/>
    <property name="IconName" type="s" access="read"/>
    <property name="IconPixmap" type="a(iiay)" access="read"/>
    <property name="OverlayIconName" type="s" access="read"/>
    <property name="OverlayIconPixmap" type="a(iiay)" access="read"/>
    <property name="AttentionIconName" type="s" access="read"/>
    <property name="AttentionIconPixmap" type="a(iiay)" access="read"/>
    <property name="AttentionMovieName" type="s" access="read"/>
    <property name="ToolTip" type="(sa(iiay)ss)" access="read"/>
    <method name="ProvideXdgActivationToken"><arg name="token" type="s" direction="in"/></method>
    <method name="ContextMenu"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
    <method name="Activate"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
    <method name="SecondaryActivate"><arg name="x" type="i" direction="in"/><arg name="y" type="i" direction="in"/></method>
    <method name="Scroll"><arg name="delta" type="i" direction="in"/><arg name="orientation" type="s" direction="in"/></method>
    <signal name="NewTitle"/>
    <signal name="NewIcon"/>
    <signal name="NewAttentionIcon"/>
    <signal name="NewOverlayIcon"/>
    <signal name="NewMenu"/>
    <signal name="NewToolTip"/>
    <signal name="NewStatus"><arg name="status" type="s"/></signal>
  </interface>
</node>
"""

_MENU_XML = """
<node>
  <interface name="com.canonical.dbusmenu">
    <property name="Version" type="u" access="read"/>
    <property name="TextDirection" type="s" access="read"/>
    <property name="Status" type="s" access="read"/>
    <property name="IconThemePath" type="as" access="read"/>
    <method name="GetLayout">
      <arg type="i" name="parentId" direction="in"/>
      <arg type="i" name="recursionDepth" direction="in"/>
      <arg type="as" name="propertyNames" direction="in"/>
      <arg type="u" name="revision" direction="out"/>
      <arg type="(ia{sv}av)" name="layout" direction="out"/>
    </method>
    <method name="GetGroupProperties">
      <arg type="ai" name="ids" direction="in"/>
      <arg type="as" name="propertyNames" direction="in"/>
      <arg type="a(ia{sv})" name="properties" direction="out"/>
    </method>
    <method name="GetProperty">
      <arg type="i" name="id" direction="in"/>
      <arg type="s" name="name" direction="in"/>
      <arg type="v" name="value" direction="out"/>
    </method>
    <method name="Event">
      <arg type="i" name="id" direction="in"/>
      <arg type="s" name="eventId" direction="in"/>
      <arg type="v" name="data" direction="in"/>
      <arg type="u" name="timestamp" direction="in"/>
    </method>
    <method name="EventGroup">
      <arg type="a(isvu)" name="events" direction="in"/>
      <arg type="ai" name="idErrors" direction="out"/>
    </method>
    <method name="AboutToShow">
      <arg type="i" name="id" direction="in"/>
      <arg type="b" name="needUpdate" direction="out"/>
    </method>
    <method name="AboutToShowGroup">
      <arg type="ai" name="ids" direction="in"/>
      <arg type="ai" name="updatesNeeded" direction="out"/>
      <arg type="ai" name="idErrors" direction="out"/>
    </method>
    <signal name="ItemsPropertiesUpdated">
      <arg type="a(ia{sv})" name="updatedProps"/>
      <arg type="a(ias)" name="removedProps"/>
    </signal>
    <signal name="LayoutUpdated">
      <arg type="u" name="revision"/>
      <arg type="i" name="parent"/>
    </signal>
    <signal name="ItemActivationRequested">
      <arg type="i" name="id"/>
      <arg type="u" name="timestamp"/>
    </signal>
  </interface>
</node>
"""

_SNI_IFACE = "org.kde.StatusNotifierItem"
_MENU_IFACE = "com.canonical.dbusmenu"
_WATCHER = "org.kde.StatusNotifierWatcher"
_ITEM_PATH = "/StatusNotifierItem"
_MENU_PATH = "/MenuBar"


def _variant(value):
    """Plain Python value of a dbusmenu property → GLib.Variant."""
    if isinstance(value, bool):
        return GLib.Variant("b", value)
    if isinstance(value, int):
        return GLib.Variant("i", value)
    return GLib.Variant("s", str(value))


class TrayIcons:
    """The SVG icons under unique names in a private dir Plasma loads them from."""

    def __init__(self):
        runtime = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
        self.dir = Path(runtime) / "decky-vpn-tray"
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        for old in self.dir.glob("*.svg"):
            old.unlink(missing_ok=True)
        self.names: dict[str, str] = {}
        self.pixmaps: dict[str, list] = {}
        for state in TRAY_ICON_NAMES:
            data = (TRAY_ASSET_DIR / f"{state}.svg").read_bytes()
            # The content hash in the name keeps Plasma's icon cache from
            # showing an older drawing after an update.
            name = f"decky-vpn-{state}-{hashlib.sha1(data).hexdigest()[:8]}"
            (self.dir / f"{name}.svg").write_bytes(data)
            self.names[state] = name
            self.pixmaps[state] = self._render(self.dir / f"{name}.svg")

    @staticmethod
    def _render(path: Path) -> list:
        """IconPixmap: ARGB32 in network byte order at a few sizes (empty if rendering fails)."""
        if GdkPixbuf is None:
            return []
        out = []
        for size in _PIXMAP_SIZES:
            try:
                pix = GdkPixbuf.Pixbuf.new_from_file_at_size(str(path), size, size)
                if not pix.get_has_alpha():
                    pix = pix.add_alpha(False, 0, 0, 0)
                w, h, stride = pix.get_width(), pix.get_height(), pix.get_rowstride()
                raw = pix.get_pixels()
                rgba = b"".join(raw[y * stride: y * stride + w * 4] for y in range(h))
                argb = bytearray(len(rgba))
                argb[0::4], argb[1::4], argb[2::4], argb[3::4] = rgba[3::4], rgba[0::4], rgba[1::4], rgba[2::4]
                out.append((w, h, bytes(argb)))
            except Exception:
                return []
        return out


class StatusNotifier:
    """Serves the icon and its menu on the session bus and keeps them registered."""

    def __init__(self, icons: TrayIcons, on_click, on_menu_open):
        self.icons = icons
        self.on_click = on_click          # (menu item dict) -> None
        self.on_menu_open = on_menu_open  # () -> None
        self.icon_state = "disconnected"
        self.tooltip = ""
        self.items: list[dict] = []
        self.item_ids: dict[tuple, int] = {}
        self.items_by_id: dict[int, dict] = {}
        self.next_item_id = 1
        self.revision = 1
        self.bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        # register_object_with_closures2 (GLib 2.84) replaces the deprecated register_object.
        register = getattr(self.bus, "register_object_with_closures2", None) or self.bus.register_object
        register(_ITEM_PATH, Gio.DBusNodeInfo.new_for_xml(_SNI_XML).interfaces[0],
                 self._sni_call, self._sni_get, None)
        register(_MENU_PATH, Gio.DBusNodeInfo.new_for_xml(_MENU_XML).interfaces[0],
                 self._menu_call, self._menu_get, None)
        self.name = f"org.kde.StatusNotifierItem-{os.getpid()}-1"
        self.bus.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                           "RequestName", GLib.Variant("(su)", (self.name, 4)),  # DO_NOT_QUEUE
                           None, Gio.DBusCallFlags.NONE, -1, None)
        # (Re-)register whenever the tray host appears, e.g. after plasmashell restarts.
        self._watch = Gio.bus_watch_name_on_connection(
            self.bus, _WATCHER, Gio.BusNameWatcherFlags.NONE, self._watcher_appeared, None)

    def _watcher_appeared(self, connection, name, owner):
        connection.call(_WATCHER, "/StatusNotifierWatcher", _WATCHER, "RegisterStatusNotifierItem",
                        GLib.Variant("(s)", (self.name,)), None, Gio.DBusCallFlags.NONE, -1, None, None)

    # ── state from the agent ──────────────────────────────────────────────────

    def update(self, icon_state: str, tooltip: str, items: list[dict]):
        if icon_state != self.icon_state:
            self.icon_state = icon_state
            self._emit(_ITEM_PATH, _SNI_IFACE, "NewIcon")
        if tooltip != self.tooltip:
            self.tooltip = tooltip
            self._emit(_ITEM_PATH, _SNI_IFACE, "NewToolTip")
        if items != self.items:
            self._set_items(items)
            self.revision += 1
            self._emit(_MENU_PATH, _MENU_IFACE, "LayoutUpdated", GLib.Variant("(ui)", (self.revision, 0)))

    def _emit(self, path, iface, signal, params=None):
        try:
            self.bus.emit_signal(None, path, iface, signal, params)
        except Exception:
            pass

    # ── org.kde.StatusNotifierItem ────────────────────────────────────────────

    def _sni_get(self, connection, sender, path, iface, prop):
        state = self.icon_state
        values = {
            "Category": GLib.Variant("s", "SystemServices"),
            "Id": GLib.Variant("s", "decky-vpn"),
            "Title": GLib.Variant("s", "Decky VPN"),
            "Status": GLib.Variant("s", "Active"),
            "WindowId": GLib.Variant("i", 0),
            "IconThemePath": GLib.Variant("s", str(self.icons.dir)),
            "Menu": GLib.Variant("o", _MENU_PATH),
            "ItemIsMenu": GLib.Variant("b", True),
            "IconName": GLib.Variant("s", self.icons.names[state]),
            "IconPixmap": GLib.Variant("a(iiay)", self.icons.pixmaps[state]),
            "OverlayIconName": GLib.Variant("s", ""),
            "OverlayIconPixmap": GLib.Variant("a(iiay)", []),
            "AttentionIconName": GLib.Variant("s", ""),
            "AttentionIconPixmap": GLib.Variant("a(iiay)", []),
            "AttentionMovieName": GLib.Variant("s", ""),
            "ToolTip": GLib.Variant("(sa(iiay)ss)", ("", [], "Decky VPN", self.tooltip)),
        }
        return values.get(prop)

    def _sni_call(self, connection, sender, path, iface, method, params, invocation):
        # Left click opens the menu by itself (ItemIsMenu); nothing else to do.
        invocation.return_value(None)

    # ── com.canonical.dbusmenu ────────────────────────────────────────────────

    def _set_items(self, items: list[dict]):
        # Plasma can send a click from a layout it opened before a profile
        # disappeared or an update moved the menu items.
        item_ids = {}
        items_by_id = {}
        for index, item in enumerate(items):
            kind = item["kind"]
            key = (kind, item.get("action"), item.get("name"), index if kind in ("label", "separator") else None)
            item_id = self.item_ids.get(key)
            if item_id is None:
                item_id = self.next_item_id
                self.next_item_id += 1
            item_ids[key] = item_id
            items_by_id[item_id] = item
        self.items = items
        self.item_ids = item_ids
        self.items_by_id = items_by_id

    def _item_props(self, item_id: int) -> dict:
        if item_id == 0:
            return {"children-display": GLib.Variant("s", "submenu")}
        item = self.items_by_id.get(item_id)
        if item is not None:
            return {k: _variant(v) for k, v in dbusmenu_properties(item).items()}
        return {}

    def _node(self, item_id: int):
        children = []
        if item_id == 0:
            children = [GLib.Variant("(ia{sv}av)", (i, self._item_props(i), []))
                        for i in self.items_by_id]
        return (item_id, self._item_props(item_id), children)

    def _menu_get(self, connection, sender, path, iface, prop):
        return {
            "Version": GLib.Variant("u", 3),
            "TextDirection": GLib.Variant("s", "ltr"),
            "Status": GLib.Variant("s", "normal"),
            "IconThemePath": GLib.Variant("as", []),
        }.get(prop)

    def _menu_call(self, connection, sender, path, iface, method, params, invocation):
        args = params.unpack()
        if method == "GetLayout":
            invocation.return_value(GLib.Variant("(u(ia{sv}av))", (self.revision, self._node(args[0]))))
        elif method == "GetGroupProperties":
            ids = args[0] or [0, *self.items_by_id]
            invocation.return_value(GLib.Variant("(a(ia{sv}))", ([(i, self._item_props(i)) for i in ids],)))
        elif method == "GetProperty":
            value = self._item_props(args[0]).get(args[1])
            if value is None:
                invocation.return_dbus_error("com.canonical.dbusmenu.Error", "no such property")
            else:
                invocation.return_value(GLib.Variant("(v)", (value,)))
        elif method == "Event":
            self._event(args[0], args[1])
            invocation.return_value(None)
        elif method == "EventGroup":
            for item_id, event_id, _data, _ts in args[0]:
                self._event(item_id, event_id)
            invocation.return_value(GLib.Variant("(ai)", ([],)))
        elif method == "AboutToShow":
            if args[0] == 0:
                GLib.idle_add(lambda: self.on_menu_open() and False)  # run once
            invocation.return_value(GLib.Variant("(b)", (False,)))
        elif method == "AboutToShowGroup":
            invocation.return_value(GLib.Variant("(aiai)", ([], [])))
        else:
            invocation.return_dbus_error("org.freedesktop.DBus.Error.UnknownMethod", method)

    def _event(self, item_id: int, event_id: str):
        if event_id == "clicked":
            GLib.idle_add(self._activate_item, item_id)

    def _activate_item(self, item_id: int):
        item = self.items_by_id.get(item_id)
        if item and item.get("enabled"):
            self.on_click(item)
        return False


class VpnTray:
    def __init__(self, backend: TrayBackend, loop):
        self.backend = backend
        self.loop = loop
        self.state: dict | None = None
        self.busy: str | None = None
        self.refreshing = False
        self.checking_updates = False
        self.version = installed_version()
        self.backend_down_streak = 0
        self.sni = StatusNotifier(TrayIcons(), self.on_menu_click, self.refresh_async)
        self.show()
        self.backend.log("agent.start", {"transport": "sni"})
        self.refresh_async()
        GLib.timeout_add_seconds(_REFRESH_SEC, self.refresh_async)

    def notify(self, title: str, body: str = ""):
        if not shutil.which("notify-send"):
            return
        try:
            proc = subprocess.Popen(["notify-send", "--app-name=Decky VPN", f"--icon={APP_ICON}", title, body],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            # Reap it when it exits, so no zombie is left behind.
            threading.Thread(target=proc.wait, daemon=True).start()
        except Exception:
            pass

    def vpn_status(self) -> dict:
        return _vpn_status(self.state)

    def show(self):
        view = describe(self.state, self.busy)
        self.sni.update(view["icon"], f'{view["status"]} · {self.version}',
                        menu_model(self.state, self.busy, checking_updates=self.checking_updates,
                                   plugin_version=self.version))

    def quit(self):
        self.loop.quit()

    # ── Status polling ────────────────────────────────────────────────────────

    def refresh_async(self):
        if not self.refreshing:
            self.refreshing = True
            threading.Thread(target=self._refresh_worker, daemon=True).start()
        return True

    def _refresh_worker(self):
        try:
            response = self.backend.request("status")
        except Exception as exc:
            response = {"ok": False, "error": str(exc)}
        GLib.idle_add(self._apply_status, response)

    def _apply_status(self, response: dict):
        self.refreshing = False
        # Track sustained backend unavailability and self-exit to avoid orphans.
        if response.get("ok"):
            self.backend_down_streak = 0
        else:
            self.backend_down_streak += 1
            if self.backend_down_streak >= _BACKEND_DOWN_EXIT_STREAK:
                self.backend.log("agent.exit", {"reason": "backend_unreachable"})
                self.quit()
                return False
        self.announce_changes(self.state, response)
        previous = _vpn_status(self.state).get("update") or {}
        update = _vpn_status(response).get("update") or {}
        if update.get("failed") and not previous.get("failed"):
            self.notify("Не удалось установить обновление Decky VPN", "Попробуйте обновить ещё раз.")
        self.state = response
        self.show()
        return False

    def announce_changes(self, before: dict | None, after: dict):
        """Tell the user about things the backend did by itself."""
        if self.busy or not (before and before.get("ok") and after.get("ok")):
            return
        old, new = _vpn_status(before), _vpn_status(after)
        was, now = old.get("state"), new.get("state")
        if was == now:
            return
        name = profile_label(new.get("profile"))
        if was in _TUNNEL_STATES and now == "blocked":
            others = ", ".join(new.get("external_ifaces") or [])
            self.notify("VPN выключен", f"Включился другой VPN ({others})" if others else "Включился другой VPN")
        elif was == "connecting" and now == "no_response":
            self.notify(f"Сервер «{name}» не отвечает" if name else "Сервер не отвечает",
                        "Проверьте интернет или выберите другой профиль")

    # ── Actions ───────────────────────────────────────────────────────────────

    def on_menu_click(self, item: dict):
        if item["kind"] == "profile":
            if item["enabled"] and not item["checked"]:
                self.select_profile(item["name"])
        elif item["kind"] == "action" and item["enabled"]:
            if item["action"] == "toggle":
                self.toggle()
            elif item["action"] in ("check_updates", "install_update"):
                self.update(item.get("version"))
            elif item["action"] == "import_config":
                self.import_profile()
            elif item["action"] == "delete_config":
                self.delete_profile()
            elif item["action"] == "disable_plugin":
                self.disable_plugin()

    def update(self, version: str | None):
        if self.checking_updates:
            return
        self.checking_updates = True
        self.show()
        threading.Thread(target=self._update_worker, args=(version,), daemon=True).start()

    def _update_worker(self, version: str | None):
        response = None
        try:
            if version:
                if self.confirm("Обновление Decky VPN",
                                f"Установить Decky VPN {version}? Decky Loader перезапустится.", "Обновить"):
                    response = self.backend.request("install_update", version=version)
            else:
                response = self.backend.request("check_updates")
        except (DialogError, OSError, ValueError) as error:
            response = {"ok": False, "error": str(error) if isinstance(error, DialogError)
                        else "Не удалось выполнить обновление."}
        GLib.idle_add(self._finish_update, version, response)

    def _finish_update(self, version: str | None, response: dict | None):
        self.checking_updates = False
        if response:
            if not response.get("ok"):
                self.notify("Обновление Decky VPN", response.get("error") or "Не удалось выполнить обновление.")
            else:
                update = response["update"]
                if self.state and self.state.get("status"):
                    self.state["status"]["update"] = update
                if version:
                    self.notify("Обновление Decky VPN запущено", "Decky Loader перезапустится.")
                elif not update.get("version"):
                    self.notify("Обновление Decky VPN", "Новый выпуск не найден.")
        self.show()
        return False

    @staticmethod
    def confirm(title: str, message: str, button: str) -> bool:
        return desktop_dialog(title, "--continue-label", button,
                              "--warningcontinuecancel", f"<p>{escape(message)}</p>") is not None

    def run_action(self, busy: str, action: str, on_done, *, prepare=None, **payload):
        if self.busy:
            return
        self.busy = busy
        self.show()
        self.backend.log(f"{action}.click", {"state": self.vpn_status().get("state"), **payload})

        def worker():
            try:
                request = prepare() if prepare else payload
                response = self.backend.request(action, **request) if request is not None else None
            except Exception as exc:
                response = {"ok": False, "error": str(exc)}
            GLib.idle_add(finish, response)

        def finish(response: dict | None):
            self.busy = None
            if response is None:
                self.show()
                return False
            self.backend.log(f"{action}.result", {"ok": response.get("ok"), "error": response.get("error")})
            if isinstance(response.get("state"), dict):
                self.state = response["state"]
            else:
                self.refresh_async()
            on_done(response)
            self.show()
            return False

        threading.Thread(target=worker, daemon=True).start()

    def toggle(self):
        view = describe(self.state, self.busy)
        if not view["toggle_enabled"]:
            return
        turning_off = view["turns_off"]

        def done(response: dict):
            if response.get("ok"):
                if turning_off:
                    self.notify("VPN выключен")
                else:
                    self.notify("VPN включён", profile_label(response.get("target")))
            else:
                title = "Не удалось отключить VPN" if turning_off else "Не удалось подключить VPN"
                self.notify(title, response.get("error") or "Неизвестная ошибка")

        self.run_action("off" if turning_off else "on", "toggle", done)

    def select_profile(self, name: str):
        def done(response: dict):
            if response.get("ok"):
                if response.get("switched"):
                    self.notify("VPN включён", profile_label(response.get("name")))
            elif response.get("restored"):
                self.notify(f"Профиль «{profile_label(name)}» не подключился",
                            f"VPN работает через «{profile_label(response['restored'])}». "
                            + (response.get("error") or ""))
            else:
                self.notify("Не удалось подключить профиль", response.get("error") or "Неизвестная ошибка")

        switching = self.vpn_status().get("state") in _TUNNEL_STATES
        self.run_action("switch" if switching else "select", "select_config", done, name=name)

    def import_profile(self):
        def prepare():
            path = desktop_dialog("Добавить профиль VPN", "--getopenfilename", f"{Path.home()}/")
            return {"path": path} if path else None

        def done(response: dict):
            if response.get("ok"):
                title = "Профиль обновлён" if response.get("replaced") else "Профиль добавлен"
                self.notify(title, profile_label(response.get("name")))
            else:
                self.notify("Не удалось добавить профиль", response.get("error") or "Неизвестная ошибка")

        self.run_action("import", "import_config", done, prepare=prepare)

    def delete_profile(self):
        configs = tuple((self.state or {}).get("configs") or ())
        if not configs:
            return

        def prepare():
            name = configs[0]
            if len(configs) > 1:
                choices = {str(i): candidate for i, candidate in enumerate(configs, 1)}
                rows = [value for key, candidate in choices.items() for value in (key, profile_label(candidate))]
                choice = desktop_dialog("Удаление профиля", "--menu", "Выберите профиль", "--", *rows)
                name = choices.get(choice)
                if name is None:
                    return None

            message = f"Удалить профиль «{profile_label(name)}»? Если он подключён, его VPN будет отключён."
            if self.confirm("Удаление профиля", message, "Удалить"):
                return {"name": name}
            return None

        def done(response: dict):
            if response.get("ok"):
                self.notify("Профиль удалён", profile_label(response.get("name")))
            else:
                self.notify("Не удалось удалить профиль", response.get("error") or "Неизвестная ошибка")

        self.run_action("delete", "delete_config", done, prepare=prepare)

    def disable_plugin(self):
        def done(response: dict):
            if response.get("ok"):
                self.notify("Decky VPN выключен",
                            "Откройте Decky VPN с рабочего стола или из раздела «Интернет» в меню KDE.")
                self.quit()
            else:
                self.notify("Не удалось выключить плагин", response.get("error") or "Decky VPN не отвечает")

        self.run_action("plugin", "disable_plugin", done)


def _load_gi():
    global GLib, Gio, GdkPixbuf
    import gi

    from gi.repository import Gio as _Gio, GLib as _GLib

    GLib, Gio = _GLib, _Gio
    try:  # optional: only for the IconPixmap fallback
        gi.require_version("GdkPixbuf", "2.0")
        from gi.repository import GdkPixbuf as _GdkPixbuf

        GdkPixbuf = _GdkPixbuf
    except Exception:
        GdkPixbuf = None


def enable_from_launcher(backend: TrayBackend) -> int:
    """Ask the running Decky backend to restore the tray icon."""
    try:
        response = backend.request("enable_plugin")
        if response.get("ok") and response.get("enabled"):
            return 0
    except (OSError, ValueError):
        pass

    error = "Проверьте, что Decky Loader запущен и плагин Decky VPN установлен."
    print(f"Decky VPN. {error}", file=sys.stderr)
    try:
        subprocess.run(["notify-send", "--app-name=Decky VPN", f"--icon={APP_ICON}",
                        "Не удалось открыть Decky VPN", error], timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        pass
    return 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", required=True)
    parser.add_argument("--enable-plugin", action="store_true", help="restore the tray icon through Decky")
    args = parser.parse_args()
    backend = TrayBackend(args.socket)
    if args.enable_plugin:
        return enable_from_launcher(backend)

    _load_gi()
    loop = GLib.MainLoop()
    VpnTray(backend, loop)
    loop.run()


if __name__ == "__main__":
    sys.exit(main())
