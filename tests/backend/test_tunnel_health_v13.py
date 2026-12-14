"""
Tunnel health in get_status() as revised for 1.3.0: SPEC-9.5, SPEC-9.6, SPEC-9.7
(tests/SPEC.md section 9), with "no processes" (SPEC-17.3, SPEC-17.4).

The host is simulated by Tunnels (below), the answer of a ProcessSpy
(tests/backend/test_system_state.py) to the plugin's commands:

* a userspace daemon's tunnel (wireguard-go, amneziawg-go): `wg-quick|awg-quick
  up FILE` makes a TUN interface in the fake /sys/class/net (DEVTYPE=tun) and
  starts a FakeUapiDaemon on /var/run/wireguard|amneziawg/IFACE.sock, which
  answers every `get` with the peer's handshake, rx_bytes, tx_bytes and timings
  at that moment (Peer; reply as test_uapi_network_clock.daemon_reply);
* a kernel module's interface (DEVTYPE=wireguard|amneziawg, no socket):
  `wg|awg show IFACE latest-handshakes` prints Tunnels.shows[IFACE] (wg(8): one
  `<public key>\\t<unix time>` line per peer, 0 = no handshake yet).

Every interface has _SYS_NET_DIR/IFACE/ifindex. Like the kernel, the host gives
a new interface the next index; a test can ask for a given one to isolate a
rule. home.conf's interface is `home` (SPEC-5.3). In amneziawg-go rx_bytes
counts the server's handshake messages too (device/receive.go), so a tunnel
whose rx stands still has had no answer at all, and a new handshake comes with
new rx.

Plugin time runs on a VirtualClock (tests/support/fake_host.py): monotonic
time is the plugin's clock (SPEC-9.7), wall time stamps the handshakes. The
numbers are the SPEC's, not the plugin's constants.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import contextlib
import os
import unittest
from pathlib import Path

from decky_vpn_core import core
from tests.backend.test_system_state import (
    AMNEZIAWG_DIR, WIREGUARD_DIR, FakeSysfs, FakeUapiDaemon, ProcessSpy, call_with_deadline, clear_system_dirs,
    gamescope_session, hexkey, stale_socket, write_session,
)
from tests.backend.test_uapi_network_clock import daemon_reply
from tests.support.fake_host import AWG_CONF, PEER_PUBLIC_KEY, WG_CONF, VirtualClock, quick_target

OTHER_PEER = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="  # a second peer in `wg show` output

NO_HANDSHAKE_WINDOW = 15  # SPEC-9.6: `connecting` for the first 15 s
RX_SILENCE = 40           # SPEC-9.7: _STALL_RX_SILENCE_SEC
TX_MIN = 1024             # SPEC-9.7: _STALL_TX_MIN_BYTES
CACHE = 2                 # SPEC-9.7: _HEALTH_CACHE_SEC
INITIATION = 148          # bytes of a WireGuard handshake initiation


def keys_live(reject_after=180, rekey_timeout=5):
    """SPEC-9.7: how long session keys live: reject_after (or 180) + 2 × rekey_timeout (or 5) + 15 s."""
    return reject_after + 2 * rekey_timeout + 15


# ── the simulated host ───────────────────────────────────────────────────────


class Sysfs(FakeSysfs):
    """FakeSysfs plus the `ifindex` file the kernel puts in every interface's directory."""

    def add(self, name, devtype=None, link=True, ifindex=None):
        if ifindex is not None:
            self.ifindex = ifindex  # FakeSysfs writes it as IFINDEX= into uevent
        index = self.ifindex
        super().add(name, devtype=devtype, link=link)
        (env.SYS_NET_DIR / name / "ifindex").write_text(f"{index}\n")
        return index


class Peer:
    """The tunnel's peer as the daemon reports it at the moment of a request (the tests change it)."""

    def __init__(self):
        self.handshake = 0  # last_handshake_time_sec: unix time, 0 = never
        self.rx = 0         # rx_bytes
        self.tx = 0         # tx_bytes
        self.timings = {}   # device-level AmneziaWG timings, e.g. {"reject_after_time": "150-180"}
        self.others = ()    # further peers, as daemon_reply() takes them

    def entry(self):
        return {"key": hexkey("health-peer"), "endpoint": "192.0.2.44:443", "sec": self.handshake,
                "nsec": 250_000_000 if self.handshake else 0, "tx": self.tx, "rx": self.rx}


class Tunnels:
    """The host side of the plugin's tunnels (see the module docstring); answer() answers the commands."""

    def __init__(self, sysfs, userspace):
        self.sysfs = sysfs
        self.userspace = userspace
        self.flavours = {}      # interface that is up -> "awg" (AmneziaWG) | "wg" (WireGuard)
        self.daemons = {}       # interface -> FakeUapiDaemon (userspace)
        self.peers = {}         # interface -> Peer, kept over down/up: the tests set the numbers
        self.shows = {}         # interface -> (rc, stdout) of `wg|awg show IFACE latest-handshakes` (kernel)
        self.next_ifindex = 40  # the next new interface's index
        self.up_ifindex = None  # if set, the index `up` gives (to isolate a rule; the kernel would not reuse one)

    def peer(self, iface):
        return self.peers.setdefault(iface, Peer())

    @staticmethod
    def socket_path(iface, flavour):
        return (AMNEZIAWG_DIR if flavour == "awg" else WIREGUARD_DIR) / f"{iface}.sock"

    def _body(self, iface, flavour):
        peer = self.peer(iface)
        awg = flavour == "awg"
        return lambda: daemon_reply(peers=(peer.entry(), *peer.others), awg=awg,
                                    timings=peer.timings if awg else None)

    def create(self, iface, flavour, ifindex=None):
        """Interface `iface` appears; returns its ifindex."""
        if ifindex is None:
            ifindex = self.next_ifindex
            self.next_ifindex += 1
        if self.userspace:
            self.sysfs.add(iface, devtype="tun", ifindex=ifindex)
            self.daemons[iface] = FakeUapiDaemon(self.socket_path(iface, flavour), body=self._body(iface, flavour))
        else:
            self.sysfs.add(iface, devtype="amneziawg" if flavour == "awg" else "wireguard", ifindex=ifindex)
        self.flavours[iface] = flavour
        return ifindex

    def remove(self, iface):
        daemon = self.daemons.pop(iface, None)
        if daemon is not None:
            daemon.stop()
        self.sysfs.remove(iface)
        self.flavours.pop(iface, None)

    def recreate(self, iface, ifindex=None):
        """Replace the link with another link created and marked by the plugin."""
        flavour = self.flavours[iface]
        alias = env.SYS_NET_DIR / iface / "ifalias"
        marker = alias.read_text()
        self.remove(iface)
        index = self.create(iface, flavour, ifindex)
        alias.write_text(marker)
        return index

    def break_socket(self, iface, stale=False, **daemon_kwargs):
        """The daemon of `iface` no longer answers properly: a dead socket (stale) or a FakeUapiDaemon mode/errno."""
        flavour = self.flavours[iface]
        path = self.socket_path(iface, flavour)
        daemon = self.daemons.pop(iface, None)
        if daemon is not None:
            daemon.stop()
        with contextlib.suppress(FileNotFoundError):
            path.unlink()
        if stale:
            stale_socket(path)
        else:
            self.daemons[iface] = FakeUapiDaemon(path, body=self._body(iface, flavour), **daemon_kwargs)

    @staticmethod
    def ifindex(iface):
        return int((env.SYS_NET_DIR / iface / "ifindex").read_text())

    def stop(self):
        for iface in list(self.flavours):
            self.remove(iface)

    def answer(self, argv):
        tool = os.path.basename(argv[0]) if argv else ""
        if tool in ("wg-quick", "awg-quick") and len(argv) >= 3 and argv[1] in ("up", "down"):
            path, iface = quick_target(tool, argv[2])
            if iface is None or not Path(path).is_file():
                return 1, "", f"{tool}: `{path}' does not exist"
            if argv[1] == "up":
                if iface in self.flavours:
                    return 1, "", f"{tool}: `{iface}' already exists"
                self.create(iface, "awg" if tool == "awg-quick" else "wg", self.up_ifindex)
                env.simulate_quick_ownership(path, iface)
                return 0, "", ""
            if iface not in self.flavours:
                return 1, "", f"{tool}: `{iface}' is not a WireGuard interface"
            self.remove(iface)
            return 0, "", ""
        if tool == "ip" and "link" in argv and ("delete" in argv or "del" in argv):
            iface = argv[-1]
            if iface not in self.flavours:
                return 1, "", f'Cannot find device "{iface}"'
            self.remove(iface)
            return 0, "", ""
        if tool in ("wg", "awg") and len(argv) == 4 and argv[1] == "show" and argv[3] == "latest-handshakes":
            iface = argv[2]
            if iface not in self.flavours:
                return 1, "", "Unable to access interface: No such device"
            if self.userspace:  # wg(8) reaches a userspace interface through its socket
                return 0, f"{PEER_PUBLIC_KEY}\t{self.peer(iface).handshake}", ""
            rc, out = self.shows.get(iface, (0, ""))
            return rc, out, "" if rc == 0 else "Unable to access interface: Protocol not supported"
        if tool == "resolvconf":
            return 0, "", ""
        return 1, "", f"{tool}: not simulated by this test"


# ── test base ────────────────────────────────────────────────────────────────


class HealthTest(unittest.TestCase):
    """A first-run plugin, a simulated host (Tunnels), plugin time on a VirtualClock, every command spied on."""

    USERSPACE = True  # the tunnels are userspace daemons'; False: the kernel module's

    def setUp(self):
        env.reset_state()
        clear_system_dirs()
        self.addCleanup(clear_system_dirs)
        self.sysfs = Sysfs()
        self.addCleanup(self.sysfs.cleanup)
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.clock = VirtualClock().install(stack)
        self.tunnels = Tunnels(self.sysfs, userspace=self.USERSPACE)
        stack.callback(self.tunnels.stop)
        self.spy = ProcessSpy(self.tunnels.answer).install(stack)
        stack.enter_context(env.patched("_tool_available", lambda *args, **kwargs: True))
        self.write_mode()
        self.plugin = env.make_plugin()

    @staticmethod
    def write_mode():
        # vpn_up() reads the mode (SPEC-17.2): a decisive session file answers that without a process.
        write_session("2", gamescope_session("2"), fifo=False)

    def fresh(self):
        """Back to a first run: no tunnels, no profiles, a new plugin (interface indexes keep counting)."""
        self.tunnels.stop()
        self.tunnels.peers.clear()
        self.tunnels.shows.clear()
        self.tunnels.up_ifindex = None
        clear_system_dirs()
        self.write_mode()
        env.reset_state()
        self.plugin = env.make_plugin()
        self.spy.clear()

    def add(self, name="home.conf", content=AWG_CONF):
        res = env.run(self.plugin.add_config(name, content))
        self.assertIs(res.get("ok"), True, f"precondition: add_config({name!r}) -> {res}")
        return res["name"]

    def connect(self, name):
        """vpn_up(name): the plugin brings the tunnel up (down first if it is up, SPEC-8.10)."""
        res = env.run(self.plugin.vpn_up(name))
        self.assertIs(res.get("ok"), True, f"precondition: vpn_up({name!r}) -> {res}")
        self.assertIn("home", self.tunnels.flavours, "precondition: the tunnel is up")

    def status(self):
        st = env.run(self.plugin.get_status())
        self.assertIsInstance(st, dict)
        return st

    def state(self):
        st = self.status()
        self.assertEqual(st.get("active_ifaces"), ["home"], f"precondition: the plugin's tunnel is up: {st}")
        return st["state"]

    def state_within(self, deadline):
        finished, value, error, _ = call_with_deadline(self.state, deadline, unblock=self.tunnels.stop)
        self.assertTrue(finished, f"get_status() did not return within {deadline} s")
        if error is not None:
            raise error
        return value

    def at(self, moment):
        self.assertGreaterEqual(moment, self.clock.now, "test bug: plugin time runs forward only")
        self.clock.now = moment

    def state_at(self, moment):
        self.at(moment)
        return self.state()

    def stamp(self, age):
        """A handshake `age` seconds ago, as unix time."""
        return int(self.clock.wall()) - age

    def assertNoProcesses(self, what):
        self.assertEqual(self.spy.commands(), [], f"{what} started processes (SPEC-17.3, SPEC-17.4)")


# ── SPEC-9.6: userspace daemon ───────────────────────────────────────────────


class UserspaceDaemonHealth(HealthTest):
    """SPEC-9.6: a userspace daemon's tunnel: handshake and counters from its UAPI socket, no processes."""

    def test_handshake_from_the_socket(self):
        """SPEC-9.6: a userspace daemon's tunnel (it has <iface>.sock: amneziawg-go for an AmneziaWG profile,
        wireguard-go for a WireGuard one) with a handshake -> connected, status after status as the panel
        asks (every 4-5 s); the answer comes from the socket, no process is started (no `wg show`)."""
        for content, directory in ((AWG_CONF, AMNEZIAWG_DIR), (WG_CONF, WIREGUARD_DIR)):
            with self.subTest(daemon=directory.name):
                self.fresh()
                name = self.add("home.conf", content)
                peer = self.tunnels.peer("home")
                peer.handshake, peer.rx, peer.tx = self.stamp(3), 4_000, 6_000
                self.connect(name)
                daemon = self.tunnels.daemons["home"]
                self.assertEqual(daemon.path, directory / "home.sock", "precondition")
                self.spy.clear()
                for _ in range(12):
                    self.clock.advance(4.5)
                    peer.rx += 1_500  # the server answers
                    peer.tx += 1_200
                    self.assertEqual(self.state(), "connected")
                self.assertNoProcesses("get_status() for a userspace daemon's tunnel")
                self.assertTrue(daemon.gets(), "the daemon's socket was not asked")

    def test_no_handshake_is_connecting_then_no_response(self):
        """SPEC-9.6, SPEC-9.7: a daemon reporting no handshake (0) -> connecting for the first 15 s after the
        plugin brought the tunnel up, then no_response — while handshake initiations go out and nothing comes
        back, which is not a stall (no handshake yet) but the 15 s rule; no process for any of it."""
        name = self.add()
        peer = self.tunnels.peer("home")
        up_at = self.clock.now
        self.connect(name)
        self.spy.clear()
        for offset in (0, 5, 10, NO_HANDSHAKE_WINDOW - 1):
            peer.tx = INITIATION * (offset // 5 + 1)  # one initiation per RekeyTimeout (5 s)
            self.assertEqual(self.state_at(up_at + offset), "connecting", f"{offset} s after up")
        for offset in (NO_HANDSHAKE_WINDOW + 1, RX_SILENCE + 20, 600, 3600):
            peer.tx += 20 * INITIATION
            self.assertEqual(self.state_at(up_at + offset), "no_response", f"{offset} s after up")
        self.assertNoProcesses("get_status() for a daemon without a handshake")

    def test_window_from_first_sight(self):
        """SPEC-9.6: a daemon's tunnel the plugin did not bring up (e.g. from before a plugin restart), no
        handshake: the 15 s count from the first status that sees it."""
        self.add()
        self.tunnels.create("home", "awg")
        (env.SYS_NET_DIR / "home" / "ifalias").write_text(core._OWNED_IFACE_ALIAS)
        self.clock.advance(300)  # up for a while, nobody asked
        seen = self.clock.now
        self.assertEqual(self.state(), "connecting")
        self.assertEqual(self.state_at(seen + NO_HANDSHAKE_WINDOW - 1), "connecting")
        self.assertEqual(self.state_at(seen + NO_HANDSHAKE_WINDOW + 1), "no_response")
        self.assertNoProcesses("get_status() for a daemon without a handshake")

    def test_handshake_arriving_later(self):
        """SPEC-9.6: once the daemon reports a handshake (> 0) the state is connected, also after no_response."""
        name = self.add()
        peer = self.tunnels.peer("home")
        up_at = self.clock.now
        self.connect(name)
        peer.tx = 4 * INITIATION
        self.assertEqual(self.state_at(up_at + NO_HANDSHAKE_WINDOW + 5), "no_response", "precondition")
        self.at(up_at + NO_HANDSHAKE_WINDOW + 8)
        peer.handshake, peer.rx, peer.tx = self.stamp(1), 92, peer.tx + INITIATION + 32  # the response, a keepalive
        self.assertEqual(self.state(), "connected")

    def test_newest_of_several_peers(self):
        """SPEC-9.6: the newest handshake of all the daemon's peers counts: one of two peers answered ->
        connected; neither -> no_response after the 15 s. Each case on a tunnel the plugin has just brought up."""
        name = self.add()
        peer = self.tunnels.peer("home")
        silent = {"key": hexkey("second-peer"), "endpoint": "198.51.100.7:51820", "sec": 0, "nsec": 0,
                  "tx": 2 * INITIATION, "rx": 0}
        cases = (("the first peer answered", True, (silent,), "connected"),
                 ("the second peer answered", False, ({**silent, "sec": self.stamp(4), "rx": 3_000},), "connected"),
                 ("neither answered", False, (silent,), "no_response"))
        for label, first_answered, others, expected in cases:
            with self.subTest(label):
                peer.handshake = self.stamp(4) if first_answered else 0
                peer.rx, peer.tx, peer.others = (2_000 if first_answered else 0), 5_000, others
                up_at = self.clock.now
                self.connect(name)
                self.assertEqual(self.state_at(up_at + NO_HANDSHAKE_WINDOW + 1), expected)

    def test_no_answer_from_the_socket_is_connected(self):
        """SPEC-9.6 (with SPEC-17.3): no answer from the daemon's socket -> connected (no claim of a failure
        without data), also long after the 15 s, and no `wg show` instead: the daemon was killed (connection
        refused), it hangs up, it stops before errno=, it answers errno=-5, it never answers. (Its last
        complete answer would say "no handshake", so a state taken from a broken answer would show.)"""
        name = self.add()
        up_at = self.clock.now
        self.connect(name)
        self.spy.clear()
        self.at(up_at + NO_HANDSHAKE_WINDOW + 1)
        cases = {"connection refused": {"stale": True}, "hangs up": {"mode": "hangup"},
                 "stops before errno=": {"mode": "truncate"}, "errno=-5": {"errno": -5},
                 "never answers": {"mode": "silent"}}
        for label, how in cases.items():
            with self.subTest(label):
                self.tunnels.break_socket("home", **how)
                for _ in range(2):
                    self.clock.advance(CACHE + 1)
                    self.assertEqual(self.state_within(15), "connected")
        self.assertNoProcesses("get_status() when the daemon's socket does not answer")


# ── SPEC-9.6: kernel interface ───────────────────────────────────────────────


class KernelInterfaceHealth(HealthTest):
    """SPEC-9.6: a kernel module's interface (no UAPI socket): `wg|awg show IFACE latest-handshakes`, but only
    until the first handshake is seen on that interface."""

    USERSPACE = False

    def show(self, *stamps, rc=0):
        """What `show home latest-handshakes` prints from now on: one `<public key>\\t<unix time>` per peer."""
        lines = (f"{key}\t{stamp}" for key, stamp in zip((PEER_PUBLIC_KEY, OTHER_PEER), stamps))
        self.tunnels.shows["home"] = (rc, "\n".join(lines))

    def shown(self, tool):
        """`TOOL show home latest-handshakes` commands since the spy was last cleared."""
        return [argv for argv in self.spy.ran(tool) if argv[1:] == ["show", "home", "latest-handshakes"]]

    def test_show_only_until_the_first_handshake(self):
        """SPEC-9.6: until the first handshake the state comes from `wg show` (`awg show` for AmneziaWG):
        connecting, no_response, then connected once a peer's time is > 0. From then on, while it is the same
        interface (same ifindex) and the plugin has not brought it up again, no process is started for it and
        the state is connected, hours later as well (the kernel module re-handshakes by itself, after a sleep
        too). `show` would now print no handshake at all, so asking it would show in the state as well."""
        for content, tool in ((WG_CONF, "wg"), (AWG_CONF, "awg")):
            with self.subTest(tool=tool):
                self.fresh()
                name = self.add("home.conf", content)
                self.show(0, 0)
                up_at = self.clock.now
                self.connect(name)
                index = self.tunnels.ifindex("home")
                self.spy.clear()
                self.assertEqual(self.state_at(up_at + 5), "connecting")
                self.assertEqual(self.state_at(up_at + NO_HANDSHAKE_WINDOW + 5), "no_response")
                self.show(0, self.stamp(1))  # the server answered
                self.assertEqual(self.state_at(up_at + NO_HANDSHAKE_WINDOW + 10), "connected")
                self.assertTrue(self.shown(tool), f"the handshake was not asked through `{tool} show`")
                self.spy.clear()
                self.show(0, 0)
                for offset in (60, 600, 7200):
                    self.assertEqual(self.state_at(up_at + offset), "connected", f"{offset} s after up")
                self.assertEqual(self.tunnels.ifindex("home"), index, "precondition: the same interface")
                self.assertEqual(self.shown(tool), [], f"`{tool} show` ran after the first handshake")
                self.assertNoProcesses("get_status() after the first handshake on a kernel interface")

    def test_new_ifindex_is_asked_again(self):
        """SPEC-9.6: a new ifindex in _SYS_NET_DIR/home/ifindex is another interface (here the profile's
        interface was replaced by a fresh marked link): `wg show` is asked again and its answer
        counts; after the new interface's first handshake the asking stops again."""
        self.add("home.conf", WG_CONF)
        self.connect("home.conf")  # a link already marked by the plugin
        self.show(self.stamp(3))
        self.assertEqual(self.state(), "connected")
        self.assertTrue(self.shown("wg"), "precondition: the first handshake comes from `wg show`")
        self.clock.advance(60)
        self.spy.clear()
        self.show(0)
        self.assertEqual(self.state(), "connected")
        self.assertEqual(self.shown("wg"), [], "precondition (SPEC-9.6): the same interface, no `wg show`")

        self.tunnels.recreate("home", ifindex=8)
        self.clock.advance(5)
        self.assertNotEqual(self.state(), "connected", "the new interface (no handshake) is still judged by the old one")
        self.assertTrue(self.shown("wg"), "`wg show` was not asked for the new interface")
        self.assertEqual(self.state_at(self.clock.now + NO_HANDSHAKE_WINDOW + 1), "no_response")

        self.show(self.stamp(1))  # the new interface's first handshake
        self.clock.advance(3)
        self.assertEqual(self.state(), "connected")
        self.spy.clear()
        self.show(0)
        self.clock.advance(600)
        self.assertEqual(self.state(), "connected")
        self.assertEqual(self.shown("wg"), [], "`wg show` ran after the new interface's first handshake")

    def test_plugin_bringing_it_up_again_asks_again(self):
        """SPEC-9.6: once the plugin brings the interface up again, `wg show` is asked again and the 15 s count
        starts from that `up` — with a new ifindex, and with the same one (only to isolate the rule: the
        kernel gives a new interface a new index)."""
        for label in ("new ifindex", "same ifindex"):
            with self.subTest(label):
                self.fresh()
                name = self.add("home.conf", WG_CONF)
                self.show(self.stamp(2))
                self.connect(name)
                self.assertEqual(self.state(), "connected", "precondition")
                index = self.tunnels.ifindex("home")
                self.clock.advance(30)
                self.tunnels.up_ifindex = index if label == "same ifindex" else None
                self.show(0)  # the new tunnel has no handshake yet
                up_again = self.clock.now
                self.connect(name)  # vpn_up of the profile that is up: down, then up (SPEC-8.10)
                self.assertEqual(self.tunnels.ifindex("home") == index, label == "same ifindex", "precondition")
                self.spy.clear()
                self.assertEqual(self.state_at(up_again + 5), "connecting")
                self.assertTrue(self.shown("wg"), "`wg show` was not asked after the plugin's new `up`")
                self.assertEqual(self.state_at(up_again + NO_HANDSHAKE_WINDOW + 1), "no_response")


# ── SPEC-9.7: stalled userspace tunnel ───────────────────────────────────────


class StalledTunnel(HealthTest):
    """SPEC-9.7 (and SPEC-9.5): a userspace daemon's tunnel that has worked and stops getting answers."""

    def setUp(self):
        super().setUp()
        self.name = self.add()  # home.conf, AmneziaWG: amneziawg-go serves `home`
        self.peer = self.tunnels.peer("home")
        self.peer.handshake, self.peer.rx, self.peer.tx = self.stamp(5), 52_000, 81_000
        self.connect(self.name)
        self.daemon = self.tunnels.daemons["home"]
        self.spy.clear()

    def first_reading(self):
        """A status that reads the counters as they are (for a fresh count: where it starts)."""
        self.assertEqual(self.state(), "connected", "precondition: a working tunnel")
        return self.clock.now

    def verdict(self, silence, sent, handshake_age, timings=None):
        """The state when the server has sent nothing for `silence` s while `sent` bytes went out, the last
        handshake being `handshake_age` s old by then. A fresh plugin (a fresh count) reads the counters when
        the silence starts and `silence` s later."""
        self.assertGreaterEqual(handshake_age, silence, "test bug: a handshake during the silence is an answer")
        self.plugin = env.make_plugin()
        self.peer.timings = dict(timings or {})
        start = self.clock.now
        self.peer.handshake = int(self.clock.wall()) + silence - handshake_age
        self.assertEqual(self.state(), "connected", "precondition: the first reading")
        self.peer.tx += sent
        return self.state_at(start + silence)

    def test_documented_constants(self):
        """SPEC-9.7: _STALL_RX_SILENCE_SEC is 40 s, _STALL_TX_MIN_BYTES 1024 bytes, _HEALTH_CACHE_SEC 2 s."""
        self.assertEqual((core._STALL_RX_SILENCE_SEC, core._STALL_TX_MIN_BYTES, core._HEALTH_CACHE_SEC),
                         (RX_SILENCE, TX_MIN, CACHE))

    def test_silent_server_while_packets_go_out(self):
        """SPEC-9.7: the server stopped answering: rx_bytes stays the same for 40 s while tx_bytes grows by
        1024 bytes (the panel asks every 5 s) -> no_response from then on; deciding it starts no process."""
        start = self.first_reading()
        for offset in range(5, RX_SILENCE, 5):
            self.peer.tx += TX_MIN // 8  # 128 bytes every 5 s
            self.assertEqual(self.state_at(start + offset), "connected", f"{offset} s without an answer")
        self.peer.tx += TX_MIN // 8  # 1024 bytes in 40 s
        self.assertEqual(self.state_at(start + RX_SILENCE), "no_response")
        for offset in (RX_SILENCE + 5, 300):
            self.peer.tx += 500
            self.assertEqual(self.state_at(start + offset), "no_response", f"{offset} s without an answer")
        self.assertNoProcesses("get_status() deciding a stall")

    def test_thresholds(self):
        """SPEC-9.7: stalled only after 40 s or more without rx and with 1024 bytes or more sent in that time
        (the last handshake young): 39 s -> not yet, 1023 bytes -> not yet, 40 s and 1024 bytes -> no_response."""
        cases = ((RX_SILENCE - 1, 100_000, "connected"), (RX_SILENCE, TX_MIN - 1, "connected"),
                 (RX_SILENCE, TX_MIN, "no_response"))
        for silence, sent, expected in cases:
            with self.subTest(silence=silence, sent=sent):
                self.assertEqual(self.verdict(silence, sent, handshake_age=silence + 5), expected)

    def test_quiet_tunnel_is_not_stalled(self):
        """SPEC-9.7: a quiet tunnel — nothing goes out, nothing comes back — is not stalled, however long it
        stays quiet and however old its last handshake gets."""
        start = self.first_reading()
        for offset in (RX_SILENCE, keys_live() + 1, 3600, 86_400):
            self.assertEqual(self.state_at(start + offset), "connected", f"{offset} s quiet")

    def test_little_traffic_counts_once_the_keys_have_expired(self):
        """SPEC-9.7: under 1024 bytes sent in 40 s without rx is a stall only if the last handshake is older
        than session keys live: reject_after (or 180) + 2 × rekey_timeout (or 5) + 15 s, from the upper
        bounds of the daemon's AmneziaWG timings."""
        timings = (
            ("no timings (the defaults)", {}, keys_live()),
            ("both, as ranges", {"rekey_after_time": "80-90", "rekey_timeout": "4-7", "reject_after_time": "100-120",
                                 "keepalive_timeout": "8-12"}, keys_live(120, 7)),
            ("only reject_after_time", {"reject_after_time": "120"}, keys_live(120, 5)),
            ("only rekey_timeout", {"rekey_timeout": "7"}, keys_live(180, 7)),
        )
        for label, values, live in timings:
            for age, expected in ((live - 1, "connected"), (live + 1, "no_response")):
                with self.subTest(label, keys_live=live, handshake_age=age):
                    self.assertEqual(self.verdict(RX_SILENCE + 5, 64, handshake_age=age, timings=values), expected)
        with self.subTest("a single byte is enough once the keys have expired"):
            self.assertEqual(self.verdict(RX_SILENCE + 5, 1, handshake_age=keys_live() + 1), "no_response")

    def test_answer_from_the_server_ends_the_stall(self):
        """SPEC-9.7: rx_bytes changing (the server answers again) -> connected; the count starts there, with the
        tx_bytes of that moment: stalled again only 40 s later and with 1024 bytes sent since that answer."""
        start = self.first_reading()
        self.peer.tx += 2_000
        self.assertEqual(self.state_at(start + RX_SILENCE), "no_response", "precondition: stalled")
        self.at(start + RX_SILENCE + 3)
        self.peer.handshake = self.stamp(1)  # a new handshake: the server's response came in
        self.peer.rx += 92
        self.peer.tx += INITIATION
        self.assertEqual(self.state(), "connected")
        answered_at = self.clock.now
        self.peer.tx += TX_MIN - 1
        self.assertEqual(self.state_at(answered_at + RX_SILENCE), "connected", "1023 bytes since the answer")
        self.peer.tx += 1
        self.assertEqual(self.state_at(answered_at + RX_SILENCE + 3), "no_response", "1024 bytes since the answer")

    def test_tx_going_down_starts_the_count_again(self):
        """SPEC-9.7: tx_bytes going down starts the count again (rx_bytes stays the same here, so only tx
        tells): from that reading on, 40 s without rx and the bytes sent since decide."""
        start = self.first_reading()  # tx 81_000
        self.peer.tx = 500
        self.assertEqual(self.state_at(start + 30), "connected")
        self.peer.tx += 5_000
        self.assertEqual(self.state_at(start + 60), "connected", "30 s after the count started again")
        self.assertEqual(self.state_at(start + 70), "no_response", "40 s and 5000 bytes since tx went down")

    def test_new_interface_starts_the_count_again(self):
        """SPEC-9.7: a new ifindex is a new interface and starts the count again. Here the interface is made
        again with the ownership marker and its counters happen to look like a continuation (the same handshake and
        rx_bytes, more tx_bytes), so only the ifindex tells."""
        start = self.first_reading()
        old = self.tunnels.ifindex("home")
        self.at(start + 20)
        self.peer.tx += 2_000
        self.tunnels.recreate("home")
        self.assertNotEqual(self.tunnels.ifindex("home"), old, "precondition: a new ifindex")
        self.assertEqual(self.state_at(start + 45), "connected",
                         "the old interface's count went on (45 s without rx, 2000 bytes sent)")
        self.peer.tx += 500
        self.assertEqual(self.state_at(start + 65), "connected")
        self.peer.tx += 600
        self.assertEqual(self.state_at(start + 85), "no_response",
                         "40 s and 1100 bytes since the new interface's first reading")

    def test_plugin_bringing_the_tunnel_up_again_starts_the_count_again(self):
        """SPEC-9.7: the plugin bringing the tunnel up again starts the count again. Here the new tunnel keeps
        the ifindex and its counters happen to look like a continuation (only to isolate the rule), so only
        the plugin's `up` tells."""
        start = self.first_reading()
        index = self.tunnels.ifindex("home")
        self.at(start + 30)
        self.peer.tx += 2_000
        self.tunnels.up_ifindex = index
        self.connect(self.name)  # vpn_up of the profile that is up: down, then up (SPEC-8.10)
        self.assertEqual(self.tunnels.ifindex("home"), index, "precondition: the same ifindex")
        self.assertEqual(self.state_at(start + 45), "connected",
                         "the old tunnel's count went on (45 s without rx, 2000 bytes sent)")
        self.peer.tx += 1_500
        self.assertEqual(self.state_at(start + 90), "no_response", "45 s and 1500 bytes after the new `up`")

    def test_silence_is_measured_on_the_plugin_clock(self):
        """SPEC-9.7: time is the plugin's monotonic clock: the wall clock jumping (an NTP correction after a
        resume) neither turns 3 s without rx into an hour, nor 40 s into nothing."""
        cases = (("wall clock 1 h ahead", 3600, 3, "connected"),
                 ("wall clock 1 h back", -3600, RX_SILENCE, "no_response"))
        for label, jump, silence, expected in cases:
            with self.subTest(label):
                self.plugin = env.make_plugin()
                start = self.first_reading()
                self.clock.WALL_START += jump
                try:
                    self.peer.tx += 5_000
                    self.assertEqual(self.state_at(start + silence), expected)
                finally:
                    self.clock.WALL_START -= jump

    def test_reading_younger_than_2_s_is_reused(self):
        """SPEC-9.7: a socket reading younger than _HEALTH_CACHE_SEC (2 s) is used again without a new request;
        once it is 2 s old the socket is asked again."""
        start = self.first_reading()
        asked = len(self.daemon.gets())
        self.assertGreaterEqual(asked, 1, "precondition: the first reading asked the socket")
        for offset, requests in ((0.5, asked), (1.9, asked), (CACHE, asked + 1), (CACHE + 1.9, asked + 1),
                                 (2 * CACHE, asked + 2)):
            self.assertEqual(self.state_at(start + offset), "connected")
            self.assertEqual(len(self.daemon.gets()), requests, f"socket requests {offset} s after the first reading")

    def test_reused_reading_decides(self):
        """SPEC-9.7: within the 2 s the plugin decides on the reading it has: an answer from the server that
        came in meanwhile shows with the next reading."""
        start = self.first_reading()
        self.peer.tx += 2_000
        self.assertEqual(self.state_at(start + RX_SILENCE), "no_response", "precondition: stalled")
        asked = len(self.daemon.gets())
        self.peer.rx += 300  # the server answers again
        self.assertEqual(self.state_at(start + RX_SILENCE + 1), "no_response")
        self.assertEqual(len(self.daemon.gets()), asked, "a reading 1 s old was not used again")
        self.assertEqual(self.state_at(start + RX_SILENCE + CACHE), "connected")
        self.assertEqual(len(self.daemon.gets()), asked + 1)

    def test_stalled_tunnel_comes_before_blocked(self):
        """SPEC-9.5: rule 1 — the plugin's tunnel up with the plugin on -> its health, here no_response for a
        stall — comes before `blocked` for another VPN that is up as well."""
        start = self.first_reading()
        self.tunnels.create("amn0", "awg")  # the AmneziaVPN app's interface
        self.peer.tx += 2_000
        self.at(start + RX_SILENCE)
        st = self.status()
        self.assertEqual(st["external_ifaces"], ["amn0"], f"precondition: {st}")
        self.assertEqual(st["state"], "no_response", st)


if __name__ == "__main__":
    unittest.main()
