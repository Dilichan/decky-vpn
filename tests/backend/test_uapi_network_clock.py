"""
UAPI counters, the network check and the sleep clock, all read without starting
processes: SPEC-17.3 (core._uapi_stats, core._tunnel_stats, core._latest_handshake),
SPEC-17.5 (core._network_up), SPEC-17.6 (core._suspend_offset), each also with
"no processes" (SPEC-17.4; ProcessSpy, tests/backend/test_system_state.py).

UAPI replies are built the way amneziawg-go v3.1.20260828 (the bundled daemon;
device/uapi.go, IpcGetOperation) writes them: device lines first —
private_key, listen_port, the AmneziaWG obfuscation parameters,
header_protection_key, then the timings rekey_after_time, rekey_timeout,
reject_after_time, keepalive_timeout, max_handshake_attempts (only those that
are set; each value as UintRange.ToString prints it: "N", or "LO-HI" for a
range), random_trailers, disable_cookies — then per peer public_key,
preshared_key, protocol_version, endpoint, last_handshake_time_sec/_nsec,
tx_bytes, rx_bytes, persistent_keepalive_interval and allowed_ip lines.
wireguard-go writes none of the AmneziaWG lines. FakeUapiDaemon adds
"errno=N" and the empty line, and keeps the connection open, as IpcHandle does.

The routing tables are written the way the kernel prints them:
* /proc/net/route (net/ipv4/fib_trie.c, fib_route_seq_show): the main table
  only; a header line, then "%s\\t%08X\\t%08X\\t%04X\\t%d\\t%u\\t%d\\t%08X\\t%d\\t%u\\t%u"
  (Iface, Destination, Gateway, Flags, RefCnt, Use, Metric, Mask, MTU, Window,
  IRTT), every line padded with spaces to 127 characters. An address is its
  network-order bytes read as a little-endian number (192.168.1.1 -> 0101A8C0).
  A reject route (unreachable, prohibit) has no device ("*") and the flags
  RTF_REJECT|RTF_UP (0201).
* /proc/net/ipv6_route (net/ipv6/route.c, ipv6_route_native_seq_show): every
  table, no header: "%pi6 %02x" destination and prefix length, the source
  (zeros without CONFIG_IPV6_SUBTREES), "%pi6" gateway, then
  " %08x %08x %08x %08x %8s" metric, refcnt, use, flags, device. A table without
  a default route of its own shows the kernel's null entry: ::/0 via lo, metric
  ffffffff, flags RTF_REJECT|RTF_NONEXTHOP (00200200).
* wg-quick puts its default routes into table 51820 (wg-quick/linux.bash,
  add_default): not in /proc/net/route, but in /proc/net/ipv6_route. A Steam
  Deck on IPv4-only Wi-Fi with the plugin's tunnel up shows exactly that: the
  IPv4 default via wlan0, the only IPv6 default via the tunnel.
Flag values: include/uapi/linux/route.h and ipv6_route.h.
"""

from tests.support import env  # noqa: F401  (must stay the first import)

import contextlib
import errno
import os
import shutil
import socket
import time
import unittest

from decky_vpn_core import core
from tests.backend import test_system_state as system_state
from tests.backend.test_system_state import (
    AMNEZIAWG_DIR, HEADER_PROTECTION_HEX, NEWEST, PEERS, PRESHARED_HEX, PRIVATE_HEX, SECRETS, WIREGUARD_DIR,
    ProcessSpy, call_with_deadline, hexkey, stale_socket,
)
from tests.support.fake_host import AWG_CONF

# ── UAPI replies ─────────────────────────────────────────────────────────────

# amneziawg-go v3.1.20260828 device/uapi.go IpcGetOperation: the timings, in this order, each only when set.
TIMING_KEYS = ("rekey_after_time", "rekey_timeout", "reject_after_time", "keepalive_timeout",
               "max_handshake_attempts")
FIELDS = ("handshake", "rx", "tx", "reject_after", "rekey_timeout")  # SPEC-17.3


def daemon_reply(peers=PEERS, awg=True, timings=None):
    """The key=value lines of a UAPI `get` reply, without errno= (FakeUapiDaemon adds it), in the order
    IpcGetOperation writes them (see the module docstring). `peers`: dicts with key, endpoint, sec, nsec,
    tx, rx (as test_system_state.PEERS). `timings`: {TIMING_KEYS name: value as UintRange.ToString
    prints it}; an unknown name is refused, so that a typo cannot pass silently."""
    timings = dict(timings or {})
    unknown = set(timings) - set(TIMING_KEYS)
    if unknown:
        raise ValueError(f"not an amneziawg-go timing: {sorted(unknown)}")
    if timings and not awg:
        raise ValueError("wireguard-go has no AmneziaWG timings")
    lines = [f"private_key={PRIVATE_HEX}", "listen_port=51820"]
    if awg:
        lines += ["jc=4", "jmin=40", "jmax=70", "s1=15", "s2=18", "h1=1", "h2=2", "h3=3", "h4=4",
                  f"header_protection_key={HEADER_PROTECTION_HEX}"]
        lines += [f"{key}={timings[key]}" for key in TIMING_KEYS if key in timings]
        lines += ["random_trailers=0", "disable_cookies=0"]
    for peer in peers:
        lines += [f"public_key={peer['key']}", f"preshared_key={PRESHARED_HEX}", "protocol_version=1"]
        if peer.get("endpoint"):
            lines.append(f"endpoint={peer['endpoint']}")
        lines += [f"last_handshake_time_sec={peer['sec']}", f"last_handshake_time_nsec={peer['nsec']}",
                  f"tx_bytes={peer['tx']}", f"rx_bytes={peer['rx']}",
                  "persistent_keepalive_interval=25", "allowed_ip=0.0.0.0/0", "allowed_ip=::/0"]
    return "".join(line + "\n" for line in lines)


def peer(label, sec, rx, tx, nsec=0, endpoint="192.0.2.44:443"):
    return {"key": hexkey(label), "endpoint": endpoint, "sec": sec, "nsec": nsec, "tx": tx, "rx": rx}


RX_TOTAL = sum(p["rx"] for p in PEERS)  # 98_765_434_157
TX_TOTAL = sum(p["tx"] for p in PEERS)  # 12_345_679_925
# An AmneziaWG device with every timing set; rekey_after_time, keepalive_timeout and max_handshake_attempts
# are not the two the plugin reads (rekey_after_time also starts with "rekey_").
ALL_TIMINGS = {"rekey_after_time": "100-110", "rekey_timeout": "4-6", "reject_after_time": "150-180",
               "keepalive_timeout": "8-12", "max_handshake_attempts": "15-20"}


class UapiTest(system_state.SystemStateTest):
    """A clean fake /sys/class/net, UAPI dirs and /proc (SystemStateTest), and calls bounded in time."""

    def call(self, what, fn, deadline=10):
        """(value, elapsed seconds) of fn() under a ProcessSpy; fails on a hang or on any process."""
        spy = self.spy()
        finished, value, error, elapsed = call_with_deadline(fn, deadline, unblock=self._stop_daemons)
        self.assertTrue(finished, f"{what} did not return within {deadline} s")
        if error is not None:
            raise error
        self.assertNoProcesses(spy, what)
        return value, elapsed

    def restart_daemon(self, iface="home", directory=AMNEZIAWG_DIR, **kwargs):
        """A new daemon on <directory>/<iface>.sock (the previous ones stopped)."""
        self._stop_daemons()
        self.daemons.clear()
        with contextlib.suppress(FileNotFoundError):
            (directory / f"{iface}.sock").unlink()
        return self.daemon(iface, directory, **kwargs)

    def assertStats(self, stats, what, **expected):
        self.assertIsInstance(stats, dict, f"{what}: not a dict: {stats!r}")
        missing = [name for name in FIELDS if name not in stats]
        self.assertEqual(missing, [], f"{what}: fields missing (SPEC-17.3): {sorted(stats)}")
        self.assertEqual({name: stats[name] for name in FIELDS}, expected, what)


# ── SPEC-17.3: _uapi_stats ───────────────────────────────────────────────────


class UapiStats(UapiTest):
    """SPEC-17.3: core._uapi_stats(sock_path)."""

    def stats(self, daemon, what="_uapi_stats()"):
        return self.call(what, lambda: core._uapi_stats(daemon.path))

    def test_amneziawg_reply(self):
        """SPEC-17.3: get=1\\n\\n on the socket, the reply read up to the empty line; a dict: handshake = the
        biggest last_handshake_time_sec=, rx/tx = rx_bytes=/tx_bytes= summed over all peers, reject_after /
        rekey_timeout = the upper bound of reject_after_time=150-180 / rekey_timeout=4-6 (the other timings
        do not count). No processes."""
        daemon = self.daemon("home", AMNEZIAWG_DIR, body=daemon_reply(PEERS, timings=ALL_TIMINGS))
        stats, elapsed = self.stats(daemon)
        self.assertStats(stats, "an amneziawg-go reply", handshake=NEWEST, rx=RX_TOTAL, tx=TX_TOTAL,
                         reject_after=180, rekey_timeout=6)
        self.assertEqual(daemon.gets(), [b"get=1\n\n"], "the request is not exactly get=1\\n\\n")
        # The daemon keeps the connection open after the empty line (device/uapi.go IpcHandle).
        self.assertLess(elapsed, 0.75, "the reply was complete, yet the call kept waiting")

    def test_wireguard_go_reply(self):
        """SPEC-17.3: a wireguard-go reply has no timings: reject_after and rekey_timeout are None; the other
        fields as for AmneziaWG."""
        daemon = self.daemon("work", WIREGUARD_DIR, body=daemon_reply(PEERS, awg=False))
        stats, _ = self.stats(daemon)
        self.assertStats(stats, "a wireguard-go reply", handshake=NEWEST, rx=RX_TOTAL, tx=TX_TOTAL,
                         reject_after=None, rekey_timeout=None)

    def test_sums_over_several_peers(self):
        """SPEC-17.3: rx and tx are the sums over every peer (each counter in its own field, the nanoseconds
        part of the handshake not counted); handshake is the newest of the peers, wherever it is listed."""
        peers = (peer("p1", 1_790_000_100, rx=1, tx=5, nsec=999_999_999),
                 peer("p2", 0, rx=20, tx=60, endpoint=None),
                 peer("p3", 1_790_000_300, rx=300, tx=700, nsec=7),
                 peer("p4", 1_790_000_200, rx=4_000, tx=8_000, endpoint="[2001:db8::7]:51820"))
        daemon = self.daemon("home", AMNEZIAWG_DIR, body=daemon_reply(peers))
        stats, _ = self.stats(daemon)
        self.assertStats(stats, "four peers", handshake=1_790_000_300, rx=4_321, tx=8_765,
                         reject_after=None, rekey_timeout=None)

    def test_no_handshake_lines_is_zero(self):
        """SPEC-17.3: no last_handshake_time_sec= lines (no peers) -> handshake 0, and the sums are 0; peers
        that never answered -> handshake 0."""
        cases = {
            "no peers": (daemon_reply(peers=()), 0, 0),
            "never answered": (daemon_reply(peers=(peer("p1", 0, rx=0, tx=148),
                                                   peer("p2", 0, rx=0, tx=296, endpoint=None))), 0, 444),
        }
        for label, (body, rx, tx) in cases.items():
            with self.subTest(label):
                daemon = self.restart_daemon(body=body)
                stats, _ = self.stats(daemon)
                self.assertStats(stats, label, handshake=0, rx=rx, tx=tx, reject_after=None, rekey_timeout=None)

    def test_timing_values(self):
        """SPEC-17.3: reject_after / rekey_timeout = the upper bound of reject_after_time= / rekey_timeout=:
        a number as it is, a range LO-HI -> HI; no such line or not a number -> None."""
        cases = (
            ({}, None, None),
            ({"reject_after_time": "180"}, 180, None),
            ({"reject_after_time": "150-180"}, 180, None),
            ({"rekey_timeout": "5"}, None, 5),
            ({"rekey_timeout": "5-7"}, None, 7),
            ({"reject_after_time": "120", "rekey_timeout": "3-9"}, 120, 9),
            ({"rekey_after_time": "100-120", "keepalive_timeout": "8-12", "max_handshake_attempts": "15-20"},
             None, None),
            ({"reject_after_time": "soon", "rekey_timeout": ""}, None, None),
        )
        for timings, reject_after, rekey_timeout in cases:
            with self.subTest(timings=timings):
                daemon = self.restart_daemon(body=daemon_reply(PEERS, timings=timings))
                stats, _ = self.stats(daemon)
                self.assertStats(stats, f"timings {timings}", handshake=NEWEST, rx=RX_TOTAL, tx=TX_TOTAL,
                                 reject_after=reject_after, rekey_timeout=rekey_timeout)

    def test_errno_not_zero_is_none(self):
        """SPEC-17.3: only errno=0 gives the dict; another errno -> None, also after a full set of lines."""
        cases = {"errno=-22, nothing else": ("", -22),
                 "full reply, then errno=-5": (daemon_reply(PEERS, timings=ALL_TIMINGS), -5),
                 "errno=-71": ("", -errno.EPROTO), "errno=-55": ("", -55)}
        for label, (body, err) in cases.items():
            with self.subTest(label):
                daemon = self.restart_daemon(body=body, errno=err)
                stats, _ = self.stats(daemon)
                self.assertIsNone(stats, label)

    def test_reply_in_pieces(self):
        """SPEC-17.3: a reply that arrives in pieces (split inside a tx_bytes value, inside the range
        150-180 and between the two final newlines) is read up to the empty line."""
        body = daemon_reply(PEERS, timings=ALL_TIMINGS)
        data = (body + "errno=0\n\n").encode()
        cuts = (data.index(b"tx_bytes=12345") + len("tx_bytes=123"),
                data.index(b"reject_after_time=150-") + len("reject_after_time=150-"),
                len(data) - 1)
        daemon = self.daemon("home", AMNEZIAWG_DIR, body=body, cuts=cuts)
        stats, _ = self.stats(daemon)
        self.assertStats(stats, "a reply in pieces", handshake=NEWEST, rx=RX_TOTAL, tx=TX_TOTAL,
                         reject_after=180, rekey_timeout=6)


# ── SPEC-17.3: _tunnel_stats ─────────────────────────────────────────────────


class TunnelStats(UapiTest):
    """SPEC-17.3: core._tunnel_stats(iface) — _uapi_stats of <iface>.sock in one of _UAPI_SOCKET_DIRS."""

    def tunnel_stats(self, iface, what=None):
        return self.call(what or f"_tunnel_stats({iface!r})", lambda: core._tunnel_stats(iface))[0]

    def test_socket_of_the_interface(self):
        """SPEC-17.3: the interface's socket, in either UAPI dir, gives the same dict as _uapi_stats; the
        sockets of other interfaces do not matter."""
        self.daemon("amn0", AMNEZIAWG_DIR, body=daemon_reply(peers=(peer("x", 1_790_000_999, 7, 7),)))
        self.daemon("wg0", WIREGUARD_DIR, body=daemon_reply(peers=(peer("y", 1_790_000_998, 9, 9),), awg=False))
        self.daemon("home", AMNEZIAWG_DIR, body=daemon_reply(PEERS, timings=ALL_TIMINGS))
        self.daemon("work", WIREGUARD_DIR, body=daemon_reply(PEERS[1:], awg=False))
        self.assertStats(self.tunnel_stats("home"), "home (amneziawg-go)", handshake=NEWEST, rx=RX_TOTAL,
                         tx=TX_TOTAL, reject_after=180, rekey_timeout=6)
        self.assertStats(self.tunnel_stats("work"), "work (wireguard-go)", handshake=NEWEST,
                         rx=PEERS[1]["rx"] + PEERS[2]["rx"], tx=PEERS[1]["tx"] + PEERS[2]["tx"],
                         reject_after=None, rekey_timeout=None)

    def test_no_socket_is_none(self):
        """SPEC-17.3: no <iface>.sock -> None (a kernel interface); other interfaces' sockets, a regular file
        or a directory named home.sock are not its socket."""
        cases = {
            "nothing": lambda: None,
            "other interfaces' sockets": lambda: (
                self.daemon("amn0", AMNEZIAWG_DIR, body=daemon_reply()),
                self.daemon("home0", WIREGUARD_DIR, body=daemon_reply(awg=False))),
            "a regular file": lambda: (AMNEZIAWG_DIR / "home.sock").write_text(daemon_reply() + "errno=0\n\n"),
            "a directory": lambda: (WIREGUARD_DIR / "home.sock").mkdir(),
        }
        for label, prepare in cases.items():
            with self.subTest(label):
                self._stop_daemons()
                self.daemons.clear()
                system_state.clear_system_dirs()
                prepare()
                self.assertIsNone(self.tunnel_stats("home", f"_tunnel_stats() with {label}"))

    def test_socket_errors_are_none(self):
        """SPEC-17.3: an error -> None, in bounded time and without processes: a socket nobody listens on (the
        daemon was killed), a daemon that hangs up, one that stops before errno=, one that never answers,
        errno != 0."""
        cases = {
            "connection refused": lambda: stale_socket(AMNEZIAWG_DIR / "home.sock"),
            "hangs up": lambda: self.daemon("home", AMNEZIAWG_DIR, body=daemon_reply(), mode="hangup"),
            "no errno line": lambda: self.daemon("home", AMNEZIAWG_DIR, body=daemon_reply(), mode="truncate"),
            "never answers": lambda: self.daemon("home", AMNEZIAWG_DIR, body=daemon_reply(), mode="silent"),
            "errno=-5": lambda: self.daemon("home", AMNEZIAWG_DIR, body=daemon_reply(), errno=-5),
        }
        for label, prepare in cases.items():
            with self.subTest(label):
                self._stop_daemons()
                self.daemons.clear()
                with contextlib.suppress(FileNotFoundError):
                    (AMNEZIAWG_DIR / "home.sock").unlink()
                prepare()
                self.assertIsNone(self.tunnel_stats("home", f"_tunnel_stats() when the daemon {label}"))


# ── SPEC-17.3: _latest_handshake, and the private key ───────────────────────


class LatestHandshakeFromStats(UapiTest):
    """SPEC-17.3: core._latest_handshake(iface, tool) with a socket is the `handshake` of its reply."""

    def setUp(self):
        super().setUp()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(env.patched("_tool_available", lambda *args, **kwargs: True))

    def test_socket_handshake(self):
        """SPEC-17.3: with a socket -> its `handshake` (the timing lines change nothing; no peers -> 0;
        errno != 0 -> None), never `awg show`."""
        cases = {"timings and three peers": (daemon_reply(PEERS, timings=ALL_TIMINGS), 0, NEWEST),
                 "no peers": (daemon_reply(peers=(), timings=ALL_TIMINGS), 0, 0),
                 "errno=-5": (daemon_reply(PEERS, timings=ALL_TIMINGS), -5, None)}
        for label, (body, err, expected) in cases.items():
            with self.subTest(label):
                self.restart_daemon(body=body, errno=err)
                value, _ = self.call(f"_latest_handshake() ({label})", lambda: core._latest_handshake("home", "awg"))
                self.assertEqual(value, expected)


class UapiReplyNotLogged(UapiTest):
    """SPEC-17.3: the reply text (it holds the private key) never reaches debug.log."""

    def assertLogClean(self, step):
        probe = "probe-" + hexkey(f"log-probe:{step}")[:16]
        core._debug("test.uapi.probe", probe=probe)
        text = core._DEBUG_LOG_FILE.read_text(encoding="utf-8")
        self.assertIn(probe, text, "precondition: debug.log is the plugin's live log")
        for name, secret in SECRETS.items():
            pieces = [i for i in range(len(secret) - 15) if secret[i:i + 16] in text]
            self.assertEqual(len(pieces), 0, f"after {step}: {len(pieces)} pieces of {name} are in debug.log")
        self.assertNotIn("private_key=", text, f"after {step}")

    def test_reply_never_reaches_debug_log(self):
        """SPEC-17.3: not after _uapi_stats, _tunnel_stats, _latest_handshake or get_status(), for a good reply,
        errno != 0, a cut-off reply or an odd one."""
        variants = {
            "a good reply": {"body": daemon_reply(PEERS, timings=ALL_TIMINGS)},
            "errno=-5": {"body": daemon_reply(PEERS, timings=ALL_TIMINGS), "errno": -5},
            "a cut-off reply": {"body": daemon_reply(PEERS, timings=ALL_TIMINGS), "mode": "truncate"},
            "an odd reply": {"body": "this is not uapi\n" + daemon_reply(PEERS).replace(
                f"last_handshake_time_sec={NEWEST}", "last_handshake_time_sec=soon")},
        }
        self.sysfs.add("home", devtype="tun")
        plugin = env.make_plugin()
        res = env.run(plugin.add_config("home.conf", AWG_CONF))
        self.assertIs(res.get("ok"), True, f"precondition: add_config -> {res}")
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(env.patched("_tool_available", lambda *args, **kwargs: True))
        stack.enter_context(env.patched("_run", lambda *args, **kwargs: (1, "", "not in this test")))
        calls = {
            "_uapi_stats": lambda: core._uapi_stats(AMNEZIAWG_DIR / "home.sock"),
            "_tunnel_stats": lambda: core._tunnel_stats("home"),
            "_latest_handshake": lambda: core._latest_handshake("home", "awg"),
            "get_status": lambda: env.run(plugin.get_status()),
        }
        for label, variant in variants.items():
            for name, call in calls.items():
                with self.subTest(reply=label, call=name):
                    self.restart_daemon(**variant)
                    finished, _, _, _ = call_with_deadline(call, 10, unblock=self._stop_daemons)
                    self.assertTrue(finished, f"{name} did not return within 10 s")
                    self.assertLogClean(f"{name} with {label}")


# ── SPEC-17.5: _network_up ───────────────────────────────────────────────────

RTF_UP, RTF_GATEWAY, RTF_REJECT = 0x0001, 0x0002, 0x0200
RTF_DEFAULT, RTF_ADDRCONF, RTF_NONEXTHOP, RTF_EXPIRES, RTF_LOCAL = (
    0x00010000, 0x00040000, 0x00200000, 0x00400000, 0x80000000)

ROUTE_HEADER = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"


def v4(address):
    """An IPv4 address as /proc/net/route prints it (%08X of the network-order bytes on little-endian)."""
    return int.from_bytes(socket.inet_aton(address), "little")


def route_line(iface, destination, mask, gateway="0.0.0.0", flags=RTF_UP, metric=0):
    text = (f"{iface}\t{v4(destination):08X}\t{v4(gateway):08X}\t{flags:04X}\t0\t0\t{metric}"
            f"\t{v4(mask):08X}\t0\t0\t0")
    return f"{text:<127}"


def route_table(*lines):
    """/proc/net/route: the header, then the main table's routes."""
    return "".join(f"{line}\n" for line in (f"{ROUTE_HEADER:<127}", *lines))


def v6(address):
    return socket.inet_pton(socket.AF_INET6, address).hex()


def ipv6_line(destination, prefix, device, gateway="::", metric=0x400, flags=RTF_UP, refcnt=1):
    if gateway != "::":
        flags |= RTF_GATEWAY
    return (f"{v6(destination)} {prefix:02x} {'0' * 32} 00 {v6(gateway)} "
            f"{metric:08x} {refcnt:08x} {0:08x} {flags:08x} {device:>8}")


def ipv6_table(*lines):
    """/proc/net/ipv6_route: every table's routes, no header."""
    return "".join(f"{line}\n" for line in lines)


# IPv4, Wi-Fi with DHCP (NetworkManager, metric 600): the default route and the subnet.
WLAN_DEFAULT_V4 = route_line("wlan0", "0.0.0.0", "0.0.0.0", gateway="192.168.1.1", flags=RTF_UP | RTF_GATEWAY,
                             metric=600)
WLAN_SUBNET_V4 = route_line("wlan0", "192.168.1.0", "255.255.255.0", metric=600)
# The plugin's tunnel `home` (wg-quick, Address = 10.200.100.8/24): only its subnet is in the main table.
VPN_SUBNET_V4 = route_line("home", "10.200.100.0", "255.255.255.0")
# The kernel's null entry: ::/0 unreachable via lo.
NULL_ENTRY = ipv6_line("::", 0, "lo", metric=0xFFFFFFFF, flags=RTF_REJECT | RTF_NONEXTHOP)
# wg-quick: `ip -6 route add ::/0 dev home table 51820`.
VPN_DEFAULT_V6 = ipv6_line("::", 0, "home", flags=RTF_UP, refcnt=9)
# Wi-Fi with a router advertisement: the default via the router's link-local address.
WLAN_DEFAULT_V6 = ipv6_line("::", 0, "wlan0", gateway="fe80::1", metric=600,
                            flags=RTF_UP | RTF_DEFAULT | RTF_ADDRCONF | RTF_EXPIRES)
WLAN_LINK_V6 = ipv6_line("fe80::", 64, "wlan0", metric=0x100)
LOCAL_V6 = (ipv6_line("::1", 128, "lo", metric=0, flags=RTF_LOCAL | RTF_NONEXTHOP | RTF_UP, refcnt=10),
            ipv6_line("fe80::3c1e:9aff:fe12:3456", 128, "wlan0", metric=0, flags=RTF_LOCAL | RTF_NONEXTHOP | RTF_UP),
            ipv6_line("ff00::", 8, "wlan0", metric=0x100, refcnt=8))

# A Steam Deck on IPv4-only Wi-Fi with the plugin's tunnel up: table 51820, main (only the null entry), local.
DECK_WIFI_VPN_V4 = route_table(WLAN_DEFAULT_V4, WLAN_SUBNET_V4, VPN_SUBNET_V4)
DECK_WIFI_VPN_V6 = ipv6_table(VPN_DEFAULT_V6, NULL_ENTRY, WLAN_LINK_V6, *LOCAL_V6, NULL_ENTRY)
# The same with Wi-Fi off: the tunnel's routes are all that is left.
DECK_OFFLINE_VPN_V4 = route_table(VPN_SUBNET_V4)
DECK_OFFLINE_VPN_V6 = ipv6_table(VPN_DEFAULT_V6, NULL_ENTRY, LOCAL_V6[0], NULL_ENTRY)


class NetworkUp(system_state.SystemStateTest):
    """SPEC-17.5: core._network_up(exclude=()) from _PROC_DIR/net/route and _PROC_DIR/net/ipv6_route."""

    def tables(self, route=None, ipv6_route=None):
        """Write the fake /proc/net; None leaves that file out."""
        net = env.PROC_DIR / "net"
        shutil.rmtree(net, ignore_errors=True)
        net.mkdir(parents=True)
        for name, text in (("route", route), ("ipv6_route", ipv6_route)):
            if text is not None:
                (net / name).write_text(text)
        return net

    def network_up(self, *args, **kwargs):
        spy = self.spy()
        result = core._network_up(*args, **kwargs)
        self.assertNoProcesses(spy, f"_network_up{args or ''}{kwargs or ''}")
        return result

    def test_ipv4_default_via_wifi(self):
        """SPEC-17.5: an IPv4 default route via wlan0 -> True, with the tunnel excluded or not."""
        self.tables(DECK_WIFI_VPN_V4, DECK_WIFI_VPN_V6)
        self.assertIs(self.network_up(exclude={"home"}), True)
        self.assertIs(self.network_up(), True)

    def test_only_the_vpn_has_a_default_route(self):
        """SPEC-17.5: Wi-Fi off, the tunnel still up: the only default route is wg-quick's IPv6 one in table
        51820 via the tunnel. With the tunnel in `exclude` -> False (in any kind of collection); without
        `exclude` it counts like any interface -> True."""
        self.tables(DECK_OFFLINE_VPN_V4, DECK_OFFLINE_VPN_V6)
        for exclude in ({"home"}, ["home"], ("home",), frozenset({"home", "amn0"})):
            with self.subTest(exclude=exclude):
                self.assertIs(self.network_up(exclude=exclude), False)
        self.assertIs(self.network_up(), True)
        self.assertIs(self.network_up(exclude=()), True)

    def test_excluded_interface_does_not_count(self):
        """SPEC-17.5: a default route only via an excluded interface -> False."""
        self.tables(route_table(WLAN_DEFAULT_V4, WLAN_SUBNET_V4), ipv6_table(NULL_ENTRY))
        self.assertIs(self.network_up(exclude={"wlan0"}), False)
        self.assertIs(self.network_up(exclude={"home"}), True)

    def test_ipv6_default_via_wifi(self):
        """SPEC-17.5: no IPv4 default (an IPv6-only network) but an IPv6 default via wlan0 -> True."""
        self.tables(route_table(VPN_SUBNET_V4),
                    ipv6_table(VPN_DEFAULT_V6, NULL_ENTRY, WLAN_DEFAULT_V6, WLAN_LINK_V6, *LOCAL_V6))
        self.assertIs(self.network_up(exclude={"home"}), True)

    def test_first_line_of_ipv6_route_is_a_route(self):
        """SPEC-17.5: /proc/net/ipv6_route has no header: its first line is a route like any other."""
        self.tables(route_table(), ipv6_table(WLAN_DEFAULT_V6, NULL_ENTRY, *LOCAL_V6))
        self.assertIs(self.network_up(exclude={"home"}), True)

    def test_reject_and_loopback_defaults_do_not_count(self):
        """SPEC-17.5: the kernel's IPv6 null entry (::/0 via lo, flags 00200200), an IPv4 unreachable default
        (no device, RTF_REJECT|RTF_UP = 0201) and a default via lo do not count -> False."""
        self.tables(route_table(route_line("*", "0.0.0.0", "0.0.0.0", flags=RTF_UP | RTF_REJECT),
                                route_line("lo", "0.0.0.0", "0.0.0.0", flags=RTF_UP), VPN_SUBNET_V4),
                    ipv6_table(NULL_ENTRY, LOCAL_V6[0], NULL_ENTRY,
                               ipv6_line("::", 0, "lo", flags=RTF_UP)))
        self.assertIs(self.network_up(exclude={"home"}), False)
        self.assertIs(self.network_up(), False)

    def test_reject_route_on_another_interface_does_not_count(self):
        """SPEC-17.5: RTF_REJECT (0x0200) rules a default route out on any interface, not only on lo or "*":
        the only default route a reject one via eth0 (IPv4 flags 0201) or via wlan0 (IPv6 flags 00200201) ->
        False. (Lines made up for the rule: the kernel shows reject routes via lo or without a device.)"""
        reject_v4 = route_line("eth0", "0.0.0.0", "0.0.0.0", flags=RTF_UP | RTF_REJECT)
        reject_v6 = ipv6_line("::", 0, "wlan0", flags=RTF_UP | RTF_REJECT | RTF_NONEXTHOP)
        self.assertIn(" 00200201 ", reject_v6, "precondition")
        cases = {
            "IPv4 via eth0": (route_table(reject_v4, WLAN_SUBNET_V4), ipv6_table(WLAN_LINK_V6, NULL_ENTRY)),
            "IPv6 via wlan0": (route_table(WLAN_SUBNET_V4), ipv6_table(reject_v6, WLAN_LINK_V6, NULL_ENTRY)),
            "both": (route_table(reject_v4, WLAN_SUBNET_V4), ipv6_table(reject_v6, WLAN_LINK_V6, NULL_ENTRY)),
        }
        for label, (route, ipv6_route) in cases.items():
            with self.subTest(label):
                self.tables(route, ipv6_route)
                self.assertIs(self.network_up(), False)
                self.assertIs(self.network_up(exclude={"home"}), False)

    def test_route_without_rtf_up_does_not_count(self):
        """SPEC-17.5: a default route without RTF_UP (0x0001) does not count (lines made up for the rule: the
        kernel sets RTF_UP on usable routes)."""
        self.tables(route_table(route_line("eth0", "0.0.0.0", "0.0.0.0", gateway="192.168.1.1",
                                           flags=RTF_GATEWAY, metric=100)),
                    ipv6_table(ipv6_line("::", 0, "eth0", gateway="fe80::1", metric=100, flags=RTF_DEFAULT),
                               NULL_ENTRY))
        self.assertIs(self.network_up(), False)

    def test_split_routes_are_not_default_routes(self):
        """SPEC-17.5: only Destination and Mask 00000000 (IPv6: 32 zeros, length 00) is a default route; the
        two halves 0.0.0.0/1 + 128.0.0.0/1 and ::/1 + 8000::/1 (OpenVPN's def1) are not."""
        self.tables(route_table(route_line("tun0", "0.0.0.0", "128.0.0.0", gateway="10.8.0.1",
                                           flags=RTF_UP | RTF_GATEWAY),
                                route_line("tun0", "128.0.0.0", "128.0.0.0", gateway="10.8.0.1",
                                           flags=RTF_UP | RTF_GATEWAY)),
                    ipv6_table(ipv6_line("::", 1, "tun0"), ipv6_line("8000::", 1, "tun0"), NULL_ENTRY))
        self.assertIs(self.network_up(), False)

    def test_header_and_malformed_lines(self):
        """SPEC-17.5: the header of /proc/net/route and malformed lines (cut off, flags that are not hex,
        empty, garbage) are no routes and break nothing: only them -> False; with a good default -> True."""
        bad_v4 = ("wlan0\t00000000\t0101A8C0\t0003", "eth0\t00000000\t0101A8C0\t00G3\t0\t0\t100\t00000000\t0\t0\t0",
                  "", "   ", "not a route at all")
        bad_v6 = (f"{'0' * 32} 00 {'0' * 32} 00", WLAN_DEFAULT_V6.replace("00450003", "zzzzzzzz"), "", "garbage")
        self.assertIn("zzzzzzzz", bad_v6[1], "precondition")
        with self.subTest("malformed lines only"):
            self.tables(route_table(*bad_v4), ipv6_table(*bad_v6))
            self.assertIs(self.network_up(), False)
        with self.subTest("malformed lines around a good default"):
            self.tables(route_table(bad_v4[0], WLAN_DEFAULT_V4, *bad_v4[1:]), ipv6_table(*bad_v6))
            self.assertIs(self.network_up(exclude={"home"}), True)
        with self.subTest("the header only"):
            self.tables(route_table(), ipv6_table(NULL_ENTRY))
            self.assertIs(self.network_up(), False)

    def test_one_table_readable(self):
        """SPEC-17.5: one file readable is enough: it alone decides (True or False, never None)."""
        cases = {
            "only ipv6_route, a default via wlan0": (None, DECK_WIFI_VPN_V6 + WLAN_DEFAULT_V6 + "\n", True),
            "only ipv6_route, only the tunnel's default": (None, DECK_OFFLINE_VPN_V6, False),
            "only route, a default via wlan0": (DECK_WIFI_VPN_V4, None, True),
            "only route, no default": (DECK_OFFLINE_VPN_V4, None, False),
        }
        for label, (route, ipv6_route, expected) in cases.items():
            with self.subTest(label):
                self.tables(route, ipv6_route)
                self.assertIs(self.network_up(exclude={"home"}), expected)
        with self.subTest("route is a directory, ipv6_route has a default via wlan0"):
            net = self.tables(None, ipv6_table(WLAN_DEFAULT_V6, NULL_ENTRY))
            (net / "route").mkdir()
            self.assertIs(self.network_up(exclude={"home"}), True)

    def test_no_table_readable_is_none(self):
        """SPEC-17.5: neither file readable -> None: no net dir, no files, directories in their place, or
        (not as root) no read permission."""
        with self.subTest("no _PROC_DIR/net"):
            shutil.rmtree(env.PROC_DIR / "net", ignore_errors=True)
            self.assertIsNone(self.network_up(exclude={"home"}))
        with self.subTest("no files"):
            self.tables()
            self.assertIsNone(self.network_up(exclude={"home"}))
        with self.subTest("directories"):
            net = self.tables()
            (net / "route").mkdir()
            (net / "ipv6_route").mkdir()
            self.assertIsNone(self.network_up(exclude={"home"}))
        with self.subTest("no read permission"):
            if os.geteuid() == 0:
                self.skipTest("root reads files without read permission")
            net = self.tables(DECK_WIFI_VPN_V4, DECK_WIFI_VPN_V6)
            for name in ("route", "ipv6_route"):
                os.chmod(net / name, 0)
            try:
                self.assertIsNone(self.network_up(exclude={"home"}))
            finally:
                for name in ("route", "ipv6_route"):
                    os.chmod(net / name, 0o444)


# ── SPEC-17.6: _suspend_offset ───────────────────────────────────────────────

# The two clocks are read one after the other: on a machine that never slept their difference can come out
# a few hundred nanoseconds below zero.
READ_JITTER = 0.001


class FakeTime:
    """The `time` module as plugin code sees it, with clocks set by the test; other names are the real ones.

    `readings`: {clock id: seconds}. A clock id not in it fails the way clock_gettime(2) does for a clock the
    kernel does not have: OSError(EINVAL). `missing`: names the module lacks (a platform without them).
    monotonic()/time() and the _ns variants read the same fake clocks, so plugin code sees one world.
    """

    def __init__(self, readings, missing=()):
        self.__dict__["_missing"] = frozenset(missing)
        self._readings = dict(readings)
        functions = {
            "clock_gettime": self._read,
            "clock_gettime_ns": lambda clk_id: round(self._read(clk_id) * 1_000_000_000),
            "monotonic": lambda: self._read(time.CLOCK_MONOTONIC),
            "monotonic_ns": lambda: round(self._read(time.CLOCK_MONOTONIC) * 1_000_000_000),
            "time": lambda: self._read(time.CLOCK_REALTIME),
            "time_ns": lambda: round(self._read(time.CLOCK_REALTIME) * 1_000_000_000),
        }
        for name, function in functions.items():
            if name not in self._missing:
                setattr(self, name, function)

    def _read(self, clk_id):
        if clk_id not in self._readings:
            raise OSError(errno.EINVAL, os.strerror(errno.EINVAL))
        return self._readings[clk_id]

    def __getattr__(self, name):
        if name in self.__dict__.get("_missing", ()):
            raise AttributeError(f"module 'time' has no attribute {name!r}")
        return getattr(time, name)


def clocks(boottime, monotonic):
    """Readings of every clock, the others set far from these two (using one of them would show)."""
    readings = {time.CLOCK_BOOTTIME: boottime, time.CLOCK_MONOTONIC: monotonic,
                time.CLOCK_REALTIME: 1_790_000_000.5}
    for name, value in (("CLOCK_MONOTONIC_RAW", monotonic - 0.375), ("CLOCK_TAI", 1_790_000_037.5),
                        ("CLOCK_PROCESS_CPUTIME_ID", 0.125), ("CLOCK_THREAD_CPUTIME_ID", 0.0625)):
        if hasattr(time, name):
            readings[getattr(time, name)] = value
    return readings


@unittest.skipUnless(hasattr(time, "CLOCK_BOOTTIME") and hasattr(time, "clock_gettime"),
                     "this Python has no CLOCK_BOOTTIME (the plugin runs on Linux)")
class SuspendOffset(unittest.TestCase):
    """SPEC-17.6: core._suspend_offset() = CLOCK_BOOTTIME − CLOCK_MONOTONIC (time.clock_gettime); None
    without the clocks."""

    def setUp(self):
        env.reset_state()

    def offset_with(self, fake):
        with env.patched("time", fake):
            return core._suspend_offset()

    def test_real_clocks(self):
        """SPEC-17.6: with the real clocks: a float of seconds, not below zero, the same on two calls in a row
        (no sleep in between), equal to CLOCK_BOOTTIME − CLOCK_MONOTONIC read here; no processes."""
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        spy = ProcessSpy().install(stack)
        first = core._suspend_offset()
        reference = time.clock_gettime(time.CLOCK_BOOTTIME) - time.clock_gettime(time.CLOCK_MONOTONIC)
        second = core._suspend_offset()
        for value in (first, second):
            self.assertIsInstance(value, float)
            self.assertGreaterEqual(value, -READ_JITTER, "seconds asleep below zero")
        self.assertAlmostEqual(first, second, delta=0.05, msg="two readings in a row differ")
        self.assertAlmostEqual(first, reference, delta=0.05, msg="not CLOCK_BOOTTIME - CLOCK_MONOTONIC")
        self.assertEqual(spy.commands(), [], "_suspend_offset() started processes")

    def test_difference_of_the_two_clocks(self):
        """SPEC-17.6: BOOTTIME 5000.75 s and MONOTONIC 4000.5 s -> 1000.25 s asleep; equal clocks (never
        slept) -> 0.0."""
        self.assertEqual(self.offset_with(FakeTime(clocks(boottime=5000.75, monotonic=4000.5))), 1000.25)
        self.assertEqual(self.offset_with(FakeTime(clocks(boottime=4000.5, monotonic=4000.5))), 0.0)

    def test_without_the_clocks_is_none(self):
        """SPEC-17.6: the clocks unavailable -> None, no exception: clock_gettime fails for CLOCK_BOOTTIME
        (EINVAL) or for every clock, the time module has no CLOCK_BOOTTIME, or no clock_gettime at all."""
        without_boottime = clocks(boottime=5000.75, monotonic=4000.5)
        del without_boottime[time.CLOCK_BOOTTIME]
        cases = {
            "CLOCK_BOOTTIME fails (EINVAL)": FakeTime(without_boottime),
            "every clock fails": FakeTime({}),
            "no CLOCK_BOOTTIME in the module": FakeTime(clocks(5000.75, 4000.5), missing={"CLOCK_BOOTTIME"}),
            "no clock_gettime": FakeTime(clocks(5000.75, 4000.5), missing={"clock_gettime", "clock_gettime_ns"}),
        }
        for label, fake in cases.items():
            with self.subTest(label):
                self.assertIsNone(self.offset_with(fake))


if __name__ == "__main__":
    unittest.main()
