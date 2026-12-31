import ctypes
import ipaddress
import random
import socket
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from vigilzero import sniffer

ALLOWED = sniffer.ScopeFilter()
SECRET = b"SECRET-PAYLOAD"


def ip4(src, dst, protocol, body, fragment=0):
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, fragment, 64, protocol, 0,
                       socket.inet_aton(src), socket.inet_aton(dst)) + body


def ip6(src, dst, protocol, body):
    return struct.pack("!IHBB16s16s", 6 << 28, len(body), protocol, 64, ipaddress.IPv6Address(src).packed,
                       ipaddress.IPv6Address(dst).packed) + body


def tcp(sport, dport, body=b"", flags=0x18):
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 2, 5 << 4, flags, 1024, 0, 0) + body


def udp(sport, dport, body=b""):
    return struct.pack("!HHHH", sport, dport, 8 + len(body), 0) + body


def ether(body, kind=0x0800):
    return b"\x02" * 6 + b"\x04" * 6 + struct.pack("!H", kind) + body


def dns(name, response=False):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", 7, 0x8180 if response else 0x100, 1, int(response), 0, 0) + labels + struct.pack("!HH", 1, 1)


def client_hello(name):
    host = name.encode()
    sni = struct.pack("!HHHBH", 0, len(host) + 5, len(host) + 3, 0, len(host)) + host
    extensions = struct.pack("!HH", 10, 2) + b"\0\0" + sni
    body = b"\x03\x03" + bytes(32) + b"\0" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\0" + struct.pack("!H", len(extensions))
    body += extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, 0x0301, len(handshake)) + handshake


def read(data, linktype=sniffer.ETHERNET, allowed=ALLOWED):
    return sniffer.decode(data, len(data), linktype, allowed, 1.5, 1)


A, B, PUBLIC = "10.0.0.1", "192.168.1.2", "8.8.8.8"
SAMPLES = {
    "tcp": ether(ip4(A, B, 6, tcp(5000, 9000, SECRET))),
    "http": ether(ip4(A, B, 6, tcp(5000, 8080, b"GET /x HTTP/1.1\r\nHost: a\r\n\r\n"))),
    "tls": ether(ip4(A, B, 6, tcp(5000, 443, client_hello("nas.test")))),
    "dns": ether(ip4(A, B, 17, udp(5000, 53, dns("www.example.com")))),
    "dns6": ether(ip6("fd00::1", "fd00::2", 17, udp(53, 5000, dns("a.test", True))), 0x86DD),
    "icmp": ether(ip4(A, B, 1, b"\x08\0\0\0\0\x01\0\x01" + SECRET)),
    "arp": ether(struct.pack("!HHBBH", 1, 0x800, 6, 4, 1) + b"\x04" * 6 + socket.inet_aton(A) + bytes(6)
                 + socket.inet_aton(B), 0x806),
    "vlan": ether(struct.pack("!HH", 5, 0x800) + ip4(A, B, 6, tcp(1, 2, SECRET)), 0x8100),
    "ext6": ether(ip6("fd00::1", "fd00::2", 0, bytes([6, 0]) + bytes(6) + tcp(1, 2, SECRET)), 0x86DD),
    "public": ether(ip4(A, PUBLIC, 6, tcp(5000, 443, client_hello("hidden.test") + SECRET))),
}


class DecodeTests(unittest.TestCase):
    def test_protocols(self):
        expected = {
            "tcp": ("TCP", "", "[ACK, PSH] 14 bytes"), "http": ("TCP", "HTTP", "GET /x HTTP/1.1"),
            "tls": ("TCP", "TLS", "ClientHello for nas.test"), "dns": ("UDP", "DNS", "query A www.example.com"),
            "dns6": ("UDP", "DNS", "response A a.test, 1 answer"), "icmp": ("ICMP", "", "echo request"),
            "arp": ("ARP", "", f"who has {B}?"), "vlan": ("TCP", "", "[ACK, PSH] 14 bytes"),
            "ext6": ("TCP", "", "[ACK, PSH] 14 bytes"),
        }
        for name, want in expected.items():
            with self.subTest(name):
                p = read(SAMPLES[name])
                self.assertEqual((p.transport, p.app, p.info), want)
                self.assertFalse(p.hidden)
        p = read(SAMPLES["tcp"])
        self.assertEqual((p.src, p.sport, p.dst, p.dport), (A, 5000, B, 9000))
        self.assertIn("secret-payload", p.searchable)

    def test_loopback_and_raw_links(self):
        inner = ip4("127.0.0.1", "127.0.0.1", 17, udp(1, 2, b"x"))
        self.assertEqual(read(struct.pack("<I", 2) + inner, sniffer.NULL).transport, "UDP")
        self.assertEqual(read(inner, sniffer.RAW).src, "127.0.0.1")

    def test_padding_is_removed(self):
        self.assertTrue(read(SAMPLES["tcp"] + bytes(20)).raw.endswith(SECRET))

    def test_every_truncation_and_random_bytes_are_safe(self):
        rng = random.Random(1)
        for name, data in SAMPLES.items():
            for size in range(len(data)):
                for link in (sniffer.ETHERNET, sniffer.NULL, sniffer.RAW):
                    p = sniffer.decode(data[:size], len(data), link, ALLOWED)
                    sniffer.describe(p)
            for _ in range(200):
                damaged = bytearray(data)
                for _ in range(4):
                    damaged[rng.randrange(len(damaged))] = rng.randrange(256)
                with self.subTest(name):
                    sniffer.describe(read(bytes(damaged)))
        for _ in range(2000):
            sniffer.describe(read(rng.randbytes(rng.randrange(120)), rng.choice((0, 1, 12))))

    def test_dns_pointer_loop(self):
        looped = struct.pack("!HHHHHH", 1, 0x100, 1, 0, 0, 0) + b"\xc0\x0c"
        self.assertEqual(read(ether(ip4(A, B, 17, udp(1, 53, looped)))).info, "unreadable message")


class ScopeCutTests(unittest.TestCase):
    def assert_hidden(self, data, linktype=sniffer.ETHERNET):
        p = read(data, linktype)
        everything = p.raw + p.info.encode() + p.searchable.encode() + repr(sniffer.describe(p)).encode()
        everything += sniffer.hexdump(p.raw).encode()
        for secret in (SECRET, SECRET.lower(), b"hidden.test"):
            self.assertNotIn(secret, everything)
        self.assertTrue(p.hidden)
        return p

    def test_out_of_scope_payload_is_removed(self):
        p = self.assert_hidden(SAMPLES["public"])
        self.assertEqual((p.dst, p.dport, p.app, len(p.raw)), (PUBLIC, 443, "TLS", 54))
        self.assertGreater(p.length, 54)
        cases = {
            "from public": ip4(PUBLIC, A, 6, tcp(80, 1, SECRET)),
            "dns": ip4(A, PUBLIC, 17, udp(5000, 53, dns("hidden.test"))),
            "icmp error quotes a packet": ip4(PUBLIC, A, 1, b"\x03\x01" + bytes(6) + SECRET),
            "multicast": ip4(A, "224.0.0.251", 17, udp(5353, 5353, SECRET)),
            "fragment": ip4(A, PUBLIC, 17, SECRET * 2, fragment=100),
            "unknown protocol": ip4(A, PUBLIC, 200, SECRET),
            "private router quotes a packet": ip4(A, B, 1, b"\x0b\0" + bytes(6) + ip4(A, PUBLIC, 17, udp(1, 2, SECRET))),
            "fragmented quote": ip4(A, B, 1, SECRET * 2, fragment=100),
            "tunnel between private hosts": ip4(A, B, 47, bytes(4) + ip4(A, PUBLIC, 17, udp(1, 2, SECRET))),
        }
        for name, packet in cases.items():
            with self.subTest(name):
                self.assert_hidden(ether(packet))
        self.assert_hidden(ether(ip6("fd00::1", "2001:db8::1", 17, udp(1, 2, SECRET)), 0x86DD))
        self.assert_hidden(ether(SECRET, 0x88CC))

    def test_damaged_out_of_scope_packets_never_leak(self):
        data = ether(ip4(A, PUBLIC, 6, tcp(1, 2, SECRET)))
        rng = random.Random(2)
        for _ in range(3000):
            damaged = bytearray(data)
            at = rng.choice([i for i in range(12, 54) if not 26 <= i < 34])  # any header byte except the addresses
            damaged[at] = rng.randrange(256)
            self.assertNotIn(SECRET, read(bytes(damaged)).raw, f"byte {at} = {damaged[at]}")

    def test_allow_list_opens_the_payload(self):
        allowed = sniffer.ScopeFilter(["8.8.8.0/24"])
        self.assertIn(SECRET, read(SAMPLES["public"], allowed=allowed).raw)
        answers = [(socket.AF_INET, 1, 6, "", (PUBLIC, 0))]
        with mock.patch("socket.getaddrinfo", return_value=answers):
            allowed = sniffer.ScopeFilter(["dns.example"])
        self.assertIn(SECRET, read(SAMPLES["public"], allowed=allowed).raw)

    def test_pcap_round_trip(self):
        packets = [read(SAMPLES["tcp"]), read(SAMPLES["public"])]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "x.pcap"
            sniffer.write_pcap(path, packets)
            data = path.read_bytes()
            with self.assertRaises(ValueError):
                sniffer.write_pcap(path, [])
        self.assertEqual(struct.unpack_from("<IHHiIII", data), (0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        at, found = 24, []
        while at < len(data):
            seconds, micros, kept, length = struct.unpack_from("<IIII", data, at)
            self.assertEqual((seconds, micros), (1, 500000))
            found.append((data[at + 16:at + 16 + kept], length))
            at += 16 + kept
        self.assertEqual(found, [(p.raw, p.length) for p in packets])
        self.assertEqual(data.count(SECRET), 1)


class FilterTests(unittest.TestCase):
    def test_filters(self):
        def shown(**kw):
            test = sniffer.make_filter(**kw)
            return {n for n, d in SAMPLES.items() if test(read(d))}

        self.assertEqual(shown(), set(SAMPLES))
        self.assertEqual(shown(protocol="DNS"), {"dns", "dns6"})
        self.assertEqual(shown(protocol="TCP"), {"tcp", "http", "tls", "vlan", "ext6", "public"})
        self.assertEqual(shown(protocol="TLS", port="443"), {"tls", "public"})
        self.assertEqual(shown(address="8.8.8"), {"public"})
        self.assertEqual(shown(address="fd00::/8"), {"dns6", "ext6"})
        self.assertEqual(shown(text="NAS.test"), {"tls"})
        self.assertEqual(shown(text="hidden.test"), set())
        for bad in ({"address": "10.0.0.0/99"}, {"port": "x"}, {"port": "0"}, {"port": "70000"}, {"port": "²"}):
            with self.assertRaises(ValueError):
                sniffer.make_filter(**bad)


class FakeNpcap:
    """Stands in for wpcap.dll."""

    def __init__(self, packets=(), open_error=None, fail=False):
        self.packets, self.open_error, self.fail = list(packets), open_error, fail
        self.closed = 0

    def pcap_open_live(self, device, snaplen, promiscuous, timeout, error):
        self.promiscuous = promiscuous
        if self.open_error:
            error.value = self.open_error
            return None
        return 1

    def pcap_datalink(self, handle):
        return sniffer.ETHERNET

    def pcap_next_ex(self, handle, header, data):
        if self.packets:
            self.current = ctypes.create_string_buffer(self.packets.pop(0))
            size = len(self.current) - 1
            self.header = sniffer._Header(10, 500000, size, size)
            header._obj.contents = self.header
            data._obj.contents = ctypes.cast(self.current, ctypes.POINTER(ctypes.c_ubyte)).contents
            return 1
        if self.fail:
            return -1
        time.sleep(0.01)
        return 0

    def pcap_stats(self, handle, stats):
        stats._obj.dropped = 3
        return 0

    def pcap_geterr(self, handle):
        return b"adapter removed"

    def pcap_close(self, handle):
        self.closed += 1


class CaptureTests(unittest.TestCase):
    def finish(self, capture):
        end = time.monotonic() + 3
        while capture.running and time.monotonic() < end:
            time.sleep(0.01)
        self.assertFalse(capture.running)

    def test_capture_pause_and_stop(self):
        lib = FakeNpcap([SAMPLES["tcp"], SAMPLES["public"]])
        capture = sniffer.Capture("dev", library=lib)
        capture.start()
        got, end = [], time.monotonic() + 3
        while len(got) < 2 and time.monotonic() < end:
            got += capture.drain()
        self.assertEqual([(p.number, p.at, p.hidden) for p in got], [(1, 10.5, False), (2, 10.5, True)])
        capture.paused.set()
        time.sleep(0.05)
        lib.packets.append(SAMPLES["tcp"])
        time.sleep(0.1)
        self.assertEqual(capture.drain(), [])
        start = time.monotonic()
        self.assertTrue(capture.stop())
        self.assertLess(time.monotonic() - start, 1)
        self.assertEqual((lib.closed, lib.promiscuous, capture.dropped, capture.error), (1, 0, 3, None))

    def test_errors_are_reported_not_raised(self):
        for lib, text, closed in ((FakeNpcap(open_error=b"Access denied"), "Access denied", 0),
                                  (FakeNpcap(fail=True), "adapter removed", 1)):
            capture = sniffer.Capture("dev", library=lib)
            capture.start()
            self.finish(capture)
            self.assertEqual((capture.error, lib.closed), (text, closed))

    def test_memory_stays_bounded(self):
        capture = sniffer.Capture("dev", library=FakeNpcap([SAMPLES["tcp"]] * (sniffer.MAX_PACKETS + 500), fail=True))
        capture.start()
        self.finish(capture)
        packets = capture.drain()
        self.assertEqual((len(packets), packets[-1].number), (sniffer.MAX_PACKETS, sniffer.MAX_PACKETS + 500))

    def test_missing_npcap_falls_back(self):
        with mock.patch("vigilzero.sniffer.os.path.isfile", return_value=False):
            possible, reason, found = sniffer.interfaces()
        self.assertFalse(possible)
        self.assertTrue(reason)
        self.assertTrue(any(i["loopback"] for i in found))
        self.assertTrue(all(i["id"] is None for i in found))
        with mock.patch("vigilzero.sniffer.load_npcap"), mock.patch("vigilzero.sniffer._capture_devices", return_value=[]):
            self.assertIn("administrators", sniffer.interfaces()[1])

    def test_interfaces_are_named_and_sorted(self):
        devices = [("\\Device\\NPF_Loopback", "x"), ("\\Device\\NPF_{AB-1}", "Some adapter")]
        with mock.patch("vigilzero.sniffer.load_npcap"), \
                mock.patch("vigilzero.sniffer._connection_name", return_value="Wi-Fi 9"), \
                mock.patch("vigilzero.sniffer._capture_devices", return_value=devices):
            possible, _, found = sniffer.interfaces()
        self.assertTrue(possible)
        self.assertEqual([(i["name"], i["loopback"]) for i in found], [("Loopback (this PC)", True), ("Wi-Fi 9", False)])

    def test_interface_for_outgoing_traffic_comes_first(self):
        known = {n: {"id": None, "name": n, "ipv4": [ip], "ipv6": [], "up": True, "loopback": False}
                 for n, ip in (("A virtual", "10.9.9.1"), ("Wi-Fi", "10.1.1.5"))}
        with mock.patch("vigilzero.sniffer.load_npcap"), mock.patch("vigilzero.sniffer._system_interfaces", return_value=known), \
                mock.patch("vigilzero.sniffer._capture_devices", return_value=[("{A}", ""), ("{B}", "")]), \
                mock.patch("vigilzero.sniffer._connection_name", side_effect=["A virtual", "Wi-Fi"]), \
                mock.patch("vigilzero.sniffer._main_address", return_value="10.1.1.5"):
            self.assertEqual([i["name"] for i in sniffer.interfaces()[2]], ["Wi-Fi", "A virtual"])

    def test_connections(self):
        with socket.create_server(("127.0.0.1", 0)) as server, socket.create_connection(server.getsockname()) as client:
            names = {-5: "gone"}
            found = sniffer.connections(names)
            port, mine = server.getsockname()[1], client.getsockname()[1]
            self.assertTrue([c for c in found if c.sport == port and c.state == "LISTEN" and "python" in c.process.lower()])
            test = sniffer.make_filter(protocol="TCP", address="127.0.0.0/8", port=str(mine))
            self.assertEqual({c.state for c in found if test(c)}, {"ESTABLISHED"})
            self.assertNotIn(-5, names)

    def test_no_threads_left(self):
        self.assertFalse([t for t in threading.enumerate() if t.name == "vigilzero-capture"])


if __name__ == "__main__":
    unittest.main()
