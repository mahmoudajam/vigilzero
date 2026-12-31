"""Packet capture through Npcap, with a connection list as the fallback. No database, no Qt.

Capture is passive and never promiscuous. Packets with an address outside the authorized scope are cut after their
last header while they are decoded, so their payload is never stored, shown, searched or exported.
"""
import ctypes
import ipaddress
import os
import re
import socket
import struct
import threading
import time
from collections import deque
from dataclasses import dataclass, field

import psutil

from . import scope

MAX_PACKETS = 5000
SNAPLEN = 2048  # with MAX_PACKETS this keeps memory near 10 MB at most
READ_TIMEOUT_MS = 200
BADGE_LIVE = "Live Packet Capture (Npcap)"
BADGE_FALLBACK = "Connection Monitor Fallback — install Npcap for raw packets"
PROTOCOLS = ("ALL", "TCP", "UDP", "ICMP", "DNS", "HTTP", "TLS")

NULL, ETHERNET, RAW, RAW_FILE = 0, 1, 12, 101
_TUNNELS = {4, 41, 47, 50, 51, 94, 97, 98, 137}  # these carry other packets, whose addresses are not checked
_QUOTES = {1: {3, 4, 5, 11, 12}, 58: {1, 2, 3, 4, 137}}  # ICMP errors repeat part of another packet
_IP_NAMES = {2: "IGMP", 4: "IPIP", 41: "6in4", 47: "GRE", 50: "ESP", 51: "AH", 89: "OSPF", 103: "PIM", 132: "SCTP"}
_ETHER_NAMES = {0x0806: "ARP", 0x88CC: "LLDP", 0x888E: "EAPOL", 0x8863: "PPPoE", 0x8864: "PPPoE"}
_PORT_APPS = {53: "DNS", 5353: "DNS", 80: "HTTP", 443: "TLS"}
_FLAGS = ((0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"), (0x20, "URG"))
_DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}
_PRINTABLE = bytes(b if 32 <= b < 127 else 46 for b in range(256))
_HTTP_START = re.compile(rb"(?:GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT|TRACE) \S+ HTTP/1\.[01]|HTTP/1\.[01] \d{3}")


# --- scope ------------------------------------------------------------------

class ScopeFilter:
    """Tells whether a packed IP address is authorized."""

    def __init__(self, allow=(), cancel=None):
        self.nets, hosts = scope._split_allow(allow)
        for host in hosts:  # names are looked up once, when the capture starts
            try:
                infos = scope.run_bounded(lambda h=host: socket.getaddrinfo(h, None), 3.0, cancel)
            except OSError:
                continue
            self.nets += [ipaddress.ip_network(i[4][0].partition("%")[0]) for i in infos]
        self._known = {}

    def __call__(self, packed):
        answer = self._known.get(packed)
        if answer is None:
            if len(self._known) > 20000:
                self._known.clear()
            address = ipaddress.ip_address(packed)
            answer = self._known[packed] = any(address in n for n in self.nets)
        return answer


# --- decoding ---------------------------------------------------------------

@dataclass(slots=True)
class Packet:
    raw: bytes
    length: int  # size on the wire
    linktype: int
    at: float = 0.0
    number: int = 0
    src: str = ""
    dst: str = ""
    sport: int | None = None
    dport: int | None = None
    transport: str = ""
    app: str = ""
    info: str = ""
    hidden: bool = False  # payload removed because an address is out of scope
    payload_at: int = 0

    @property
    def protocol(self):
        return self.app or self.transport

    @property
    def searchable(self):
        return f"{self.src} {self.dst} {self.protocol} {self.info} {_ascii(self.raw[self.payload_at:])}".lower()


def _ascii(data):
    return data.translate(_PRINTABLE).decode("ascii")


def _mac(data):
    return data.hex(":")


def _dns_name(data, at):
    """Read a name at an offset, following at most 10 compression pointers. Returns (name, next offset)."""
    labels, after, jumps = [], None, 0
    while True:
        size = data[at]
        if size == 0:
            at += 1
            break
        if size & 0xC0 == 0xC0:
            jumps += 1
            if jumps > 10:
                raise ValueError("pointer loop")
            after = after or at + 2
            at = (size & 0x3F) << 8 | data[at + 1]
            continue
        if size > 63 or len(labels) > 127:
            raise ValueError("bad label")
        labels.append(_ascii(data[at + 1:at + 1 + size]))
        at += 1 + size
    return ".".join(labels) or ".", after or at


def _dns(data):
    ident, flags, questions, answers = struct.unpack_from("!HHHH", data)
    text = "response" if flags & 0x8000 else "query"
    if questions:
        name, at = _dns_name(data, 12)
        kind = struct.unpack_from("!H", data, at)[0]
        text += f" {_DNS_TYPES.get(kind, f'type {kind}')} {name}"
    if flags & 0x8000:
        code = flags & 0xF
        text += f", {answers} answer{'' if answers == 1 else 's'}" if not code else f", error {code}"
    return text


def _tls(data):
    kind, version, size = struct.unpack_from("!BHH", data)
    if kind not in (20, 21, 22, 23) or version >> 8 != 3 or size > 16640:
        return None
    if kind != 22:
        return {20: "change cipher spec", 21: "alert", 23: "application data"}[kind]
    message = data[5] if len(data) > 5 else 0
    if message != 1:
        return {2: "ServerHello", 11: "Certificate"}.get(message, "handshake")
    try:
        at = 43  # record header 5, handshake header 4, version 2, random 32
        at += 1 + data[at]
        at += 2 + struct.unpack_from("!H", data, at)[0]
        at += 1 + data[at]
        end = at + 2 + struct.unpack_from("!H", data, at)[0]
        at += 2
        while at + 4 <= min(end, len(data)):
            extension, size = struct.unpack_from("!HH", data, at)
            if extension == 0:
                length = struct.unpack_from("!H", data, at + 7)[0]
                return f"ClientHello for {_ascii(data[at + 9:at + 9 + length])[:255]}"
            at += 4 + size
    except (struct.error, IndexError):
        pass
    return "ClientHello"


def _application(p, payload):
    """Recognize DNS, HTTP and TLS in the payload."""
    ports = {p.sport, p.dport}
    try:
        if ports & {53, 5353}:
            info = _dns(payload[2:] if p.transport == "TCP" else payload)
            return "DNS", info
    except (struct.error, IndexError, ValueError):
        return "DNS", "unreadable message"
    if p.transport == "TCP":
        if _HTTP_START.match(payload):
            return "HTTP", _ascii(payload.split(b"\r\n", 1)[0])[:300]
        try:
            info = _tls(payload)
        except struct.error:
            info = None
        if info:
            return "TLS", info
    return "", ""


def _parse(p, allowed, layers):
    """Fill in p from p.raw. Cuts the payload unless both addresses are allowed. Appends to layers if given."""
    data, at, kind = p.raw, 0, None
    p.payload_at = 0

    def layer(title, *fields):
        if layers is not None:
            layers.append((title, fields))

    def cut(end):
        p.raw, p.payload_at = data[:end], end

    if p.linktype == ETHERNET:
        if len(data) < 14:
            cut(0)
            p.transport, p.info = "Ethernet", "incomplete frame"
            return
        kind, at = struct.unpack_from("!H", data, 12)[0], 14
        p.src, p.dst = _mac(data[6:12]), _mac(data[:6])
        layer("Ethernet", ("Source", p.src), ("Destination", p.dst), ("Type", f"0x{kind:04x}"))
        while kind in (0x8100, 0x88A8) and len(data) >= at + 4:
            tag, kind = struct.unpack_from("!HH", data, at)
            layer("VLAN", ("ID", tag & 0xFFF), ("Type", f"0x{kind:04x}"))
            at += 4
    elif p.linktype == NULL:
        family, at = struct.unpack_from("<I", data)[0] if len(data) >= 4 else 0, 4
        kind = {2: 0x0800, 10: 0x86DD, 23: 0x86DD, 24: 0x86DD, 28: 0x86DD, 30: 0x86DD}.get(family)
        layer("Loopback", ("Address family", family))
    elif data:
        kind = {4: 0x0800, 6: 0x86DD}.get(data[0] >> 4)

    foreign = False  # may carry another packet, whose addresses are not checked
    header_end = at  # everything before this offset is known to be header
    try:
        if kind == 0x0806:
            operation = struct.unpack_from("!H", data, at + 6)[0]
            sender, target = socket.inet_ntoa(data[at + 14:at + 18]), socket.inet_ntoa(data[at + 24:at + 28])
            p.src, p.dst, p.transport = sender, target, "ARP"
            p.info = f"who has {target}?" if operation == 1 else f"{sender} is at {_mac(data[at + 8:at + 14])}"
            layer("ARP", ("Operation", {1: "request", 2: "reply"}.get(operation, operation)), ("Sender", sender),
                  ("Sender MAC", _mac(data[at + 8:at + 14])), ("Target", target))
            cut(at + 28)
            return
        if kind == 0x0800:
            first, _, total, _, fragment, ttl, protocol = struct.unpack_from("!BBHHHBB", data, at)
            size = (first & 0xF) * 4
            if first >> 4 != 4 or size < 20 or len(data) < at + size:
                raise ValueError
            source, target = data[at + 12:at + 16], data[at + 16:at + 20]
            p.src, p.dst = socket.inet_ntoa(source), socket.inet_ntoa(target)
            if total >= size:  # 0 when the network card splits large packets itself
                data = data[:at + total]
            later_fragment = bool(fragment & 0x1FFF)
            layer("IPv4", ("Source", p.src), ("Destination", p.dst), ("Protocol", protocol), ("TTL", ttl),
                  ("Total length", total), ("Fragment offset", (fragment & 0x1FFF) * 8))
            at += size
            payload_size = (total if total >= size else p.length - at + size) - size
        elif kind == 0x86DD:
            first, total, protocol, ttl = struct.unpack_from("!IHBB", data, at)
            if first >> 28 != 6 or len(data) < at + 40:
                raise ValueError
            source, target = data[at + 8:at + 24], data[at + 24:at + 40]
            p.src, p.dst = str(ipaddress.IPv6Address(source)), str(ipaddress.IPv6Address(target))
            if total:
                data = data[:at + 40 + total]
            layer("IPv6", ("Source", p.src), ("Destination", p.dst), ("Next header", protocol), ("Hop limit", ttl),
                  ("Payload length", total))
            at += 40
            payload_size, later_fragment = total or p.length - at, False
            for _ in range(8):
                if protocol not in (0, 43, 44, 51, 60):
                    break
                following, extra = data[at], data[at + 1]
                size = 8 if protocol == 44 else (extra + 2) * 4 if protocol == 51 else (extra + 1) * 8
                if protocol == 44:
                    later_fragment = bool(struct.unpack_from("!H", data, at + 2)[0] >> 3)
                if len(data) < at + size:
                    raise ValueError
                protocol, at, payload_size = following, at + size, payload_size - size
                if later_fragment:
                    break
        else:
            p.transport = _ETHER_NAMES.get(kind, f"0x{kind:04x}" if kind else "Unknown")
            p.info, p.hidden = "no IP addresses, payload hidden", len(data) > header_end
            cut(header_end)
            return

        header_end = at
        p.transport = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMP"}.get(protocol, _IP_NAMES.get(protocol, f"IP {protocol}"))
        info, foreign = "", protocol in _TUNNELS
        if later_fragment:
            info, foreign = "fragment", foreign or protocol in _QUOTES
        elif protocol == 6:
            p.sport, p.dport, seq, ack, offset, flags, window = struct.unpack_from("!HHIIBBH", data, at)
            size = (offset >> 4) * 4
            if size < 20 or len(data) < at + size:
                raise ValueError
            names = ", ".join(n for bit, n in _FLAGS if flags & bit)
            layer("TCP", ("Source port", p.sport), ("Destination port", p.dport), ("Flags", names or "none"),
                  ("Sequence", seq), ("Acknowledgment", ack), ("Window", window))
            header_end, payload_size = at + size, payload_size - size
            info = f"[{names}] {max(0, payload_size)} bytes"
        elif protocol == 17:
            p.sport, p.dport, size = struct.unpack_from("!HHH", data, at)
            if len(data) < at + 8:
                raise ValueError
            layer("UDP", ("Source port", p.sport), ("Destination port", p.dport), ("Length", size))
            header_end, payload_size = at + 8, payload_size - 8
            info = f"{max(0, payload_size)} bytes"
        elif protocol in (1, 58):
            message, code = struct.unpack_from("!BB", data, at)
            if len(data) < at + 8:
                raise ValueError
            known = {8: "echo request", 0: "echo reply", 3: "destination unreachable", 11: "time exceeded"}
            known = known if protocol == 1 else {
                128: "echo request", 129: "echo reply", 1: "destination unreachable", 3: "time exceeded",
                133: "router solicitation", 134: "router advertisement", 135: "neighbor solicitation",
                136: "neighbor advertisement"}
            foreign = message in _QUOTES[protocol]
            info = known.get(message, f"type {message}, code {code}")
            layer("ICMP" if protocol == 1 else "ICMPv6", ("Type", message), ("Code", code), ("Meaning", info))
            header_end, payload_size = at + 8, payload_size - 8
    except (struct.error, IndexError, ValueError, OSError):
        # Damaged or cut short: keep only what was recognized as header.
        p.transport, p.info = p.transport or "Unknown", "incomplete or damaged packet"
        cut(min(header_end, len(data)))
        return

    in_scope = allowed is None or (allowed(source) and allowed(target))
    if allowed is None or (in_scope and not foreign):
        p.raw, p.payload_at = data, header_end
        payload = data[header_end:]
        if payload and not later_fragment:
            p.app, detail = _application(p, payload)
            if p.app:
                info = detail
                layer(p.app, ("Summary", detail))
        if payload:
            layer("Payload", ("Bytes", len(payload)))
    else:
        cut(header_end)
        p.hidden = payload_size > 0
        if p.hidden:
            if p.transport in ("TCP", "UDP"):  # judged by port number only
                p.app = _PORT_APPS.get(p.dport) or _PORT_APPS.get(p.sport) or ""
                if p.app in ("HTTP", "TLS") and p.transport != "TCP":
                    p.app = ""
            reason = "may contain other traffic" if in_scope else "out of scope"
            info = f"{info}, payload hidden ({reason})".lstrip(", ")
    p.info = info


def decode(data, length, linktype, allowed, at=0.0, number=0):
    """Turn captured bytes into a Packet. allowed(packed address) decides whether the payload may be kept."""
    p = Packet(bytes(data), length, linktype, at, number)
    _parse(p, allowed, None)
    return p


def describe(p):
    """Layers of a packet as [(title, ((name, value), ...))]."""
    copy, layers = Packet(p.raw, p.length, p.linktype), []
    _parse(copy, None, layers)  # p.raw was already cut if it had to be
    if p.hidden:
        layers = [entry for entry in layers if entry[0] != "Payload"]
        layers.append(("Payload", (("Hidden", "it belongs, or may belong, to an address outside the authorized scope"),)))
    return layers


def hexdump(data):
    lines = []
    for i in range(0, len(data), 16):
        row = data[i:i + 16]
        lines.append(f"{i:04x}  {row[:8].hex(' '):23}  {row[8:].hex(' '):23}  {_ascii(row)}")
    return "\n".join(lines)


def write_pcap(path, packets):
    """Write packets as a classic .pcap file. All must share one link type."""
    packets = list(packets)
    if not packets:
        raise ValueError("there are no packets to export")
    linktype = packets[0].linktype
    if any(p.linktype != linktype for p in packets):
        raise ValueError("packets from different interface types cannot share one file")
    with open(path, "wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, RAW_FILE if linktype == RAW else linktype))
        for p in packets:
            seconds, micros = divmod(round(p.at * 1_000_000), 1_000_000)
            out.write(struct.pack("<IIII", seconds, micros, len(p.raw), max(p.length, len(p.raw))) + p.raw)


# --- filtering --------------------------------------------------------------

def make_filter(protocol="ALL", address="", port="", text=""):
    """Return a test for packets or connections. Raises ValueError for unusable input."""
    address, port, text = address.strip().lower(), port.strip(), text.strip().lower()
    network = number = None
    if "/" in address:
        try:
            network = ipaddress.ip_network(address, strict=False)
        except ValueError:
            raise ValueError(f"not a valid subnet: {address}") from None
    if port:
        if not port.isascii() or not port.isdigit() or not 0 < int(port) < 65536:
            raise ValueError("port must be 1-65535")
        number = int(port)

    def inside(value):
        try:
            return ipaddress.ip_address(value) in network
        except ValueError:
            return False

    def test(p):
        if protocol != "ALL" and protocol not in (p.transport, p.app):
            return False
        if number is not None and number not in (p.sport, p.dport):
            return False
        if network is not None:
            if not (inside(p.src) or inside(p.dst)):
                return False
        elif address and address not in p.src and address not in p.dst:
            return False
        return not text or text in p.searchable

    return test


# --- Npcap ------------------------------------------------------------------

class _SockAddr(ctypes.Structure):
    _fields_ = [("family", ctypes.c_ushort), ("data", ctypes.c_ubyte * 26)]


class _Device(ctypes.Structure):
    pass


_Device._fields_ = [("next", ctypes.POINTER(_Device)), ("name", ctypes.c_char_p), ("description", ctypes.c_char_p),
                    ("addresses", ctypes.c_void_p), ("flags", ctypes.c_uint)]


class _Header(ctypes.Structure):  # Windows uses 32-bit longs in struct timeval
    _fields_ = [("seconds", ctypes.c_int32), ("micros", ctypes.c_int32), ("caplen", ctypes.c_uint32),
                ("length", ctypes.c_uint32)]


class _Stats(ctypes.Structure):
    _fields_ = [("received", ctypes.c_uint), ("dropped", ctypes.c_uint), ("interface_dropped", ctypes.c_uint),
                ("room", ctypes.c_uint * 8)]


def npcap_path():
    """Path of wpcap.dll in the Windows system folders, or None."""
    if os.name != "nt":
        return None
    system = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    paths = (os.path.join(system, "Npcap", "wpcap.dll"), os.path.join(system, "wpcap.dll"))
    return next((p for p in paths if os.path.isfile(p)), None)


def load_npcap():
    """Load wpcap.dll from the Windows system folders only. Raises OSError if it is not there."""
    path = npcap_path()
    if not path:
        raise OSError("Npcap is not installed")
    # 0x100 | 0x800: look for its own dependencies next to it and in System32, nowhere else
    lib = ctypes.CDLL(path, winmode=0x100 | 0x800)
    handle, text = ctypes.c_void_p, ctypes.c_char_p
    lib.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(_Device)), text]
    lib.pcap_freealldevs.argtypes = [ctypes.POINTER(_Device)]
    lib.pcap_freealldevs.restype = None
    lib.pcap_open_live.argtypes = [text, ctypes.c_int, ctypes.c_int, ctypes.c_int, text]
    lib.pcap_open_live.restype = handle
    lib.pcap_datalink.argtypes = [handle]
    lib.pcap_next_ex.argtypes = [handle, ctypes.POINTER(ctypes.POINTER(_Header)), ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte))]
    lib.pcap_stats.argtypes = [handle, ctypes.POINTER(_Stats)]
    lib.pcap_geterr.argtypes = [handle]
    lib.pcap_geterr.restype = text
    lib.pcap_close.argtypes = [handle]
    lib.pcap_close.restype = None
    return lib


def _connection_name(guid):
    """The name Windows shows for a network adapter, or None."""
    import winreg
    key = rf"SYSTEM\CurrentControlSet\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\{guid}\Connection"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as k:
            return winreg.QueryValueEx(k, "Name")[0]
    except OSError:
        return None


def _system_interfaces():
    """Interfaces known to Windows, by name."""
    stats, out = psutil.net_if_stats(), {}
    for name, addresses in psutil.net_if_addrs().items():
        ips = [a.address.partition("%")[0] for a in addresses if a.family in (socket.AF_INET, socket.AF_INET6)]
        out[name] = {"id": None, "name": name, "ipv4": [i for i in ips if ":" not in i], "ipv6": [i for i in ips if ":" in i],
                     "up": name in stats and stats[name].isup, "loopback": any(i in ("127.0.0.1", "::1") for i in ips)}
    return out


def _capture_devices(lib):
    """[(device id, description)] that Npcap offers."""
    first, error, out = ctypes.POINTER(_Device)(), ctypes.create_string_buffer(256), []
    if lib.pcap_findalldevs(ctypes.byref(first), error) != 0:
        raise OSError(error.value.decode("utf-8", "replace") or "Npcap could not list the interfaces")
    try:
        item = first
        while item:
            out.append((item.contents.name.decode(), (item.contents.description or b"").decode("utf-8", "replace")))
            item = item.contents.next
    finally:
        if first:
            lib.pcap_freealldevs(first)
    return out


def _main_address():
    """This PC's address for outgoing traffic, or None. Connecting a UDP socket sends nothing."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))  # reserved for documentation, so never a real host
            return s.getsockname()[0]
    except OSError:
        return None


def interfaces():
    """Return (capture possible, reason if not, interfaces). An interface without an id cannot be captured."""
    known = _system_interfaces()
    try:
        devices = _capture_devices(load_npcap())
        if not devices:
            raise OSError("Npcap offers no interfaces. It may be limited to administrators.")
    except OSError as e:
        return False, str(e), sorted(known.values(), key=lambda i: (not i["up"], i["loopback"], i["name"]))
    out = []
    for device, description in devices:
        if device.endswith("NPF_Loopback"):
            loop = next((i for i in known.values() if i["loopback"]), {"ipv4": ["127.0.0.1"], "ipv6": ["::1"]})
            out.append({**loop, "id": device, "name": "Loopback (this PC)", "up": True, "loopback": True})
            continue
        guid = re.search(r"\{[0-9A-Fa-f-]+\}", device)
        name = _connection_name(guid[0]) if guid else None
        found = known.get(name) or {"name": name or description or device, "ipv4": [], "ipv6": [], "up": False, "loopback": False}
        out.append({**found, "id": device})
    # Best guess first: the one Windows uses for outgoing traffic, then other connected ones.
    main = _main_address()
    return True, "", sorted(out, key=lambda i: (main not in i["ipv4"], not i["up"], not i["ipv4"], i["loopback"], i["name"]))


class Capture:
    """Reads packets in a background thread. Call drain() regularly to collect them."""

    def __init__(self, device, allow=(), library=None):
        self.device, self.allow = device, allow
        self.error = None
        self.dropped = 0
        self.seen = 0
        self.paused = threading.Event()
        self._library = library
        self._cancel = threading.Event()
        self._lock = threading.Lock()
        self._new = deque(maxlen=MAX_PACKETS)
        self._thread = threading.Thread(target=self._run, daemon=True, name="vigilzero-capture")

    @property
    def running(self):
        return self._thread.is_alive()

    def start(self):
        self._thread.start()

    def request_stop(self):
        self._cancel.set()

    def stop(self, timeout=3.0):
        self._cancel.set()
        if self._thread.ident:
            self._thread.join(timeout)
        return not self.running

    def drain(self):
        with self._lock:
            out = list(self._new)
            self._new.clear()
        return out

    def _run(self):
        try:
            self._capture(self._library or load_npcap())
        except scope.Cancelled:
            pass
        except Exception as e:  # shown to the user; a capture problem must never end the program
            self.error = str(e) or type(e).__name__

    def _capture(self, lib):
        allowed = ScopeFilter(self.allow, self._cancel)
        error = ctypes.create_string_buffer(256)
        handle = lib.pcap_open_live(self.device.encode(), SNAPLEN, 0, READ_TIMEOUT_MS, error)  # 0: not promiscuous
        if not handle:
            raise OSError(error.value.decode("utf-8", "replace") or "the interface could not be opened")
        try:
            linktype = lib.pcap_datalink(handle)
            if linktype not in (NULL, ETHERNET, RAW):
                raise OSError(f"this interface type is not supported (link type {linktype})")
            header, data, stats = ctypes.POINTER(_Header)(), ctypes.POINTER(ctypes.c_ubyte)(), _Stats()
            next_stats = 0.0
            while not self._cancel.is_set():
                result = lib.pcap_next_ex(handle, ctypes.byref(header), ctypes.byref(data))
                if result == 1 and not self.paused.is_set():
                    h = header.contents
                    self.seen += 1
                    p = decode(ctypes.string_at(data, min(h.caplen, SNAPLEN)), h.length, linktype, allowed,
                               h.seconds + h.micros / 1_000_000, self.seen)
                    with self._lock:
                        self._new.append(p)
                elif result < 0:
                    raise OSError((lib.pcap_geterr(handle) or b"").decode("utf-8", "replace") or "the capture stopped")
                if time.monotonic() >= next_stats:
                    next_stats = time.monotonic() + 1
                    if lib.pcap_stats(handle, ctypes.byref(stats)) == 0:
                        self.dropped = stats.dropped
        finally:
            lib.pcap_close(handle)


# --- fallback ---------------------------------------------------------------

@dataclass(slots=True)
class Connection:
    transport: str
    src: str
    sport: int | None
    dst: str
    dport: int | None
    state: str
    pid: int | None
    process: str
    app: str = field(default="")

    @property
    def searchable(self):
        return f"{self.src} {self.dst} {self.transport} {self.app} {self.state} {self.pid} {self.process}".lower()


def connections(names=None):
    """TCP and UDP sockets of this PC. names caches process names between calls as {pid: name}."""
    names = {} if names is None else names
    out, alive = [], set()
    for c in psutil.net_connections(kind="inet"):
        pid = c.pid
        if pid is not None:
            alive.add(pid)
            if pid not in names:
                try:
                    names[pid] = psutil.Process(pid).name()
                except psutil.Error:
                    names[pid] = ""
        local, remote = c.laddr or ("", None), c.raddr or ("", None)
        tcp = c.type == socket.SOCK_STREAM
        app = _PORT_APPS.get(remote[1]) or _PORT_APPS.get(local[1]) or ""
        out.append(Connection("TCP" if tcp else "UDP", local[0], local[1], remote[0], remote[1],
                              c.status if tcp and c.status != psutil.CONN_NONE else "", pid, names.get(pid, ""),
                              "" if not tcp and app != "DNS" else app))
    for pid in set(names) - alive:  # Windows reuses process numbers
        del names[pid]
    return sorted(out, key=lambda c: (c.transport, c.src, c.sport or 0, c.dst, c.dport or 0))
