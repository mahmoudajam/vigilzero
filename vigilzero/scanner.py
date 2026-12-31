"""Host discovery, port scanning, read-only banner grabbing and drift. No database, no printing."""
import ctypes
import ipaddress
import os
import re
import select
import socket
import ssl
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from cryptography import x509

from . import checks
from .scope import run_bounded

QUICK = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8000,
    8080, 8443, 9200, 27017,
]
PROFILES = {"quick": QUICK, "web-db": [80, 443, 3306, 5432, 6379, 8000, 8080, 8443, 27017]}

DISCOVERY_PORTS = (443, 80, 445, 22, 3389, 135)
HTTP_PORTS = {80, 591, 3000, 5000, 5601, 8000, 8008, 8080, 8081, 8888, 9200}
HTTPS_PORTS = {443, 4443, 8443, 9443}
TLS_PORTS = HTTPS_PORTS | {465, 636, 853, 993, 995}
BANNER_CAP = 512
HTTP_READ_CAP = 4096  # enough to reach <title>; the stored banner is still at most BANNER_CAP characters
GREETING_WAIT = 1.5
BANNER_DEADLINE = 4.0

SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 135: "msrpc", 139: "netbios",
    143: "imap", 443: "https", 445: "smb", 465: "smtps", 587: "smtp", 636: "ldaps", 853: "dns-tls", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc",
    6379: "redis", 8000: "http", 8080: "http", 8443: "https", 9200: "elasticsearch", 27017: "mongodb",
}


def parse_ports(text):
    """Parse "22,80,8000-8100" into a sorted list."""
    ports = set()
    for part in text.replace(" ", "").split(","):
        match = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        if not match:
            raise ValueError(f"not a port or range: {part!r}")
        low, high = int(match[1]), int(match[2] or match[1])
        if not 1 <= low <= high <= 65535:
            raise ValueError(f"ports must be 1-65535, lowest first: {part!r}")
        ports.update(range(low, high + 1))
    return sorted(ports)


# --- discovery --------------------------------------------------------------

def _ipv4_dword(ip):
    return struct.unpack("=L", socket.inet_aton(ip))[0]


def ping(ip, timeout_ms=800):
    """ICMP echo through Windows' own API, which needs no administrator rights. Returns ms or None."""
    if os.name != "nt" or ":" in ip:
        return None
    api = ctypes.WinDLL("iphlpapi")
    api.IcmpCreateFile.restype = ctypes.c_void_p
    api.IcmpCloseHandle.argtypes = [ctypes.c_void_p]
    api.IcmpSendEcho.argtypes = [
        ctypes.c_void_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ushort, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_ulong, ctypes.c_ulong,
    ]
    handle = api.IcmpCreateFile()
    if handle in (None, ctypes.c_void_p(-1).value):
        return None
    try:
        payload, reply = b"vigilzero", ctypes.create_string_buffer(256)
        if not api.IcmpSendEcho(handle, _ipv4_dword(ip), payload, len(payload), None, reply, len(reply), timeout_ms):
            return None
        source, status, elapsed = struct.unpack_from("=LLL", reply.raw)
        # A router may answer "unreachable" on behalf of a dead host.
        return elapsed if status == 0 and source == _ipv4_dword(ip) else None
    finally:
        api.IcmpCloseHandle(handle)


def arp(ip):
    """MAC address of a neighbour on the local network, or None."""
    if os.name != "nt" or ":" in ip:
        return None
    mac, size = ctypes.create_string_buffer(8), ctypes.c_ulong(8)
    if ctypes.WinDLL("iphlpapi").SendARP(_ipv4_dword(ip), 0, mac, ctypes.byref(size)) or size.value != 6:
        return None
    return mac.raw[:6].hex(":") if any(mac.raw[:6]) else None


def tcp_alive(ip, ports=DISCOVERY_PORTS, timeout=2.5, cancel=None):
    """Connect to several ports at once. An accepted or refused connection both prove the host is up. Returns ms or None."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    start, waiting = time.monotonic(), []
    try:
        for port in ports:
            sock = socket.socket(family, socket.SOCK_STREAM)
            waiting.append(sock)
            sock.setblocking(False)
            sock.connect_ex((ip, port))
        pending = list(waiting)
        while pending and time.monotonic() - start < timeout:
            checks._stop_if(cancel)
            _, writable, failed = select.select([], pending, pending, 0.1)
            for sock in {*writable, *failed}:
                code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if code == 0 or isinstance(OSError(code, ""), ConnectionRefusedError):
                    return round((time.monotonic() - start) * 1000)
                pending.remove(sock)
        return None
    finally:
        for sock in waiting:
            sock.close()


def reverse_name(ip, cancel=None):
    try:
        return run_bounded(lambda: socket.gethostbyaddr(ip)[0], 1.5, cancel)
    except OSError:
        return ""


def probe_host(ip, cancel=None):
    """Return {host, hostname, latency_ms, method, mac} if the host answers, otherwise None."""
    checks._stop_if(cancel)
    latency, method, mac = ping(ip), "ICMP", None
    if latency is None:
        checks._stop_if(cancel)
        latency, method = tcp_alive(ip, cancel=cancel), "TCP"
    if not ipaddress.ip_address(ip).is_loopback:
        try:
            mac = run_bounded(lambda: arp(ip), 1.0, cancel)
        except OSError:
            mac = None
    if latency is None:
        if not mac:
            return None
        method = "ARP"
    return {"host": ip, "hostname": reverse_name(ip, cancel), "latency_ms": latency, "method": method, "mac": mac or ""}


def discover(ips, workers=64, cancel=None, progress=None):
    """Probe every address. progress(done, total, host or None) runs in the calling thread."""
    pool, found = ThreadPoolExecutor(max(1, min(128, workers)), thread_name_prefix="vigilzero-discover"), []
    try:
        futures = [pool.submit(probe_host, ip, cancel) for ip in ips]
        for done, future in enumerate(as_completed(futures), 1):
            host = future.result()
            if host:
                found.append(host)
            if progress:
                progress(done, len(futures), host)
    finally:
        pool.shutdown(wait=True, cancel_futures=True)
    return sorted(found, key=lambda h: (":" in h["host"], ipaddress.ip_address(h["host"])))


# --- banners ----------------------------------------------------------------

def _clean(text, cap=BANNER_CAP):
    return re.sub(r"\s+", " ", "".join(c if c.isprintable() else " " for c in text)).strip()[:cap]


def _greeting(data):
    """Describe what a service sent first."""
    # MySQL: 3 length bytes, sequence 0, protocol 10, version text. What follows is random on every connection.
    if len(data) > 6 and data[3] == 0 and data[4] == 10 and b"\0" in data[5:]:
        return "MySQL " + _clean(data[5:data.index(b"\0", 5)].decode("latin-1"), 100)
    text = data.decode("utf-8", "replace")
    readable = sum(c.isprintable() or c.isspace() for c in text if c != "\ufffd")
    return _clean(text) if text and readable / len(text) > 0.9 else "binary greeting"


def _http_banner(sock, host):
    name = f"[{host}]" if ":" in host else host
    request = f"GET / HTTP/1.1\r\nHost: {name}\r\nUser-Agent: vigilzero\r\nConnection: close\r\n\r\n"
    sock.sendall(request.encode("ascii", "ignore"))
    data = b""
    try:
        while len(data) < HTTP_READ_CAP and b"</title>" not in data.lower():
            chunk = sock.recv(HTTP_READ_CAP - len(data))
            if not chunk:
                break
            data += chunk
    except OSError:
        pass  # keep what arrived
    text = data.decode("utf-8", "replace")
    status = re.match(r"HTTP/\d(?:\.\d)? (\d{3})", text)
    if not status:
        return ""
    head = text.partition("\r\n\r\n")[0]
    server = re.search(r"^server:[ \t]*(.+?)\s*$", head, re.I | re.M)
    title = re.search(r"<title[^>]*>([^<]*)", text, re.I)
    parts = [f"HTTP {status[1]}"]
    if server:
        parts.append(f"Server: {_clean(server[1], 120)}")
    if title and _clean(title[1]):
        parts.append(f"Title: {_clean(title[1], 120)}")
    return " | ".join(parts)


def _cert_banner(der):
    try:
        cert = x509.load_der_x509_certificate(der)
        names = [str(a.value) for a in cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)]
        try:
            alt = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            sans = [str(getattr(n, "value", "")) for n in alt]
        except x509.ExtensionNotFound:
            sans = []
    except ValueError:
        return "unreadable certificate"
    text = f"Cert CN={_clean(names[0], 100) if names else '-'}"
    if sans:
        more = f" +{len(sans) - 4} more" if len(sans) > 4 else ""
        text += f" SAN={_clean(', '.join(sans[:4]), 200)}{more}"
    return text


def grab_banner(ip, port, host=None, cancel=None):
    """Read-only look at an open port. Returns "" if the service says nothing.

    Requests are only sent to well-known HTTP and TLS ports. Everywhere else vigilzero just listens, because
    unexpected input can disturb a device: a printer on port 9100 would print it.
    """
    host = host or ip
    sock = None
    parts = []
    try:
        sock = checks.connect(ip, port, 3.0, cancel)
        with checks._Guard(sock, BANNER_DEADLINE, cancel) as guard:
            if port in TLS_PORTS:
                ctx = ssl.create_default_context()
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                sock = checks._wrap_tls(sock, ctx, host, guard)
                parts.append(_cert_banner(sock.getpeercert(binary_form=True)))
                if port in HTTPS_PORTS:
                    parts.insert(0, _http_banner(sock, host))
            elif port in HTTP_PORTS:
                parts.append(_http_banner(sock, host))
            else:
                sock.settimeout(GREETING_WAIT)
                data = sock.recv(BANNER_CAP)
                if data:
                    parts.append(_greeting(data))
    except (OSError, ValueError):
        pass  # an open port without a readable banner is normal
    finally:
        if sock is not None:
            sock.close()
    return " | ".join(p for p in parts if p)[:BANNER_CAP]


def grab_banners(ip, ports, host=None, workers=32, cancel=None, progress=None):
    """Return {port: banner} for open ports."""
    ports = list(ports)
    if not ports:
        return {}
    pool, out = ThreadPoolExecutor(max(1, min(32, workers)), thread_name_prefix="vigilzero-banner"), {}
    try:
        futures = {pool.submit(grab_banner, ip, p, host, cancel): p for p in ports}
        for future in as_completed(futures):
            out[futures[future]] = future.result()
            if progress:
                progress(futures[future], out[futures[future]])
    finally:
        pool.shutdown(wait=True, cancel_futures=True)
    return out


def service_name(port, banner=""):
    for prefix, name in (("SSH-", "ssh"), ("HTTP ", "http"), ("MySQL ", "mysql"), ("RFB ", "vnc")):
        if banner.startswith(prefix):
            return "https" if name == "http" and port in TLS_PORTS else name
    return SERVICES.get(port, "")


# --- snapshots and drift ----------------------------------------------------

_MONTH = (
    r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?"
    r"|nov(?:ember)?|dec(?:ember)?)"
)
_VOLATILE = re.compile(
    r"<[^>]*>"  # POP3 timestamps
    r"|\b(?:mon|tue(?:s)?|wed(?:nes)?|thu(?:rs)?|fri|sat(?:ur)?|sun)(?:day)?\b,?"
    rf"|\b\d{{1,2}} {_MONTH} \d{{4}}\b"
    rf"|\b{_MONTH} \d{{1,2}}\b(?: \d{{4}}\b)?"
    r"|\b\d{4}-\d{2}-\d{2}\b|\b\d{1,2}:\d{2}(?::\d{2})?\b|(?<= )[+-]\d{4}\b",
    re.I,
)


def _stable(banner):
    """Banner without dates and times, so a mail server's clock is not reported as a change."""
    return re.sub(r"\s+", " ", _VOLATILE.sub("", banner)).strip()


def snapshot(states, banners):
    """The stored form of a scan or baseline."""
    is_open = sorted(p for p, s in states.items() if s == "open")
    return {
        "scanned": sorted(states), "open": is_open,
        "states": {str(p): s for p, s in sorted(states.items()) if s != "closed"},
        "banners": {str(p): banners[p] for p in is_open if banners.get(p)},
    }


def port_rows(snap):
    """One dictionary per scanned port."""
    states, banners = snap.get("states", {}), snap.get("banners", {})
    was_open = set(snap["open"])
    return [
        {"port": p, "state": "open" if p in was_open else states.get(str(p), "closed"),
         "service": service_name(p, banners.get(str(p), "")), "banner": banners.get(str(p), "")}
        for p in snap["scanned"]
    ]


def drift(base, snap):
    """Compare a scan with a baseline. Only ports covered by both count."""
    known, was, now = set(base["scanned"]), set(base["open"]), set(snap["open"])
    before, after = base.get("banners", {}), snap.get("banners", {})
    out = {
        "opened": [p for p in snap["scanned"] if p in known and p in now and p not in was],
        "no_longer_open": {p: snap.get("states", {}).get(str(p), "closed") for p in snap["scanned"] if p in was and p not in now},
    }
    # A missing banner is not a change: services drop or delay greetings under load.
    changed = {
        p: {"before": before[str(p)], "now": after[str(p)]}
        for p in sorted(was & now)
        if before.get(str(p)) and after.get(str(p)) and _stable(before[str(p)]) != _stable(after[str(p)])
    }
    if changed:
        out["banner_changed"] = changed
    return out


def merge(base, snap):
    """Baseline updated with the ports of a scan. Ports the scan did not cover keep their old value."""
    covered = set(snap["scanned"])
    out = {
        "scanned": sorted(covered | set(base["scanned"])),
        "open": sorted(set(snap["open"]) | (set(base["open"]) - covered)),
    }
    for key in ("states", "banners"):
        kept = {p: v for p, v in base.get(key, {}).items() if int(p) not in covered}
        out[key] = {**kept, **snap.get(key, {})}
    return out


def scan_host(ip, ports, host=None, base=None, workers=64, cancel=None, progress=None):
    """Scan, read banners and compare with base. Returns (snapshot, drift or None).

    progress(event, port, value): event "state" for each port, then "banner" for each open one.
    """
    lock = threading.Lock()

    def tell(event):
        if progress is None:
            return None

        def send(port, value):
            with lock:
                progress(event, port, value)
        return send

    states = dict(checks.scan(ip, ports, workers=workers, cancel=cancel, progress=tell("state")))
    if base:
        # Confirm every difference with a second look before reporting it.
        known, was = set(base["scanned"]), set(base["open"])
        doubtful = [p for p, s in states.items() if p in known and (s == "open") != (p in was)]
        if doubtful:
            again = checks.scan(ip, doubtful, workers=workers, cancel=cancel)
            states.update({p: again[p] for p in doubtful})
    banners = grab_banners(ip, [p for p, s in states.items() if s == "open"], host, workers, cancel, tell("banner"))
    snap = snapshot(states, banners)
    if not base:
        return snap, None
    changes = drift(base, snap)
    if "banner_changed" in changes:
        banners.update({p: b for p, b in grab_banners(ip, changes["banner_changed"], host, workers, cancel).items() if b})
        snap = snapshot(states, banners)
        changes = drift(base, snap)
    checks._stop_if(cancel)
    return snap, changes

