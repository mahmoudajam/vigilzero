"""Authorized-target scope: private ranges plus allow.txt entries."""
import ipaddress
import re
import socket
import threading
import time

PRIVATE = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7"]
DNS_TIMEOUT = 5.0
MAX_ADDRESSES = 1024
_LABEL_RE = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")


class Cancelled(Exception):
    """The user asked for the current operation to stop."""


def run_bounded(fn, timeout, cancel=None):
    """Run fn in a daemon thread, giving up on timeout or cancel.

    For blocking calls that cannot be interrupted, such as getaddrinfo.
    """
    box = {}
    done = threading.Event()

    def work():
        try:
            box["value"] = fn()
        except BaseException as e:  # re-raised in the caller
            box["error"] = e
        finally:
            done.set()

    threading.Thread(target=work, daemon=True, name="vigilzero-bounded").start()
    end = time.monotonic() + timeout
    while not done.wait(0.05):
        if cancel is not None and cancel.is_set():
            raise Cancelled()
        if time.monotonic() >= end:
            raise TimeoutError(f"no answer within {timeout:g}s")
    if "error" in box:
        raise box["error"]
    return box["value"]


def parse_allow_text(raw: str) -> list[str]:
    """Parse allow.txt lines, stripping blank lines and # comments."""
    entries = []
    for line in raw.splitlines():
        clean = line.split("#", 1)[0].strip()
        if clean:
            entries.extend(clean.split())
    return entries


def is_valid_hostname(host: str) -> bool:
    if not host or len(host) > 253 or host.replace(".", "").isdigit():
        return False
    labels = host.split(".")
    if labels[-1].isdigit():
        return False
    return all(bool(_LABEL_RE.fullmatch(lbl)) for lbl in labels)


def _split_allow(allow):
    nets = [ipaddress.ip_network(n, strict=False) for n in PRIVATE]
    hosts = set()
    for item in allow:
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            host = item.strip().lower().rstrip(".")
            if "/" in item or ":" in item or not is_valid_hostname(host):
                raise ValueError(f"invalid allow entry: {item}") from None
            hosts.add(host)
    return nets, hosts


def check_allow_text(raw: str):
    """Return (valid entries, [(line number, message)]). Bad entries are dropped, so they never widen scope."""
    entries, problems = [], []
    for number, line in enumerate(raw.splitlines(), 1):
        for item in parse_allow_text(line):
            try:
                _split_allow([item])
                entries.append(item)
            except ValueError as e:
                problems.append((number, str(e)))
    return entries, problems


def expand(text, allow=(), limit=MAX_ADDRESSES, cancel=None):
    """Turn an IP, CIDR range or host name into addresses. Raises ValueError unless all of them are in scope."""
    text = text.strip()
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        if "/" in text:
            raise ValueError(f"not a valid CIDR range: {text}") from None
        if not is_valid_hostname(text.lower().rstrip(".")):
            raise ValueError(f"not a valid IP address, CIDR range or host name: {text!r}") from None
        return [resolve(text, allow, cancel=cancel)]
    nets, _ = _split_allow(allow)
    if not any(net.version == n.version and net.subnet_of(n) for n in nets):
        raise ValueError(f"{text} is outside the allowed scope")
    if net.num_addresses > limit:
        raise ValueError(f"{text} has {net.num_addresses:,} addresses; the limit is {limit:,} per run")
    return [str(ip) for ip in net.hosts()]


def load_allow(data):
    """Read allow.txt from the data folder."""
    path = data / "allow.txt"
    if not path.exists():
        return [], []
    return check_allow_text(path.read_text("utf-8-sig", errors="replace"))


def resolve(host, allow=(), timeout=DNS_TIMEOUT, cancel=None):
    """Return one IP, only if host or every resolved address for host is in scope."""
    nets, allowed_hosts = _split_allow(allow)
    infos = run_bounded(lambda: socket.getaddrinfo(host, None, type=socket.SOCK_STREAM), timeout, cancel)
    ips = sorted({i[4][0] for i in infos}, key=lambda a: (":" in a, a))
    if host.strip().lower().rstrip(".") in allowed_hosts:
        return ips[0]
    if not all(any(ipaddress.ip_address(a) in n for n in nets) for a in ips):
        raise ValueError(f"{host} is outside the allowed scope {ips}")
    return ips[0]
