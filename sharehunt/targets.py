"""Parses lists of IPs, subnets, ranges and host names."""
import ipaddress
import re
from dataclasses import dataclass, field

_NAME = re.compile(r"(?=.{1,253}$)(?!-)[A-Za-z0-9_-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9_-]{1,63}(?<!-))*\.?$")
MAX_TARGETS = 4096


@dataclass
class Targets:
    ranges: list = field(default_factory=list)   # merged (first, last) numbers
    names: list = field(default_factory=list)
    entries: list = field(default_factory=list)  # valid spellings, in order
    errors: list = field(default_factory=list)   # (line no, text)

    @property
    def count(self):
        return sum(hi - lo + 1 for lo, hi in self.ranges) + len(self.names)


def _range(text):
    """Returns (first, last); None if text is not an address, ValueError if malformed."""
    if "/" in text:
        net = ipaddress.IPv4Network(text, strict=False)
        lo, hi = int(net.network_address), int(net.broadcast_address)
        return (lo + 1, hi - 1) if net.prefixlen < 31 else (lo, hi)
    if re.fullmatch(r"[\d.]+-[\d.]+", text):
        start, end = text.split("-")
        lo = ipaddress.IPv4Address(start)
        if "." not in end:
            end = start.rsplit(".", 1)[0] + "." + end
        hi = ipaddress.IPv4Address(end)
        if hi < lo:
            raise ValueError(text)
        return int(lo), int(hi)
    if re.fullmatch(r"[\d.]+", text):
        ip = int(ipaddress.IPv4Address(text))
        return ip, ip
    return None


def parse(text):
    out, raw, seen = Targets(), [], set()
    for n, line in enumerate(text.splitlines(), 1):
        line = re.sub(r"\s*-\s*", "-", line.split("#", 1)[0])
        for part in filter(None, re.split(r"[\s,;]+", line)):
            if part.lower() in seen:
                continue
            try:
                rng = _range(part)
                if rng is None and not _NAME.match(part):
                    raise ValueError(part)
            except ValueError:
                out.errors.append((n, part))
                continue
            seen.add(part.lower())
            out.entries.append(part)
            if rng:
                raw.append(rng)
            else:
                out.names.append(part)
    for lo, hi in sorted(raw):
        if out.ranges and lo <= out.ranges[-1][1] + 1:
            out.ranges[-1] = (out.ranges[-1][0], max(hi, out.ranges[-1][1]))
        else:
            out.ranges.append((lo, hi))
    return out


def expand(targets, resolve=True, stop=None):
    """Turns ranges and names into a list of IPs; returns (ips, unresolved).

    ips keeps order and has no duplicates. resolve=False skips name resolution (for tests).
    """
    import socket
    if targets.count > MAX_TARGETS:
        raise ValueError(f"At most {MAX_TARGETS} targets per scan")
    if stop is not None and stop.is_set():
        return [], []
    ips, seen, unresolved = [], set(), []
    for lo, hi in targets.ranges:
        for n in range(lo, hi + 1):
            ip = str(ipaddress.IPv4Address(n))
            if ip not in seen:
                seen.add(ip)
                ips.append(ip)
    for name in targets.names:
        if stop is not None and stop.is_set():
            break
        if not resolve:
            unresolved.append(name)
            continue
        try:
            ip = socket.gethostbyname(name)
        except OSError:
            unresolved.append(name)
            continue
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)
    return ips, unresolved


def read_file(path):
    with open(path, "rb") as f:
        data = f.read()
    # Windows Notepad may save UTF-16 or BOM-prefixed UTF-8.
    enc = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    return parse(data.decode(enc, errors="replace"))
