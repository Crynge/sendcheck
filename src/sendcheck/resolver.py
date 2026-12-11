"""DNS resolution, injectable.

Three resolvers share one tiny interface — ``query(name, rtype) -> list``:

- :class:`LiveResolver` — a minimal DNS client built on the standard
  library's ``socket`` (UDP, with TCP fallback on truncation). Python's
  stdlib has no TXT/MX lookup, and sendcheck has no dependencies, so the
  ~120 lines of wire-format code live here.
- :class:`FixtureResolver` — reads records from a JSON file. This is what
  the tests and the README examples run on, so everything works offline,
  and it lets you audit a domain's *planned* DNS before you publish it.
- :class:`RecordingResolver` — wraps another resolver and remembers every
  answer, so ``--dump-fixture`` can snapshot live DNS into a fixture file.

Record shapes are the same everywhere:

- ``TXT``   -> list of strings (multi-string records already joined)
- ``MX``    -> list of ``{"preference": int, "exchange": str}``
- ``A`` / ``AAAA`` / ``CNAME`` -> list of strings
"""

from __future__ import annotations

import ipaddress
import json
import random
import socket
import struct
from pathlib import Path

RTYPES = {"A": 1, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}
_RTYPE_NAMES = {v: k for k, v in RTYPES.items()}


class ResolverError(Exception):
    """DNS could not be queried at all (timeout, refused, bad fixture...)."""


def normalise(name: str) -> str:
    return name.strip().rstrip(".").lower()


class Resolver:
    source = "DNS"

    def query(self, name: str, rtype: str) -> list:
        raise NotImplementedError

    def known(self, name: str) -> bool:
        """Can this resolver speak for ``name`` at all?

        Live DNS can. A fixture only knows the names in the file, so checks
        that follow references (SPF includes, MX host addresses) use this to
        avoid inventing findings about names the fixture never mentioned.
        """
        return True


# --------------------------------------------------------------------------
# Fixture (offline) resolver
# --------------------------------------------------------------------------

class FixtureResolver(Resolver):
    """Records from a JSON file::

        {
          "records": {
            "example.com": {
              "TXT": ["v=spf1 include:_spf.google.com -all"],
              "MX": [{"preference": 10, "exchange": "mail.example.com"}],
              "A": ["203.0.113.10"]
            },
            "_dmarc.example.com": {"TXT": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"]}
          }
        }

    The outer ``records`` key is optional. MX entries may also be written
    as ``"10 mail.example.com"`` strings. A name or type that is absent
    resolves to an empty list — exactly like a name with no such record.
    """

    def __init__(self, data: dict, source: str = "fixture"):
        records = data.get("records", data) if isinstance(data, dict) else None
        if not isinstance(records, dict):
            raise ResolverError("fixture must be a JSON object of DNS records")
        self.source = source
        self._data: dict[str, dict[str, list]] = {}
        for name, by_type in records.items():
            if name.startswith("_comment") or name == "comment":
                continue
            if not isinstance(by_type, dict):
                raise ResolverError(f"fixture entry for {name!r} must be an object keyed by record type")
            cleaned = {}
            for rtype, values in by_type.items():
                rtype = rtype.upper()
                if isinstance(values, str):
                    values = [values]
                cleaned[rtype] = [self._clean(rtype, v) for v in values]
            self._data[normalise(name)] = cleaned

    @staticmethod
    def _clean(rtype: str, value):
        if rtype == "MX":
            if isinstance(value, str):
                parts = value.split()
                if len(parts) == 2 and parts[0].isdigit():
                    return {"preference": int(parts[0]), "exchange": normalise(parts[1])}
                return {"preference": 10, "exchange": normalise(value)}
            return {
                "preference": int(value.get("preference", 10)),
                "exchange": normalise(str(value.get("exchange", ""))),
            }
        if rtype == "CNAME":
            return normalise(str(value))
        return str(value)

    @classmethod
    def from_file(cls, path: str | Path) -> "FixtureResolver":
        path = Path(path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise ResolverError(f"fixture file not found: {path}") from None
        except json.JSONDecodeError as exc:
            raise ResolverError(f"fixture {path} is not valid JSON: {exc}") from None
        return cls(data, source=f"fixture {path.name} (offline)")

    def query(self, name: str, rtype: str) -> list:
        return list(self._data.get(normalise(name), {}).get(rtype.upper(), []))

    def known(self, name: str) -> bool:
        return normalise(name) in self._data


class RecordingResolver(Resolver):
    """Wraps a resolver and keeps every answer, for ``--dump-fixture``."""

    def __init__(self, inner: Resolver):
        self.inner = inner
        self.source = inner.source
        self.seen: dict[str, dict[str, list]] = {}

    def query(self, name: str, rtype: str) -> list:
        answers = self.inner.query(name, rtype)
        self.seen.setdefault(normalise(name), {})[rtype.upper()] = answers
        return answers

    def known(self, name: str) -> bool:
        return self.inner.known(name)

    def to_fixture(self) -> dict:
        return {"records": {k: self.seen[k] for k in sorted(self.seen)}}


# --------------------------------------------------------------------------
# Live resolver: minimal stdlib DNS client
# --------------------------------------------------------------------------

def build_query(name: str, rtype: str, query_id: int) -> bytes:
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)  # RD set
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii")
        for label in normalise(name).split(".")
        if label
    ) + b"\x00"
    return header + qname + struct.pack("!HH", RTYPES[rtype.upper()], 1)  # class IN


def _read_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Read a (possibly compressed) domain name. Returns (name, next offset)."""
    labels, jumped, next_offset, hops = [], False, offset, 0
    while True:
        if offset >= len(packet):
            raise ResolverError("malformed DNS packet (name runs off the end)")
        length = packet[offset]
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            if not jumped:
                next_offset = offset + 2
            jumped = True
            offset = ((length & 0x3F) << 8) | packet[offset + 1]
            hops += 1
            if hops > 20:
                raise ResolverError("malformed DNS packet (compression loop)")
            continue
        offset += 1
        labels.append(packet[offset:offset + length].decode("ascii", "replace"))
        offset += length
    return ".".join(labels).lower(), next_offset


def parse_response(packet: bytes) -> tuple[int, bool, list[tuple[str, str, object]]]:
    """Parse a DNS response. Returns (rcode, truncated, [(name, rtype, value)])."""
    if len(packet) < 12:
        raise ResolverError("malformed DNS packet (too short)")
    _id, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", packet[:12])
    rcode, truncated = flags & 0x000F, bool(flags & 0x0200)
    offset = 12
    for _ in range(qd):
        _, offset = _read_name(packet, offset)
        offset += 4
    answers = []
    for _ in range(an):
        name, offset = _read_name(packet, offset)
        rtype_num, _class, _ttl, rdlength = struct.unpack("!HHIH", packet[offset:offset + 10])
        offset += 10
        rdata_start, rdata = offset, packet[offset:offset + rdlength]
        offset += rdlength
        rtype = _RTYPE_NAMES.get(rtype_num)
        if rtype is None:
            continue
        if rtype == "TXT":
            strings, i = [], 0
            while i < len(rdata):
                n = rdata[i]
                strings.append(rdata[i + 1:i + 1 + n].decode("utf-8", "replace"))
                i += 1 + n
            value: object = "".join(strings)
        elif rtype == "MX":
            (preference,) = struct.unpack("!H", rdata[:2])
            exchange, _ = _read_name(packet, rdata_start + 2)
            value = {"preference": preference, "exchange": exchange}
        elif rtype == "CNAME":
            value, _ = _read_name(packet, rdata_start)
        elif rtype in ("A", "AAAA"):
            value = str(ipaddress.ip_address(rdata))
        else:  # pragma: no cover - RTYPES is closed
            continue
        answers.append((name, rtype, value))
    return rcode, truncated, answers


class LiveResolver(Resolver):
    """Queries a recursive resolver directly. No dependencies, no ``dig``."""

    def __init__(self, server: str = "1.1.1.1", timeout: float = 5.0, retries: int = 2,
                 port: int = 53):
        self.server = server
        self.port = port
        self.timeout = timeout
        self.retries = retries
        self.source = f"live DNS via {server}"
        self._cache: dict[tuple[str, str], list] = {}

    def query(self, name: str, rtype: str) -> list:
        name, rtype = normalise(name), rtype.upper()
        if (name, rtype) in self._cache:
            return list(self._cache[(name, rtype)])
        answers = self._query(name, rtype, depth=0)
        self._cache[(name, rtype)] = answers
        return list(answers)

    def _query(self, name: str, rtype: str, depth: int) -> list:
        packet = self._exchange(build_query(name, rtype, random.randint(0, 0xFFFF)))
        rcode, _truncated, answers = parse_response(packet)
        if rcode == 3:  # NXDOMAIN: a real answer, not an error
            return []
        if rcode != 0:
            raise ResolverError(f"DNS server {self.server} returned rcode {rcode} for {name} {rtype}")
        values = [v for _n, t, v in answers if t == rtype]
        if not values and depth < 5:
            # CNAME delegation (common for DKIM): follow it once per hop.
            for _n, t, v in answers:
                if t == "CNAME":
                    return self._query(str(v), rtype, depth + 1)
        return values

    def _exchange(self, query: bytes) -> bytes:
        last_error: Exception | None = None
        for _ in range(self.retries + 1):
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.settimeout(self.timeout)
                    sock.sendto(query, (self.server, self.port))
                    packet, _ = sock.recvfrom(65535)
                if parse_response(packet)[1]:  # truncated -> retry over TCP
                    with socket.create_connection((self.server, self.port), timeout=self.timeout) as tcp:
                        tcp.sendall(struct.pack("!H", len(query)) + query)
                        (length,) = struct.unpack("!H", self._recv_exactly(tcp, 2))
                        packet = self._recv_exactly(tcp, length)
                return packet
            except OSError as exc:
                last_error = exc
        raise ResolverError(
            f"could not reach DNS server {self.server}:{self.port} ({last_error}). "
            "Check your network, pass --dns-server, or audit offline with --fixture."
        )

    @staticmethod
    def _recv_exactly(sock: socket.socket, n: int) -> bytes:
        data = b""
        while len(data) < n:
            chunk = sock.recv(n - len(data))
            if not chunk:
                raise ResolverError("DNS server closed the TCP connection early")
            data += chunk
        return data
