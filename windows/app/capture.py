"""Windows native raw-socket packet capture, protocol dissection and passive intel.

Uses Python standard library Winsock2 ``SIO_RCVALL`` raw sockets (no Scapy, no Npcap
driver required) plus ``struct.unpack`` for Layer-3/4 dissection and ``psutil`` for
ground-truth per-adapter bandwidth rates:

* ``parse_ip_packet``       - L3 (IPv4 dynamic IHL / IPv6 + ext headers) -> L4
                              (TCP/UDP/ICMP/ICMPv6) dissection via ``struct``.
* ``parse_dns_answers``     - passive DNS response parser (A / AAAA, 0xC0 compression
                              with loop guards).
* ``parse_tls_sni``         - passive TLS ClientHello SNI extractor + multi-segment
                              reassembler (works even with Windows DoH enabled).
* ``HostnameResolver``      - bounded LRU caches (4096) + optional background rDNS.
* ``BandwidthPoller``       - ground-truth per-NIC byte rates via psutil every 1 s.
* ``PacketSniffer``         - multi-NIC non-blocking ``select`` sniffer over Winsock
                              ``SIO_RCVALL`` sockets with hot-plug NIC rescanning
                              and guaranteed ``RCVALL_OFF`` cleanup on shutdown.
"""

from __future__ import annotations

import errno
import ipaddress
import logging
import queue
import select
import socket
import struct
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Callable, Dict, FrozenSet, Hashable, Iterable, List, Optional, Set, Tuple

import psutil

log = logging.getLogger("netwatcher.capture")

# --------------------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------------------

# Winsock2 ioctl constants (also exposed on socket module on Windows)
SIO_RCVALL = getattr(socket, "SIO_RCVALL", 0x98000001)
RCVALL_OFF = getattr(socket, "RCVALL_OFF", 0)
RCVALL_ON = getattr(socket, "RCVALL_ON", 1)

# Windows WSA error codes we handle explicitly
WSAEWOULDBLOCK = 10035
WSAEMSGSIZE = 10040
WSAEOPNOTSUPP = 10045
WSAENETDOWN = 10050
WSAENETRESET = 10052
WSAECONNRESET = 10054
WSAEINVAL = 10022

_WOULD_BLOCK_ERRNOS = frozenset({errno.EAGAIN, errno.EWOULDBLOCK, WSAEWOULDBLOCK})
_DEAD_SOCK_ERRNOS = frozenset({
    errno.ENETDOWN, errno.ENXIO, errno.ENODEV, errno.EBADF,
    WSAENETDOWN, WSAENETRESET, WSAECONNRESET, WSAEINVAL,
})

DIR_IN = "IN"
DIR_OUT = "OUT"
DIR_BCAST = "BCAST"
DIR_MCAST = "MCAST"

IPPROTO_NAMES: Dict[int, str] = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    132: "SCTP",
}
IPV6_EXT_HEADERS = frozenset({0, 43, 44, 51, 60})

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10

# Case-insensitive substrings / prefixes for Windows adapter friendly names
VPN_TOKENS: Tuple[str, ...] = (
    "wireguard", "wg", "wintun", "openvpn", "tap-windows", "tailscale",
    "nordlynx", "proton", "mullvad", "zerotier", "anyconnect",
    "globalprotect", "fortinet", "vpn", "tun", "ppp",
)
VIRTUAL_TOKENS: Tuple[str, ...] = (
    "vethernet", "wsl", "hyper-v", "docker", "vmware", "virtualbox",
    "vbox", "loopback", "teredo", "isatap", "bluetooth", "npcap", "virtual",
)

# Precompiled structs (network byte order)
_U16 = struct.Struct("!H")
_IPV4_HDR = struct.Struct("!BBHHHBBH4s4s")
_IPV6_HDR = struct.Struct("!IHBB16s16s")
_TCP_HDR = struct.Struct("!HHIIBB")
_UDP_HDR = struct.Struct("!HHHH")
_DNS_HDR = struct.Struct("!HHHHHH")
_DNS_RR = struct.Struct("!HHIH")

_inet_ntoa = socket.inet_ntoa
_inet_ntop = socket.inet_ntop
_AF_INET = socket.AF_INET
_AF_INET6 = socket.AF_INET6

_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-_*")


def is_loopback_interface(name: str) -> bool:
    low = name.strip().lower()
    return low == "lo" or "loopback" in low


def is_vpn_interface(name: str) -> bool:
    low = name.strip().lower()
    if low.startswith(("wg", "tun", "tap", "ppp")):
        return True
    return any(tok in low for tok in VPN_TOKENS if len(tok) > 3)


def is_virtual_interface(name: str) -> bool:
    low = name.strip().lower()
    return any(tok in low for tok in VIRTUAL_TOKENS)


@lru_cache(maxsize=8192)
def is_lan_ip(ip: str) -> bool:
    """True for private / link-local / loopback / multicast / broadcast addresses."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return bool(
        addr.is_private
        or addr.is_link_local
        or addr.is_loopback
        or addr.is_multicast
        or addr.is_unspecified
        or ip == "255.255.255.255"
    )


@lru_cache(maxsize=8192)
def is_multicast_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_multicast
    except ValueError:
        return False


def compute_ipv4_broadcast(ip: str, netmask: Optional[str]) -> Optional[str]:
    if not netmask:
        return None
    try:
        net = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
        return str(net.broadcast_address)
    except ValueError:
        return None


def clean_hostname(name: str) -> str:
    """Normalise and sanitise a hostname taken from untrusted packets."""
    name = name.strip().rstrip(".").lower()
    if not name or len(name) > 253:
        return ""
    if any(ch not in _HOST_CHARS for ch in name):
        return ""
    return name


# --------------------------------------------------------------------------------------
# Bounded LRU cache
# --------------------------------------------------------------------------------------


class LRUCache:
    """Small thread-safe LRU cache with a hard size bound."""

    __slots__ = ("_data", "_lock", "maxsize")

    def __init__(self, maxsize: int = 4096) -> None:
        self.maxsize = max(1, int(maxsize))
        self._data: "OrderedDict[Hashable, object]" = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: Hashable, default=None):
        with self._lock:
            try:
                value = self._data[key]
            except KeyError:
                return default
            self._data.move_to_end(key)
            return value

    def put(self, key: Hashable, value) -> None:
        with self._lock:
            self._data[key] = value
            self._data.move_to_end(key)
            while len(self._data) > self.maxsize:
                self._data.popitem(last=False)

    def __contains__(self, key: Hashable) -> bool:
        with self._lock:
            return key in self._data

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()


# --------------------------------------------------------------------------------------
# Packet model + Layer-3/4 dissectors
# --------------------------------------------------------------------------------------


class ParseError(ValueError):
    """Raised for malformed or truncated packets."""


class Packet:
    """A dissected IP packet. Lightweight (slots) because one is created per frame."""

    __slots__ = (
        "ts", "ifname", "direction", "length", "family", "proto",
        "src_ip", "dst_ip", "src_port", "dst_port", "tcp_flags", "seq",
        "icmp_type", "payload_off", "payload_len",
        "local_ip", "remote_ip", "local_port", "remote_port",
    )

    def __init__(self, ts: float, ifname: str, direction: str, length: int) -> None:
        self.ts = ts
        self.ifname = ifname
        self.direction = direction
        self.length = length
        self.family = 0
        self.proto = ""
        self.src_ip = ""
        self.dst_ip = ""
        self.src_port = 0
        self.dst_port = 0
        self.tcp_flags = 0
        self.seq = 0
        self.icmp_type = -1
        self.payload_off = 0
        self.payload_len = 0
        self.local_ip = ""
        self.remote_ip = ""
        self.local_port = 0
        self.remote_port = 0

    def flags_str(self) -> str:
        f = self.tcp_flags
        if not f:
            return ""
        out = []
        if f & TCP_SYN:
            out.append("S")
        if f & TCP_ACK:
            out.append("A")
        if f & TCP_FIN:
            out.append("F")
        if f & TCP_RST:
            out.append("R")
        if f & TCP_PSH:
            out.append("P")
        return "".join(out)


def classify_direction(
    src_ip: str,
    dst_ip: str,
    local_ips: FrozenSet[str],
    broadcast_ips: FrozenSet[str],
) -> Optional[str]:
    """Classify packet direction from bound adapter IPs + broadcast/multicast rules.

    Returns ``IN``, ``OUT``, ``BCAST``, ``MCAST``, or ``None`` for stray promiscuous
    frames not addressed to or sent from this adapter.
    """
    if dst_ip == "255.255.255.255" or dst_ip in broadcast_ips:
        return DIR_BCAST
    if is_multicast_ip(dst_ip):
        return DIR_MCAST
    if src_ip in local_ips:
        return DIR_OUT
    if dst_ip in local_ips:
        return DIR_IN
    return None


def parse_ip_packet(
    raw: bytes,
    ifname: str,
    local_ips: FrozenSet[str],
    broadcast_ips: FrozenSet[str],
    ts: float,
) -> Optional[Packet]:
    """Dissect a raw L3 IP packet from a Windows ``SIO_RCVALL`` socket.

    Returns ``None`` for non-IP or promiscuous other-host packets. Raises
    ``ParseError`` / ``struct.error`` for malformed or truncated headers.
    """
    n = len(raw)
    if n < 1:
        raise ParseError("empty ip packet")
    version = raw[0] >> 4
    pkt = Packet(ts, ifname, "", n)
    if version == 4:
        _parse_ipv4(raw, 0, pkt)
    elif version == 6:
        _parse_ipv6(raw, 0, pkt)
    else:
        return None

    direction = classify_direction(pkt.src_ip, pkt.dst_ip, local_ips, broadcast_ips)
    if direction is None:
        return None
    pkt.direction = direction
    if direction == DIR_OUT:
        pkt.local_ip, pkt.remote_ip = pkt.src_ip, pkt.dst_ip
        pkt.local_port, pkt.remote_port = pkt.src_port, pkt.dst_port
    else:
        pkt.local_ip, pkt.remote_ip = pkt.dst_ip, pkt.src_ip
        pkt.local_port, pkt.remote_port = pkt.dst_port, pkt.src_port
    return pkt


def _parse_ipv4(raw: bytes, off: int, pkt: Packet) -> None:
    n = len(raw)
    if n < off + 20:
        raise ParseError("ipv4 header truncated")
    vihl, _tos, tot_len, _ident, frag, _ttl, proto, _csum, src, dst = _IPV4_HDR.unpack_from(raw, off)
    if vihl >> 4 != 4:
        raise ParseError("ipv4 version mismatch")
    ihl = (vihl & 0x0F) * 4
    if ihl < 20 or n < off + ihl:
        raise ParseError("ipv4 bad IHL")
    pkt.family = 4
    pkt.src_ip = _inet_ntoa(src)
    pkt.dst_ip = _inet_ntoa(dst)
    pkt.proto = IPPROTO_NAMES.get(proto) or f"IP/{proto}"
    # tot_len == 0 happens with LSO/TSO offloaded super-packets: fall back to captured length.
    if tot_len >= ihl:
        end = off + tot_len
        if end > n:
            pkt.length = end
            end = n
    else:
        end = n
    if frag & 0x1FFF:
        return  # non-first fragment: no L4 header
    _parse_l4(raw, off + ihl, end, proto, pkt)


def _parse_ipv6(raw: bytes, off: int, pkt: Packet) -> None:
    n = len(raw)
    if n < off + 40:
        raise ParseError("ipv6 header truncated")
    vtcfl, payload_len, next_hdr, _hlim, src, dst = _IPV6_HDR.unpack_from(raw, off)
    if vtcfl >> 28 != 6:
        raise ParseError("ipv6 version mismatch")
    pkt.family = 6
    pkt.src_ip = _inet_ntop(_AF_INET6, src)
    pkt.dst_ip = _inet_ntop(_AF_INET6, dst)
    if payload_len:
        end = off + 40 + payload_len
        if end > n:
            pkt.length = end
            end = n
    else:
        end = n
    off += 40
    hops = 0
    while next_hdr in IPV6_EXT_HEADERS:
        hops += 1
        if hops > 8 or end < off + 8:
            raise ParseError("ipv6 extension chain invalid")
        if next_hdr == 44:  # fragment header (fixed 8 bytes)
            frag_off = _U16.unpack_from(raw, off + 2)[0] >> 3
            next_hdr = raw[off]
            off += 8
            if frag_off:
                pkt.proto = IPPROTO_NAMES.get(next_hdr) or f"IP/{next_hdr}"
                return
            continue
        if next_hdr == 51:  # AH
            hdr_len = (raw[off + 1] + 2) * 4
        else:
            hdr_len = (raw[off + 1] + 1) * 8
        next_hdr = raw[off]
        off += hdr_len
        if off > end:
            raise ParseError("ipv6 extension header overrun")
    pkt.proto = IPPROTO_NAMES.get(next_hdr) or f"IP/{next_hdr}"
    _parse_l4(raw, off, end, next_hdr, pkt)


def _parse_l4(raw: bytes, off: int, end: int, proto: int, pkt: Packet) -> None:
    if proto == 6:
        if end < off + 20:
            raise ParseError("tcp header truncated")
        sport, dport, seq, _ack, offres, flags = _TCP_HDR.unpack_from(raw, off)
        doff = (offres >> 4) * 4
        if doff < 20 or off + doff > end:
            raise ParseError("tcp bad data offset")
        pkt.src_port = sport
        pkt.dst_port = dport
        pkt.seq = seq
        pkt.tcp_flags = flags & 0x3F
        pkt.payload_off = off + doff
        pkt.payload_len = end - (off + doff)
    elif proto == 17:
        if end < off + 8:
            raise ParseError("udp header truncated")
        sport, dport, ulen, _csum = _UDP_HDR.unpack_from(raw, off)
        pkt.src_port = sport
        pkt.dst_port = dport
        pkt.payload_off = off + 8
        avail = end - (off + 8)
        pkt.payload_len = min(ulen - 8, avail) if ulen >= 8 else avail
    elif proto == 1 or proto == 58:
        if end < off + 2:
            raise ParseError("icmp header truncated")
        pkt.icmp_type = raw[off]


# --------------------------------------------------------------------------------------
# Passive DNS
# --------------------------------------------------------------------------------------

_DNS_MAX_JUMPS = 16
_DNS_MAX_QUESTIONS = 8
_DNS_MAX_ANSWERS = 64


def _dns_read_name(data: bytes, off: int) -> Tuple[str, int]:
    """Read a (possibly compressed) DNS name. Returns (name, offset after the name)."""
    n = len(data)
    labels: List[str] = []
    resume: Optional[int] = None
    jumps = 0
    total = 0
    while True:
        if off >= n:
            raise ParseError("dns name overrun")
        length = data[off]
        if length == 0:
            off += 1
            break
        kind = length & 0xC0
        if kind == 0xC0:
            if off + 1 >= n:
                raise ParseError("dns pointer truncated")
            ptr = ((length & 0x3F) << 8) | data[off + 1]
            if resume is None:
                resume = off + 2
            jumps += 1
            if jumps > _DNS_MAX_JUMPS or ptr >= n:
                raise ParseError("dns compression loop")
            off = ptr
            continue
        if kind:
            raise ParseError("dns reserved label type")
        off += 1
        if off + length > n:
            raise ParseError("dns label overrun")
        total += length + 1
        if total > 255:
            raise ParseError("dns name too long")
        labels.append(data[off:off + length].decode("ascii", "replace"))
        off += length
    return ".".join(labels), (resume if resume is not None else off)


def parse_dns_answers(data: bytes) -> List[Tuple[str, str]]:
    """Extract ``(ip, domain)`` pairs from A / AAAA records of a DNS *response*."""
    if len(data) < 12:
        return []
    _ident, flags, qdcount, ancount, _ns, _ar = _DNS_HDR.unpack_from(data, 0)
    if not flags & 0x8000:  # QR bit must be 1 (response)
        return []
    if flags & 0x000F:  # RCODE != NOERROR
        return []
    off = 12
    qname = ""
    for _ in range(min(qdcount, _DNS_MAX_QUESTIONS)):
        name, off = _dns_read_name(data, off)
        if not qname:
            qname = name
        off += 4
        if off > len(data):
            raise ParseError("dns question truncated")
    results: List[Tuple[str, str]] = []
    n = len(data)
    for _ in range(min(ancount, _DNS_MAX_ANSWERS)):
        owner, off = _dns_read_name(data, off)
        if off + 10 > n:
            break
        rtype, _rclass, _ttl, rdlen = _DNS_RR.unpack_from(data, off)
        off += 10
        if off + rdlen > n:
            break
        if rtype == 1 and rdlen == 4:
            ip = _inet_ntoa(data[off:off + 4])
        elif rtype == 28 and rdlen == 16:
            ip = _inet_ntop(_AF_INET6, data[off:off + 16])
        else:
            ip = ""
        if ip:
            domain = clean_hostname(qname or owner)
            if domain:
                results.append((ip, domain))
        off += rdlen
    return results


# --------------------------------------------------------------------------------------
# Passive TLS SNI
# --------------------------------------------------------------------------------------


def parse_tls_sni(p: bytes) -> Optional[str]:
    """Return the server_name from a (possibly partial) TLS ClientHello, if present."""
    n = len(p)
    if n < 43 or p[0] != 0x16 or p[5] != 0x01:
        return None
    off = 9 + 2 + 32
    if off >= n:
        return None
    off += 1 + p[off]  # session_id
    if off + 2 > n:
        return None
    off += 2 + _U16.unpack_from(p, off)[0]  # cipher_suites
    if off + 1 > n:
        return None
    off += 1 + p[off]  # compression_methods
    if off + 2 > n:
        return None
    ext_total = _U16.unpack_from(p, off)[0]
    off += 2
    end = min(off + ext_total, n)
    while off + 4 <= end:
        etype = _U16.unpack_from(p, off)[0]
        elen = _U16.unpack_from(p, off + 2)[0]
        off += 4
        if etype == 0x0000:
            ext_end = min(off + elen, n)
            o = off + 2  # skip server_name_list length
            while o + 3 <= ext_end:
                ntype = p[o]
                nlen = _U16.unpack_from(p, o + 1)[0]
                o += 3
                if o + nlen > ext_end:
                    return None
                if ntype == 0:
                    name = clean_hostname(p[o:o + nlen].decode("ascii", "replace"))
                    return name or None
                o += nlen
            return None
        off += elen
    return None


class TLSClientHelloAssembler:
    """Reassembles ClientHellos spanning multiple TCP segments (e.g., PQ key shares)."""

    MAX_PENDING = 256
    MAX_BYTES = 16384
    TTL = 5.0

    def __init__(self) -> None:
        self._pending: "OrderedDict[tuple, list]" = OrderedDict()
        self._last_purge = 0.0

    def feed(self, key: tuple, seq: int, payload: bytes, now: float) -> Optional[str]:
        state = self._pending.get(key)
        if state is None:
            if len(payload) < 6 or payload[0] != 0x16 or payload[5] != 0x01:
                return None
            need = 5 + _U16.unpack_from(payload, 3)[0]
            sni = parse_tls_sni(payload)
            if sni or len(payload) >= need or need > self.MAX_BYTES:
                return sni
            self._pending[key] = [bytearray(payload), (seq + len(payload)) & 0xFFFFFFFF, need, now]
            while len(self._pending) > self.MAX_PENDING:
                self._pending.popitem(last=False)
            return None
        buf, next_seq, need, _started = state
        if seq != next_seq:
            if ((seq - next_seq) & 0xFFFFFFFF) < 0x80000000:
                del self._pending[key]
            return None
        buf += payload
        state[1] = (seq + len(payload)) & 0xFFFFFFFF
        if len(buf) >= need or len(buf) >= self.MAX_BYTES:
            del self._pending[key]
            return parse_tls_sni(bytes(buf))
        return None

    def purge(self, now: float) -> None:
        if now - self._last_purge < 1.0:
            return
        self._last_purge = now
        stale = [k for k, st in self._pending.items() if now - st[3] > self.TTL]
        for k in stale:
            del self._pending[k]


# --------------------------------------------------------------------------------------
# Hostname resolution (passive caches + optional background reverse DNS)
# --------------------------------------------------------------------------------------


class ReverseDNSWorker(threading.Thread):
    """Background PTR resolver with strict per-lookup deadline and semaphore bound."""

    def __init__(self, cache: LRUCache, timeout: float = 2.0, max_inflight: int = 8, queue_size: int = 1024) -> None:
        super().__init__(name="nw-rdns", daemon=True)
        self._cache = cache
        self._timeout = timeout
        self._queue: "queue.Queue[str]" = queue.Queue(maxsize=queue_size)
        self._pending: Set[str] = set()
        self._inflight: Dict[str, float] = {}
        self._slots = threading.BoundedSemaphore(max_inflight)
        self._lock = threading.Lock()
        self._stop_event = threading.Event()

    def request(self, ip: str) -> None:
        if not ip or ip in self._cache:
            return
        with self._lock:
            if ip in self._pending:
                return
            try:
                self._queue.put_nowait(ip)
            except queue.Full:
                return
            self._pending.add(ip)

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        while not self._stop_event.is_set():
            self._sweep()
            try:
                ip = self._queue.get(timeout=0.25)
            except queue.Empty:
                continue
            if ip in self._cache:
                with self._lock:
                    self._pending.discard(ip)
                continue
            while not self._slots.acquire(timeout=0.25):
                self._sweep()
                if self._stop_event.is_set():
                    return
            with self._lock:
                self._inflight[ip] = time.monotonic() + self._timeout
            threading.Thread(target=self._lookup, args=(ip,), name="nw-rdns-lookup", daemon=True).start()

    def _lookup(self, ip: str) -> None:
        name = ""
        try:
            name = clean_hostname(socket.gethostbyaddr(ip)[0])
        except (OSError, UnicodeError, ValueError):
            name = ""
        finally:
            self._slots.release()
        with self._lock:
            self._inflight.pop(ip, None)
            self._pending.discard(ip)
        if name or ip not in self._cache:
            self._cache.put(ip, name)

    def _sweep(self) -> None:
        now = time.monotonic()
        with self._lock:
            expired = [ip for ip, deadline in self._inflight.items() if deadline < now]
            for ip in expired:
                self._inflight.pop(ip, None)
                self._pending.discard(ip)
        for ip in expired:
            self._cache.put(ip, "")


class HostnameResolver:
    """ip -> domain using passive TLS SNI, passive DNS and (optionally) reverse DNS."""

    def __init__(self, enable_rdns: bool = True, cache_size: int = 4096, rdns_timeout: float = 2.0) -> None:
        self.sni = LRUCache(cache_size)
        self.dns = LRUCache(cache_size)
        self.rdns = LRUCache(cache_size)
        self.dns_records_seen = 0
        self.sni_seen = 0
        self._worker: Optional[ReverseDNSWorker] = ReverseDNSWorker(self.rdns, rdns_timeout) if enable_rdns else None

    def start(self) -> None:
        if self._worker is not None:
            self._worker.start()

    def stop(self) -> None:
        if self._worker is not None:
            self._worker.stop()

    def join(self, timeout: float = 1.0) -> None:
        if self._worker is not None and self._worker.is_alive():
            self._worker.join(timeout)

    def add_dns(self, ip: str, domain: str) -> None:
        self.dns.put(ip, domain)
        self.dns_records_seen += 1

    def add_sni(self, ip: str, domain: str) -> None:
        self.sni.put(ip, domain)
        self.sni_seen += 1

    def lookup(self, ip: str) -> str:
        return self.sni.get(ip) or self.dns.get(ip) or self.rdns.get(ip) or ""

    def lookup_with_source(self, ip: str) -> Tuple[str, str]:
        name = self.sni.get(ip)
        if name:
            return name, "TLS-SNI"
        name = self.dns.get(ip)
        if name:
            return name, "DNS"
        name = self.rdns.get(ip)
        if name:
            return name, "rDNS"
        return "", ""

    def request_reverse(self, ip: str) -> None:
        if self._worker is None or not ip:
            return
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return
        if addr.is_multicast or addr.is_unspecified or addr.is_link_local or ip == "255.255.255.255":
            return
        self._worker.request(ip)


# --------------------------------------------------------------------------------------
# Ground-truth bandwidth polling (psutil)
# --------------------------------------------------------------------------------------


@dataclass
class BandwidthSample:
    ts: float
    rates: Dict[str, Tuple[float, float]]
    totals: Dict[str, Tuple[int, int]]
    all_rate: Tuple[float, float]
    all_total: Tuple[int, int]
    up_nics: List[str]
    primary_nics: List[str]
    self_cpu: float
    self_rss: int


class BandwidthPoller(threading.Thread):
    """Polls ``psutil.net_io_counters(pernic=True)`` once per second on Windows.

    The "ALL" aggregate sums physical primary adapters only so VPN tunnels (WireGuard /
    Wintun / OpenVPN) and Hyper-V/WSL vEthernet switches do not double-count uplink
    traffic; every adapter is still tracked individually and selectable with ``I``.
    """

    def __init__(
        self,
        on_sample: Callable[[BandwidthSample], None],
        include_loopback: bool = False,
        interfaces: Optional[Iterable[str]] = None,
        interval: float = 1.0,
    ) -> None:
        super().__init__(name="nw-bandwidth", daemon=True)
        self._on_sample = on_sample
        self._include_loopback = include_loopback
        self._interfaces = {n.lower() for n in interfaces} if interfaces else None
        self._interval = interval
        self._stop_event = threading.Event()
        self._totals: Dict[str, List[int]] = {}
        self._retired = [0, 0]
        self._retired_primary = [0, 0]

    def stop(self) -> None:
        self._stop_event.set()

    def _included(self, nic: str) -> bool:
        if self._interfaces is not None:
            return nic.lower() in self._interfaces
        if is_loopback_interface(nic):
            return self._include_loopback
        return True

    def run(self) -> None:
        me = psutil.Process()
        try:
            me.cpu_percent(None)
        except psutil.Error:
            pass
        try:
            prev = psutil.net_io_counters(pernic=True)
        except (OSError, RuntimeError) as exc:
            log.error("net_io_counters failed: %s", exc)
            prev = {}
        prev_t = time.monotonic()
        next_tick = prev_t + self._interval
        while not self._stop_event.wait(max(0.0, next_tick - time.monotonic())):
            next_tick += self._interval
            now_m = time.monotonic()
            if next_tick < now_m:
                next_tick = now_m + self._interval
            try:
                cur = psutil.net_io_counters(pernic=True)
                if_stats = psutil.net_if_stats()
            except (OSError, RuntimeError) as exc:
                log.warning("bandwidth poll failed: %s", exc)
                continue
            dt = max(1e-3, now_m - prev_t)
            prev_t = now_m
            rates: Dict[str, Tuple[float, float]] = {}
            up: List[str] = []
            for nic, c in cur.items():
                if not self._included(nic):
                    continue
                st = if_stats.get(nic)
                if st is not None and st.isup:
                    up.append(nic)
                p = prev.get(nic)
                tot = self._totals.setdefault(nic, [0, 0])
                if p is None:
                    rates[nic] = (0.0, 0.0)
                    continue
                d_rx = c.bytes_recv - p.bytes_recv
                d_tx = c.bytes_sent - p.bytes_sent
                if d_rx < 0 or d_tx < 0:
                    d_rx = max(0, c.bytes_recv) if d_rx < 0 else d_rx
                    d_tx = max(0, c.bytes_sent) if d_tx < 0 else d_tx
                tot[0] += d_rx
                tot[1] += d_tx
                rates[nic] = (d_rx / dt, d_tx / dt)
            for gone in [nic for nic in self._totals if nic not in cur]:
                rx, tx = self._totals.pop(gone)
                self._retired[0] += rx
                self._retired[1] += tx
                if not (is_vpn_interface(gone) or is_virtual_interface(gone)):
                    self._retired_primary[0] += rx
                    self._retired_primary[1] += tx
            prev = cur

            nics = list(rates)
            primary = [
                nic for nic in nics
                if not (is_vpn_interface(nic) or is_virtual_interface(nic) or is_loopback_interface(nic))
            ]
            if self._interfaces is not None or not primary:
                primary = nics
                base_rx, base_tx = self._retired
            else:
                base_rx, base_tx = self._retired_primary
            all_rx = sum(rates[nic][0] for nic in primary)
            all_tx = sum(rates[nic][1] for nic in primary)
            tot_rx = base_rx + sum(self._totals[nic][0] for nic in primary)
            tot_tx = base_tx + sum(self._totals[nic][1] for nic in primary)
            try:
                cpu = me.cpu_percent(None)
                rss = me.memory_info().rss
            except psutil.Error:
                cpu, rss = 0.0, 0
            sample = BandwidthSample(
                ts=time.time(),
                rates=rates,
                totals={nic: (t[0], t[1]) for nic, t in self._totals.items()},
                all_rate=(all_rx, all_tx),
                all_total=(tot_rx, tot_tx),
                up_nics=sorted(up),
                primary_nics=sorted(primary),
                self_cpu=cpu,
                self_rss=rss,
            )
            try:
                self._on_sample(sample)
            except Exception:
                log.exception("bandwidth sample handler failed")


# --------------------------------------------------------------------------------------
# Windows Winsock2 SIO_RCVALL raw socket sniffer
# --------------------------------------------------------------------------------------


@dataclass
class CaptureStats:
    packets: int = 0
    bytes: int = 0
    parse_errors: int = 0
    kernel_drops: int = 0
    ignored: int = 0
    internal_errors: int = 0
    dns_answers: int = 0
    sni_names: int = 0
    rcvbuf: int = 0
    sockets_open: int = 0
    error: str = ""
    extra: Dict[str, int] = field(default_factory=dict)


@dataclass
class _AdapterSocket:
    sock: socket.socket
    ifname: str
    family: int
    bound_ip: str
    local_ips: FrozenSet[str]
    broadcast_ips: FrozenSet[str]


def _set_rcvbuf(sock: socket.socket, target: int) -> int:
    for size in (target, 2 * 1024 * 1024, 1024 * 1024, 512 * 1024):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)
            return sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        except OSError:
            continue
    return 0


def open_winsock_raw(family: int, local_ip: str, rcvbuf: int = 4 * 1024 * 1024) -> Tuple[socket.socket, int]:
    """Open a Windows ``SIO_RCVALL`` raw socket bound to ``local_ip``."""
    protos = (socket.IPPROTO_IP,) if family == _AF_INET else (socket.IPPROTO_IP, socket.IPPROTO_IPV6)
    last_exc: Optional[OSError] = None
    for proto in protos:
        sock = socket.socket(family, socket.SOCK_RAW, proto)
        try:
            actual_buf = _set_rcvbuf(sock, rcvbuf)
            if family == _AF_INET:
                sock.bind((local_ip, 0))
                try:
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                except OSError:
                    pass
            else:
                sock.bind((local_ip, 0, 0, 0))
            sock.ioctl(SIO_RCVALL, RCVALL_ON)
            sock.setblocking(False)
            return sock, actual_buf
        except OSError as exc:
            last_exc = exc
            try:
                sock.close()
            except OSError:
                pass
    assert last_exc is not None
    raise last_exc


def close_winsock_raw(sock: socket.socket) -> None:
    """Turn off ``SIO_RCVALL`` cleanly before closing so the NIC leaves promiscuous mode."""
    try:
        sock.ioctl(SIO_RCVALL, RCVALL_OFF)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def discover_capture_targets(
    interfaces: Optional[Iterable[str]] = None,
    include_loopback: bool = False,
) -> List[Tuple[str, int, str, FrozenSet[str], FrozenSet[str]]]:
    """Return ``(ifname, family, bind_ip, iface_local_ips, iface_broadcast_ips)`` for
    every active UP adapter suitable for ``SIO_RCVALL`` capture."""
    wanted = {n.lower() for n in interfaces} if interfaces else None
    addrs_map = psutil.net_if_addrs()
    stats_map = psutil.net_if_stats()
    targets: List[Tuple[str, int, str, FrozenSet[str], FrozenSet[str]]] = []

    for ifname, addrs in addrs_map.items():
        if wanted is not None and ifname.lower() not in wanted:
            continue
        if wanted is None and is_loopback_interface(ifname) and not include_loopback:
            continue
        st = stats_map.get(ifname)
        if st is not None and not st.isup:
            continue

        v4_ips: List[Tuple[str, Optional[str]]] = []
        v6_ips: List[str] = []
        all_local: Set[str] = set()
        all_bcast: Set[str] = {"255.255.255.255"}

        for addr in addrs:
            if addr.family == _AF_INET:
                ip = addr.address
                try:
                    obj = ipaddress.IPv4Address(ip)
                except ValueError:
                    continue
                if obj.is_unspecified:
                    continue
                if obj.is_loopback and not include_loopback and wanted is None:
                    continue
                # Skip APIPA (169.254.x.x) disconnected Windows adapters unless explicitly requested
                if obj.is_link_local and wanted is None:
                    continue
                all_local.add(ip)
                bcast = compute_ipv4_broadcast(ip, addr.netmask)
                if bcast:
                    all_bcast.add(bcast)
                v4_ips.append((ip, addr.netmask))
            elif addr.family == _AF_INET6:
                raw_ip = addr.address.split("%", 1)[0]
                try:
                    obj6 = ipaddress.IPv6Address(raw_ip)
                except ValueError:
                    continue
                if obj6.is_unspecified:
                    continue
                if obj6.is_loopback and not include_loopback and wanted is None:
                    continue
                all_local.add(str(obj6))
                if not obj6.is_link_local:
                    v6_ips.append(str(obj6))

        frozen_local = frozenset(all_local)
        frozen_bcast = frozenset(all_bcast)
        for ip, _mask in v4_ips:
            targets.append((ifname, _AF_INET, ip, frozen_local, frozen_bcast))
        for ip6 in v6_ips:
            targets.append((ifname, _AF_INET6, ip6, frozen_local, frozen_bcast))

    return targets


class PacketSniffer(threading.Thread):
    """Multi-adapter Windows Winsock2 ``SIO_RCVALL`` sniffer thread.

    Runs no blocking DNS, network or disk I/O. Exits within ~0.25 s after ``stop()``
    and turns off ``SIO_RCVALL`` on every socket cleanly before closing.
    """

    RESCAN_INTERVAL = 5.0
    MAX_BURST_PER_SOCK = 256

    def __init__(
        self,
        on_packet: Callable[[Packet], None],
        on_stats: Callable[[CaptureStats], None],
        resolver: HostnameResolver,
        interfaces: Optional[Iterable[str]] = None,
        include_loopback: bool = False,
        rcvbuf: int = 4 * 1024 * 1024,
        timeout: float = 0.25,
        socket_opener: Callable[[int, str, int], Tuple[socket.socket, int]] = open_winsock_raw,
        socket_closer: Callable[[socket.socket], None] = close_winsock_raw,
    ) -> None:
        super().__init__(name="nw-capture", daemon=True)
        self._on_packet = on_packet
        self._on_stats = on_stats
        self._resolver = resolver
        self._interfaces = list(interfaces) if interfaces else None
        self._include_loopback = include_loopback or bool(
            self._interfaces and any(is_loopback_interface(n) for n in self._interfaces)
        )
        self._rcvbuf = rcvbuf
        self._timeout = timeout
        self._open_sock = socket_opener
        self._close_sock = socket_closer
        self._stop_event = threading.Event()
        self._adapters: Dict[Tuple[str, int, str], _AdapterSocket] = {}
        self._tls = TLSClientHelloAssembler()
        self.stats = CaptureStats()
        self._last_error_log = 0.0

    # -- lifecycle -------------------------------------------------------------------
    def open(self) -> None:
        """Open raw sockets for all active adapters up front.

        Raises ``PermissionError`` immediately if Administrator privileges are missing.
        """
        targets = discover_capture_targets(self._interfaces, self._include_loopback)
        if not targets:
            log.warning("No active network adapters found at startup; will retry automatically.")
            return
        opened = 0
        perm_err: Optional[OSError] = None
        for ifname, family, ip, local_ips, bcast_ips in targets:
            key = (ifname, family, ip)
            try:
                sock, actual_buf = self._open_sock(family, ip, self._rcvbuf)
            except PermissionError as exc:
                perm_err = exc
                continue
            except OSError as exc:
                if exc.errno in (errno.EPERM, errno.EACCES) or getattr(exc, "winerror", 0) == 10013:
                    perm_err = exc
                elif family == _AF_INET6:
                    log.debug("IPv6 SIO_RCVALL skipped on %s (%s): %s", ifname, ip, exc)
                else:
                    log.warning("SIO_RCVALL failed on %s (%s): %s", ifname, ip, exc)
                continue
            self._adapters[key] = _AdapterSocket(sock, ifname, family, ip, local_ips, bcast_ips)
            self.stats.rcvbuf = max(self.stats.rcvbuf, actual_buf)
            opened += 1

        self.stats.sockets_open = len(self._adapters)
        if opened == 0 and perm_err is not None:
            raise PermissionError(str(perm_err)) from perm_err

    def stop(self) -> None:
        self._stop_event.set()

    # -- helpers ---------------------------------------------------------------------
    def _rescan_adapters(self) -> None:
        try:
            targets = discover_capture_targets(self._interfaces, self._include_loopback)
        except (OSError, RuntimeError) as exc:
            log.warning("adapter rescan failed: %s", exc)
            return

        wanted_keys = {(ifname, fam, ip) for ifname, fam, ip, _l, _b in targets}
        for stale_key in [k for k in self._adapters if k not in wanted_keys]:
            entry = self._adapters.pop(stale_key)
            self._close_sock(entry.sock)
            log.info("Detached capture socket on %s (%s)", entry.ifname, entry.bound_ip)

        for ifname, family, ip, local_ips, bcast_ips in targets:
            key = (ifname, family, ip)
            if key in self._adapters:
                self._adapters[key].local_ips = local_ips
                self._adapters[key].broadcast_ips = bcast_ips
                continue
            try:
                sock, actual_buf = self._open_sock(family, ip, self._rcvbuf)
            except OSError as exc:
                if family == _AF_INET:
                    log.debug("Could not attach %s (%s): %s", ifname, ip, exc)
                continue
            self._adapters[key] = _AdapterSocket(sock, ifname, family, ip, local_ips, bcast_ips)
            self.stats.rcvbuf = max(self.stats.rcvbuf, actual_buf)
            log.info("Attached capture socket on %s (%s)", ifname, ip)

        self.stats.sockets_open = len(self._adapters)

    def _close_all(self) -> None:
        for entry in list(self._adapters.values()):
            self._close_sock(entry.sock)
        self._adapters.clear()
        self.stats.sockets_open = 0

    def _publish(self) -> None:
        self.stats.sockets_open = len(self._adapters)
        self.stats.dns_answers = self._resolver.dns_records_seen
        self.stats.sni_names = self._resolver.sni_seen
        try:
            self._on_stats(self.stats)
        except Exception:
            log.exception("capture stats handler failed")

    def _passive_intel(self, raw: bytes, pkt: Packet) -> None:
        if pkt.proto == "UDP":
            if (pkt.src_port == 53 or pkt.src_port == 5353) and pkt.payload_len > 12:
                start = pkt.payload_off
                for ip, domain in parse_dns_answers(raw[start:start + pkt.payload_len]):
                    self._resolver.add_dns(ip, domain)
        elif pkt.proto == "TCP" and pkt.direction == DIR_OUT and pkt.dst_port == 443 and pkt.payload_len > 0:
            start = pkt.payload_off
            key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)
            sni = self._tls.feed(key, pkt.seq, raw[start:start + pkt.payload_len], pkt.ts)
            if sni:
                self._resolver.add_sni(pkt.dst_ip, sni)

    def _drain_socket(self, key: Tuple[str, int, str], entry: _AdapterSocket, clock) -> bool:
        """Read up to MAX_BURST_PER_SOCK packets from one ready socket.
        Returns False if the socket is dead and should be detached."""
        recvfrom = entry.sock.recvfrom
        stats = self.stats
        on_packet = self._on_packet
        for _ in range(self.MAX_BURST_PER_SOCK):
            if self._stop_event.is_set():
                return True
            try:
                raw, _addr = recvfrom(65535)
            except BlockingIOError:
                return True
            except InterruptedError:
                continue
            except OSError as exc:
                err = getattr(exc, "winerror", None) or exc.errno
                if err in _WOULD_BLOCK_ERRNOS:
                    return True
                if err == WSAEMSGSIZE:
                    stats.kernel_drops += 1
                    continue
                if err in _DEAD_SOCK_ERRNOS:
                    log.info("Capture socket closed/reset on %s (%s): %s", entry.ifname, entry.bound_ip, exc)
                    return False
                stats.internal_errors += 1
                return True

            if not raw:
                return True
            ts = clock()
            try:
                pkt = parse_ip_packet(raw, entry.ifname, entry.local_ips, entry.broadcast_ips, ts)
            except (ParseError, struct.error, IndexError, ValueError):
                stats.parse_errors += 1
                continue
            if pkt is None:
                stats.ignored += 1
                continue

            stats.packets += 1
            stats.bytes += pkt.length
            try:
                self._passive_intel(raw, pkt)
            except (ParseError, struct.error, IndexError, ValueError, UnicodeError):
                stats.parse_errors += 1
            try:
                on_packet(pkt)
            except Exception:
                stats.internal_errors += 1
                now = time.monotonic()
                if now - self._last_error_log > 10.0:
                    self._last_error_log = now
                    log.exception("packet sink failed")
        return True

    # -- main loop -------------------------------------------------------------------
    def run(self) -> None:
        if not self._adapters:
            try:
                self.open()
            except OSError as exc:
                self.stats.error = f"cannot open Windows SIO_RCVALL raw socket: {exc}"
                log.error(self.stats.error)
                self._publish()
                return

        clock = time.time
        now_m = time.monotonic()
        next_publish = now_m + 1.0
        next_rescan = now_m + self.RESCAN_INTERVAL

        try:
            while not self._stop_event.is_set():
                if not self._adapters:
                    # Windows select() rejects empty lists with WSAEINVAL (10022).
                    self._stop_event.wait(self._timeout)
                else:
                    sock_map = {entry.sock: (key, entry) for key, entry in self._adapters.items()}
                    try:
                        ready, _, _ = select.select(list(sock_map), [], [], self._timeout)
                    except (OSError, ValueError):
                        if self._stop_event.is_set():
                            break
                        self._rescan_adapters()
                        ready = []

                    dead_keys: List[Tuple[str, int, str]] = []
                    for sock in ready:
                        pair = sock_map.get(sock)
                        if pair is None:
                            continue
                        key, entry = pair
                        if not self._drain_socket(key, entry, clock):
                            dead_keys.append(key)
                    for key in dead_keys:
                        entry = self._adapters.pop(key, None)
                        if entry is not None:
                            self._close_sock(entry.sock)

                now_m = time.monotonic()
                if now_m >= next_publish:
                    next_publish = now_m + 1.0
                    self._tls.purge(clock())
                    self._publish()
                if now_m >= next_rescan:
                    next_rescan = now_m + self.RESCAN_INTERVAL
                    self._rescan_adapters()
        finally:
            self._publish()
            self._close_all()
