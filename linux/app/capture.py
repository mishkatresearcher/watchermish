"""Raw AF_PACKET packet capture, protocol dissection and passive intel.

This module contains:

* ``parse_frame``           - L2 (Ethernet / 802.1Q / raw-IP VPN) -> L3 (IPv4/IPv6/ARP)
                              -> L4 (TCP/UDP/ICMP/ICMPv6) dissection via ``struct``.
* ``parse_dns_answers``     - passive DNS response parser (A / AAAA, compression aware).
* ``parse_tls_sni``         - passive TLS ClientHello SNI extractor.
* ``HostnameResolver``      - bounded LRU caches for DNS / SNI / reverse-DNS names plus a
                              background reverse-DNS worker with strict timeouts.
* ``BandwidthPoller``       - ground-truth per-NIC byte rates via psutil, once per second.
* ``PacketSniffer``         - the capture thread itself.

No third-party packet library is used: only the standard library and psutil.
"""

from __future__ import annotations

import errno
import ipaddress
import logging
import queue
import socket
import struct
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Callable, Dict, Hashable, Iterable, List, Optional, Set, Tuple

import psutil

log = logging.getLogger("netwatcher.capture")

# --------------------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------------------

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_STATISTICS = 6
SO_RCVBUFFORCE = 33  # Linux: bypass net.core.rmem_max when CAP_NET_ADMIN is held

# Linux sll_pkttype values
PACKET_HOST = 0
PACKET_BROADCAST = 1
PACKET_MULTICAST = 2
PACKET_OTHERHOST = 3
PACKET_OUTGOING = 4

DIR_IN = "IN"
DIR_OUT = "OUT"
DIR_BCAST = "BCAST"
DIR_MCAST = "MCAST"

_DIRECTION_BY_PKTTYPE: Dict[int, str] = {
    PACKET_HOST: DIR_IN,
    PACKET_OUTGOING: DIR_OUT,
    PACKET_BROADCAST: DIR_BCAST,
    PACKET_MULTICAST: DIR_MCAST,
}

# ARPHRD_* hardware types
ARPHRD_ETHER = 1
ARPHRD_LOOPBACK = 772  # "lo" carries a (zeroed) Ethernet header
ARPHRD_NONE = 65534  # WireGuard wg*, OpenVPN tun*
ETHER_HATYPES = frozenset({ARPHRD_ETHER, ARPHRD_LOOPBACK})
# Interfaces that deliver bare IP packets without an L2 header.
RAW_IP_HATYPES = frozenset({ARPHRD_NONE, 512, 519, 768, 776})  # NONE, PPP, RAWIP, TUNNEL, SIT

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_IPV6 = 0x86DD
VLAN_ETHERTYPES = frozenset({0x8100, 0x88A8, 0x9100})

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

VPN_PREFIXES: Tuple[str, ...] = ("wg", "tun", "tap", "tailscale", "nordlynx", "proton", "mullvad", "ppp")
VIRTUAL_PREFIXES: Tuple[str, ...] = (
    "veth", "docker", "br-", "virbr", "vnet", "cni", "flannel", "cali", "lxc", "lxd", "podman", "vmnet", "vboxnet",
)

# Precompiled structs (network byte order)
_U16 = struct.Struct("!H")
_IPV4_HDR = struct.Struct("!BBHHHBBH4s4s")
_IPV6_HDR = struct.Struct("!IHBB16s16s")
_TCP_HDR = struct.Struct("!HHIIBB")
_UDP_HDR = struct.Struct("!HHHH")
_ARP_HDR = struct.Struct("!HHBBH6s4s6s4s")
_DNS_HDR = struct.Struct("!HHHHHH")
_DNS_RR = struct.Struct("!HHIH")
_PKT_STATS = struct.Struct("II")

_inet_ntoa = socket.inet_ntoa
_inet_ntop = socket.inet_ntop
_AF_INET6 = socket.AF_INET6

_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-_*")


def is_vpn_interface(name: str) -> bool:
    return name.startswith(VPN_PREFIXES)


def is_virtual_interface(name: str) -> bool:
    return name.startswith(VIRTUAL_PREFIXES)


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
# Packet model + dissectors
# --------------------------------------------------------------------------------------


class ParseError(ValueError):
    """Raised for malformed or truncated frames."""


class Packet:
    """A dissected packet. Lightweight (slots) because one is created per frame."""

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


def parse_frame(raw: bytes, ifname: str, pkttype: int, hatype: int, ts: float) -> Optional[Packet]:
    """Dissect a frame from an AF_PACKET socket.

    Returns ``None`` for frames we deliberately ignore (unsupported link types, non-IP
    ethertypes, promiscuous OTHERHOST frames). Raises ``ParseError`` / ``struct.error``
    for malformed data - the caller counts those as parse errors.
    """
    direction = _DIRECTION_BY_PKTTYPE.get(pkttype)
    if direction is None:
        return None
    n = len(raw)

    if hatype in ETHER_HATYPES:
        if n < 14:
            raise ParseError("ethernet header truncated")
        ethertype = _U16.unpack_from(raw, 12)[0]
        off = 14
        tags = 0
        while ethertype in VLAN_ETHERTYPES:
            if tags >= 2 or n < off + 4:
                raise ParseError("bad 802.1Q tag")
            ethertype = _U16.unpack_from(raw, off + 2)[0]
            off += 4
            tags += 1
    elif hatype in RAW_IP_HATYPES:
        if n < 1:
            raise ParseError("empty raw-ip frame")
        version = raw[0] >> 4
        if version == 4:
            ethertype = ETHERTYPE_IPV4
        elif version == 6:
            ethertype = ETHERTYPE_IPV6
        else:
            return None
        off = 0
    else:
        return None

    pkt = Packet(ts, ifname, direction, n)
    if ethertype == ETHERTYPE_IPV4:
        _parse_ipv4(raw, off, pkt)
    elif ethertype == ETHERTYPE_IPV6:
        _parse_ipv6(raw, off, pkt)
    elif ethertype == ETHERTYPE_ARP:
        _parse_arp(raw, off, pkt)
    else:
        return None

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
    # tot_len == 0 happens with TSO/BIG-TCP super-packets: fall back to captured length.
    if tot_len >= ihl:
        end = off + tot_len
        if end > n:
            # Frame was clipped by the 65535-byte read: account the real wire size.
            pkt.length = end
            end = n
    else:
        end = n
    if frag & 0x1FFF:
        return  # non-first fragment: no L4 header present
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
        end = n  # jumbogram / GSO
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
        if next_hdr == 51:  # AH: length in 4-octet units, minus 2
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


def _parse_arp(raw: bytes, off: int, pkt: Packet) -> None:
    if len(raw) < off + 8:
        raise ParseError("arp header truncated")
    pkt.proto = "ARP"
    if len(raw) < off + 28:
        return  # non-IPv4 ARP variant; counted as ARP without addresses
    _htype, ptype, hlen, plen, _oper, _sha, spa, _tha, tpa = _ARP_HDR.unpack_from(raw, off)
    if ptype == ETHERTYPE_IPV4 and hlen == 6 and plen == 4:
        pkt.family = 4
        pkt.src_ip = _inet_ntoa(spa)
        pkt.dst_ip = _inet_ntoa(tpa)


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
    """Extract ``(ip, domain)`` pairs from A / AAAA records of a DNS *response*.

    The domain reported is the original question name (what the application asked
    for) rather than the final CNAME target, which is far more human-meaningful.
    """
    if len(data) < 12:
        return []
    _ident, flags, qdcount, ancount, _ns, _ar = _DNS_HDR.unpack_from(data, 0)
    if not flags & 0x8000:  # QR bit: must be a response
        return []
    if flags & 0x000F:  # RCODE != NOERROR
        return []
    off = 12
    qname = ""
    for _ in range(min(qdcount, _DNS_MAX_QUESTIONS)):
        name, off = _dns_read_name(data, off)
        if not qname:
            qname = name
        off += 4  # QTYPE + QCLASS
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
    off = 9 + 2 + 32  # record hdr(5) + handshake hdr(4) + client_version(2) + random(32)
    if off >= n:
        return None
    off += 1 + p[off]  # session id
    if off + 2 > n:
        return None
    off += 2 + _U16.unpack_from(p, off)[0]  # cipher suites
    if off + 1 > n:
        return None
    off += 1 + p[off]  # compression methods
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
    """Reassembles ClientHellos that span several TCP segments (e.g. post-quantum
    key shares push them past one MSS). Strictly bounded in entries, bytes and age."""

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
                del self._pending[key]  # gap (lost segment): give up on this hello
            return None  # otherwise a retransmission of data we already hold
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
    """Background PTR resolver. Never called from capture/UI threads: they only enqueue.

    ``socket.gethostbyaddr`` cannot be cancelled, so each lookup runs in a short-lived
    daemon thread bounded by a semaphore; a watchdog applies a strict deadline and
    negative-caches the IP if the lookup overruns.
    """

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
            self._cache.put(ip, "")  # negative cache; a late answer may still overwrite it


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
    rates: Dict[str, Tuple[float, float]]  # nic -> (rx B/s, tx B/s)
    totals: Dict[str, Tuple[int, int]]  # nic -> session (rx, tx) bytes
    all_rate: Tuple[float, float]
    all_total: Tuple[int, int]
    up_nics: List[str]
    primary_nics: List[str]
    self_cpu: float
    self_rss: int


class BandwidthPoller(threading.Thread):
    """Polls ``psutil.net_io_counters(pernic=True)`` once per second.

    The "ALL" aggregate sums the *primary* uplinks only (physical NICs); VPN tunnels
    and container bridges carry traffic that is also counted on the uplink, so adding
    them would double count. Every NIC is still reported individually.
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
        self._interfaces = set(interfaces) if interfaces else None
        self._interval = interval
        self._stop_event = threading.Event()
        self._totals: Dict[str, List[int]] = {}
        self._retired = [0, 0]  # totals of NICs that disappeared (keeps dict bounded)
        self._retired_primary = [0, 0]

    def stop(self) -> None:
        self._stop_event.set()

    def _included(self, nic: str) -> bool:
        if self._interfaces is not None:
            return nic in self._interfaces
        if nic == "lo":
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
            if next_tick < now_m:  # we were suspended; resync without bursting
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
                if d_rx < 0 or d_tx < 0:  # NIC was recreated -> counters restarted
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

            nics = [nic for nic in rates]
            primary = [nic for nic in nics if not (is_vpn_interface(nic) or is_virtual_interface(nic) or nic == "lo")]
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
            except Exception:  # pragma: no cover - defensive: never kill the poller
                log.exception("bandwidth sample handler failed")


# --------------------------------------------------------------------------------------
# Raw packet sniffer thread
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
    error: str = ""
    extra: Dict[str, int] = field(default_factory=dict)


def open_packet_socket(bind_interface: Optional[str] = None, rcvbuf: int = 4 * 1024 * 1024,
                       timeout: float = 0.5) -> socket.socket:
    """Open the raw AF_PACKET socket (raises PermissionError without CAP_NET_RAW)."""
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
    try:
        try:
            sock.setsockopt(socket.SOL_SOCKET, SO_RCVBUFFORCE, rcvbuf)
        except OSError:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        sock.settimeout(timeout)
        if bind_interface:
            sock.bind((bind_interface, ETH_P_ALL))
    except Exception:
        sock.close()
        raise
    return sock


class PacketSniffer(threading.Thread):
    """Capture thread: recvfrom() -> parse -> passive intel -> aggregator sink.

    The thread does no blocking DNS, network or disk I/O. It exits within the socket
    timeout (0.5 s) after ``stop()``.
    """

    def __init__(
        self,
        on_packet: Callable[[Packet], None],
        on_stats: Callable[[CaptureStats], None],
        resolver: HostnameResolver,
        interfaces: Optional[Iterable[str]] = None,
        include_loopback: bool = False,
        rcvbuf: int = 4 * 1024 * 1024,
        timeout: float = 0.5,
    ) -> None:
        super().__init__(name="nw-capture", daemon=True)
        self._on_packet = on_packet
        self._on_stats = on_stats
        self._resolver = resolver
        self._interfaces = frozenset(interfaces) if interfaces else None
        self._include_loopback = include_loopback or bool(self._interfaces and "lo" in self._interfaces)
        self._rcvbuf = rcvbuf
        self._timeout = timeout
        self._stop_event = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._tls = TLSClientHelloAssembler()
        self.stats = CaptureStats()
        self._last_error_log = 0.0

    # -- lifecycle -------------------------------------------------------------------
    def open(self) -> None:
        bind = next(iter(self._interfaces)) if self._interfaces and len(self._interfaces) == 1 else None
        self._sock = open_packet_socket(bind, self._rcvbuf, self._timeout)
        try:
            self.stats.rcvbuf = self._sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        except OSError:
            self.stats.rcvbuf = 0

    def stop(self) -> None:
        self._stop_event.set()

    # -- helpers ---------------------------------------------------------------------
    def _read_kernel_stats(self) -> None:
        if self._sock is None:
            return
        try:
            raw = self._sock.getsockopt(SOL_PACKET, PACKET_STATISTICS, _PKT_STATS.size)
            _packets, drops = _PKT_STATS.unpack(raw)
            self.stats.kernel_drops += drops  # counters reset on every read
        except OSError:
            pass

    def _publish(self) -> None:
        self._read_kernel_stats()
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

    # -- main loop -------------------------------------------------------------------
    def run(self) -> None:
        if self._sock is None:
            try:
                self.open()
            except OSError as exc:
                self.stats.error = f"cannot open AF_PACKET socket: {exc}"
                log.error(self.stats.error)
                self._publish()
                return
        sock = self._sock
        assert sock is not None
        recvfrom = sock.recvfrom
        stats = self.stats
        include_lo = self._include_loopback
        wanted = self._interfaces
        on_packet = self._on_packet
        clock = time.time
        next_publish = time.monotonic() + 1.0
        try:
            while not self._stop_event.is_set():
                try:
                    raw, addr = recvfrom(65535)
                except socket.timeout:
                    raw = None
                except InterruptedError:
                    continue
                except OSError as exc:
                    if self._stop_event.is_set():
                        break
                    if exc.errno in (errno.ENETDOWN, errno.ENXIO, errno.ENODEV):
                        time.sleep(0.5)  # bound interface went away; wait for it
                    else:
                        stats.internal_errors += 1
                        time.sleep(0.05)
                    raw = None

                if raw is not None:
                    ifname, _proto, pkttype, hatype = addr[0], addr[1], addr[2], addr[3]
                    if (ifname == "lo" and not include_lo) or (wanted is not None and ifname not in wanted):
                        pass
                    else:
                        ts = clock()
                        try:
                            pkt = parse_frame(raw, ifname, pkttype, hatype, ts)
                        except (ParseError, struct.error, IndexError, ValueError):
                            stats.parse_errors += 1
                            pkt = None
                        else:
                            if pkt is None:
                                stats.ignored += 1
                        if pkt is not None:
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

                now_m = time.monotonic()
                if now_m >= next_publish:
                    next_publish = now_m + 1.0
                    self._tls.purge(clock())
                    self._publish()
        finally:
            self._publish()
            try:
                sock.close()
            except OSError:
                pass
            self._sock = None
