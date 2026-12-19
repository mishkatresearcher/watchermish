"""Thread-safe traffic aggregation.

Holds every piece of shared live state behind one ``threading.Lock``:

* live packet feed ring buffer (deque, maxlen 1000)
* 60 s throughput history per interface and for the ALL aggregate
* active flows keyed by ``(remote_ip, remote_port, proto, process_name)`` (capped)
* per-host and per-process aggregates (capped, LRU-style eviction)
* spike / anomaly detection and self telemetry

The lock is held only for in-memory dictionary/deque work - never for I/O. Storage
pulls deltas via :meth:`Aggregator.collect_deltas` from its own thread.
"""

from __future__ import annotations

import heapq
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Dict, Iterable, List, NamedTuple, Optional, Set, Tuple

from .capture import (
    DIR_BCAST,
    DIR_IN,
    DIR_MCAST,
    DIR_OUT,
    TCP_ACK,
    TCP_SYN,
    BandwidthSample,
    CaptureStats,
    HostnameResolver,
    Packet,
    is_lan_ip,
    is_vpn_interface,
)
from .process_map import KERNEL, UNKNOWN, ProcessMapper

LAN_DIRECTIONS = frozenset({DIR_BCAST, DIR_MCAST})

SPIKE_FACTOR = 2.5
SPIKE_FLOOR_BPS = 1024 * 1024  # 1 MB/s
SPIKE_WINDOW = 10  # seconds of rolling average
SPIKE_HOLD = 3.0  # seconds the spike indicator stays lit

# Ports considered "normal" for outbound connections. Anything else that we
# *initiate* towards a public address is flagged as unusual.
COMMON_PORTS = frozenset({
    20, 21, 22, 25, 53, 67, 68, 80, 110, 123, 143, 194, 443, 465, 587, 853, 993, 995,
    1194, 1900, 3478, 3479, 5222, 5223, 5228, 5349, 5353, 8080, 8443, 9418, 19302,
    51820,
})

MAX_SET_ITEMS = 64


class FeedEntry(NamedTuple):
    seq: int
    ts: float
    direction: str
    process: str
    host: str
    ip: str
    port: int
    proto: str
    size: int
    iface: str
    spike: bool
    unusual: bool
    lan: bool
    flags: str


class Alert(NamedTuple):
    seq: int
    ts: float
    kind: str  # "spike" | "unusual"
    message: str


class Flow:
    __slots__ = (
        "key", "remote_ip", "remote_port", "proto", "process", "pid", "cmdline", "interface",
        "hostname", "bytes_in", "bytes_out", "packets_in", "packets_out", "first_seen", "last_seen",
        "local_ports", "lan", "unusual", "host_checked", "f_bin", "f_bout", "f_pin", "f_pout",
    )

    def __init__(self, key: tuple, remote_ip: str, remote_port: int, proto: str, process: str,
                 pid: int, cmdline: str, interface: str, now: float) -> None:
        self.key = key
        self.remote_ip = remote_ip
        self.remote_port = remote_port
        self.proto = proto
        self.process = process
        self.pid = pid
        self.cmdline = cmdline
        self.interface = interface
        self.hostname = ""
        self.bytes_in = 0
        self.bytes_out = 0
        self.packets_in = 0
        self.packets_out = 0
        self.first_seen = now
        self.last_seen = now
        self.local_ports: Set[int] = set()
        self.lan = False
        self.unusual = False
        self.host_checked = 0.0
        self.f_bin = 0
        self.f_bout = 0
        self.f_pin = 0
        self.f_pout = 0

    def take_delta(self, ts: float) -> Optional[dict]:
        d_bin = self.bytes_in - self.f_bin
        d_bout = self.bytes_out - self.f_bout
        d_pin = self.packets_in - self.f_pin
        d_pout = self.packets_out - self.f_pout
        if not (d_bin or d_bout or d_pin or d_pout):
            return None
        self.f_bin, self.f_bout = self.bytes_in, self.bytes_out
        self.f_pin, self.f_pout = self.packets_in, self.packets_out
        return {
            "timestamp": ts,
            "interface": self.interface,
            "remote_ip": self.remote_ip,
            "hostname": self.hostname,
            "remote_port": self.remote_port,
            "proto": self.proto,
            "process_name": self.process,
            "pid": self.pid,
            "bytes_in": d_bin,
            "bytes_out": d_bout,
            "packets_in": d_pin,
            "packets_out": d_pout,
        }

    def as_dict(self) -> dict:
        return {
            "remote_ip": self.remote_ip,
            "hostname": self.hostname,
            "remote_port": self.remote_port,
            "proto": self.proto,
            "process_name": self.process,
            "pid": self.pid,
            "cmdline": self.cmdline,
            "interface": self.interface,
            "bytes_in": self.bytes_in,
            "bytes_out": self.bytes_out,
            "packets_in": self.packets_in,
            "packets_out": self.packets_out,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "local_ports": sorted(self.local_ports),
            "lan": self.lan,
            "unusual": self.unusual,
        }


@dataclass
class HostStat:
    ip: str
    first_seen: float
    last_seen: float
    hostname: str = ""
    lan: bool = False
    unusual: bool = False
    bytes_in: int = 0
    bytes_out: int = 0
    packets_in: int = 0
    packets_out: int = 0
    ports: Set[Tuple[str, int]] = field(default_factory=set)
    local_ports: Set[int] = field(default_factory=set)
    procs: Set[str] = field(default_factory=set)
    pids: Set[int] = field(default_factory=set)
    ifaces: Set[str] = field(default_factory=set)


@dataclass
class ProcStat:
    name: str
    first_seen: float
    last_seen: float
    pid: int = 0
    cmdline: str = ""
    bytes_in: int = 0
    bytes_out: int = 0
    packets_in: int = 0
    packets_out: int = 0
    active_flow_count: int = 0
    pids: Set[int] = field(default_factory=set)
    ports: Set[Tuple[str, int]] = field(default_factory=set)
    hosts: Set[str] = field(default_factory=set)
    ifaces: Set[str] = field(default_factory=set)


class TextFilter:
    """Live filter: space separated AND-terms matched against IP, hostname, process,
    port, protocol, interface; ``in``/``out``/``bcast``/``mcast``/``lan`` match direction."""

    DIRECTION_TERMS = {"in": DIR_IN, "out": DIR_OUT, "bcast": DIR_BCAST, "mcast": DIR_MCAST}

    def __init__(self, text: str) -> None:
        self.text = text.strip()
        self.dirs: Set[str] = set()
        self.want_lan = False
        self.terms: List[str] = []
        for raw in self.text.lower().split():
            if raw in self.DIRECTION_TERMS:
                self.dirs.add(self.DIRECTION_TERMS[raw])
            elif raw == "lan":
                self.want_lan = True
            else:
                self.terms.append(raw)

    def __bool__(self) -> bool:
        return bool(self.text)

    def _terms_match(self, haystack: str, ports: Iterable[int]) -> bool:
        if not self.terms:
            return True
        port_strs = None
        for term in self.terms:
            if term in haystack:
                continue
            if term.isdigit():
                if port_strs is None:
                    port_strs = {str(p) for p in ports}
                if term in port_strs:
                    continue
            return False
        return True

    def match_feed(self, e: FeedEntry) -> bool:
        if self.dirs and e.direction not in self.dirs:
            return False
        if self.want_lan and not e.lan:
            return False
        if not self.terms:
            return True
        hay = f"{e.ip} {e.host} {e.process} {e.port} {e.proto} {e.iface}".lower()
        return self._terms_match(hay, (e.port,))

    def match_row(self, haystack: str, ports: Iterable[int], bytes_in: int, bytes_out: int, lan: bool) -> bool:
        if self.dirs:
            ok = (DIR_IN in self.dirs and bytes_in > 0) or (DIR_OUT in self.dirs and bytes_out > 0) or \
                 (bool(self.dirs & LAN_DIRECTIONS) and lan)
            if not ok:
                return False
        if self.want_lan and not lan:
            return False
        return self._terms_match(haystack.lower(), ports)


def _bounded_add(target: set, item, limit: int = MAX_SET_ITEMS) -> None:
    if item not in target and len(target) < limit:
        target.add(item)


class Aggregator:
    def __init__(
        self,
        resolver: HostnameResolver,
        mapper: ProcessMapper,
        flow_cap: int = 5000,
        host_cap: int = 5000,
        proc_cap: int = 2000,
        feed_size: int = 1000,
        history: int = 60,
        stale_after: float = 600.0,
        retired_cap: int = 50000,
    ) -> None:
        self._resolver = resolver
        self._mapper = mapper
        self._lock = threading.Lock()
        self._flow_cap = flow_cap
        self._host_cap = host_cap
        self._proc_cap = proc_cap
        self._history_len = history
        self._stale_after = stale_after

        self.session_started = time.time()
        self._seq = 0
        self._feed: Deque[FeedEntry] = deque(maxlen=feed_size)
        self._hist_down: Deque[float] = deque(maxlen=history)
        self._hist_up: Deque[float] = deque(maxlen=history)
        self._nic_hist: Dict[str, Tuple[Deque[float], Deque[float]]] = {}
        self._flows: Dict[tuple, Flow] = {}
        self._hosts: Dict[str, HostStat] = {}
        self._procs: Dict[str, ProcStat] = {}
        self._retired: Deque[dict] = deque(maxlen=retired_cap)
        self._retired_dropped = 0

        self._dir_bytes: Dict[str, int] = {DIR_IN: 0, DIR_OUT: 0, DIR_BCAST: 0, DIR_MCAST: 0}
        self._dir_packets: Dict[str, int] = {DIR_IN: 0, DIR_OUT: 0, DIR_BCAST: 0, DIR_MCAST: 0}
        self._wan_in = 0
        self._wan_out = 0
        self._lan_bytes = 0
        self._iface_seen: Dict[str, float] = {}

        # bandwidth ground truth
        self._sample: Optional[BandwidthSample] = None
        self._baseline_all = (0, 0)
        self._baseline_nic: Dict[str, Tuple[int, int]] = {}
        self._session_total_all = (0, 0)

        # spike detection
        self._win_down: Deque[float] = deque(maxlen=SPIKE_WINDOW)
        self._win_up: Deque[float] = deque(maxlen=SPIKE_WINDOW)
        self._spike_until = 0.0
        self._spike_active = False
        self._spike_info: Dict[str, float | str] = {}
        self._spike_count = 0
        self._alert_seq = 0
        self._alerts: Deque[Alert] = deque(maxlen=100)
        self._unusual_count = 0

        # telemetry
        self._capture = CaptureStats()
        self._self_cpu = 0.0
        self._self_rss = 0
        self._storage_status: Dict[str, object] = {"rows": 0, "last_flush": 0.0, "error": "", "exports": 0}
        self._evicted_flows = 0

    # ------------------------------------------------------------------------------
    # Hot path: called from the capture thread for every packet
    # ------------------------------------------------------------------------------
    def ingest(self, pkt: Packet) -> None:
        proto = pkt.proto
        if proto == "TCP" or proto == "UDP":
            proc = self._mapper.lookup(proto, pkt.local_port)
        else:
            proc = KERNEL
        direction = pkt.direction
        size = pkt.length
        now = pkt.ts
        remote_ip = pkt.remote_ip or "?"
        remote_port = pkt.remote_port
        pname = proc.name
        key = (remote_ip, remote_port, proto, pname)
        is_out = direction == DIR_OUT

        with self._lock:
            flow = self._flows.get(key)
            if flow is None:
                flow = self._new_flow_locked(key, pkt, proc, remote_ip, now)
            elif not flow.hostname and now - flow.host_checked > 2.0:
                flow.host_checked = now
                flow.hostname = self._resolver.lookup(remote_ip)
            if is_out:
                flow.bytes_out += size
                flow.packets_out += 1
            else:
                flow.bytes_in += size
                flow.packets_in += 1
            flow.last_seen = now
            if pkt.local_port:
                _bounded_add(flow.local_ports, pkt.local_port, 32)

            host = self._hosts.get(remote_ip)
            if host is None:
                host = self._new_host_locked(remote_ip, flow, now)
            if is_out:
                host.bytes_out += size
                host.packets_out += 1
            else:
                host.bytes_in += size
                host.packets_in += 1
            host.last_seen = now
            if flow.hostname and host.hostname != flow.hostname:
                host.hostname = flow.hostname
            if remote_port:
                _bounded_add(host.ports, (proto, remote_port))
            if pkt.local_port:
                _bounded_add(host.local_ports, pkt.local_port)
            _bounded_add(host.procs, pname, 16)
            if proc.pid:
                _bounded_add(host.pids, proc.pid, 16)
            _bounded_add(host.ifaces, pkt.ifname, 8)

            ps = self._procs.get(pname)
            if ps is None:
                ps = self._new_proc_locked(pname, now)
            if is_out:
                ps.bytes_out += size
                ps.packets_out += 1
            else:
                ps.bytes_in += size
                ps.packets_in += 1
            ps.last_seen = now
            if proc.pid:
                ps.pid = proc.pid
                ps.cmdline = proc.cmdline or ps.cmdline
                _bounded_add(ps.pids, proc.pid, 16)
            if remote_port:
                _bounded_add(ps.ports, (proto, remote_port))
            _bounded_add(ps.hosts, remote_ip)
            _bounded_add(ps.ifaces, pkt.ifname, 8)

            self._dir_bytes[direction] += size
            self._dir_packets[direction] += 1
            if flow.lan:
                self._lan_bytes += size
            elif is_out:
                self._wan_out += size
            else:
                self._wan_in += size
            self._iface_seen[pkt.ifname] = now

            if self._spike_active and now > self._spike_until:
                self._spike_active = False
            self._seq += 1
            self._feed.append(FeedEntry(
                self._seq, now, direction, pname, flow.hostname or remote_ip, remote_ip, remote_port, proto,
                size, pkt.ifname, self._spike_active, flow.unusual, flow.lan, pkt.flags_str(),
            ))
            if len(self._flows) > self._flow_cap:
                self._evict_flows_locked(now)

    def _new_flow_locked(self, key: tuple, pkt: Packet, proc, remote_ip: str, now: float) -> Flow:
        proto = pkt.proto
        flow = Flow(key, remote_ip, pkt.remote_port, proto, proc.name, proc.pid, proc.cmdline, pkt.ifname, now)
        flow.lan = pkt.direction in LAN_DIRECTIONS or is_lan_ip(remote_ip)
        flow.hostname = self._resolver.lookup(remote_ip)
        flow.host_checked = now
        if not flow.hostname and remote_ip != "?":
            self._resolver.request_reverse(remote_ip)

        # Merge a provisional "unknown" flow for the same connection (packets that
        # arrived before the process map had seen the new socket).
        if proc is not UNKNOWN and proc is not KERNEL and pkt.local_port:
            ukey = (remote_ip, pkt.remote_port, proto, UNKNOWN.name)
            provisional = self._flows.get(ukey)
            if provisional is not None and pkt.local_port in provisional.local_ports:
                self._merge_provisional_locked(provisional, flow)

        if (pkt.direction == DIR_OUT and not flow.lan and (proto == "TCP" or proto == "UDP")
                and pkt.remote_port not in COMMON_PORTS):
            flags = pkt.tcp_flags
            initiated = (proto == "TCP" and flags & TCP_SYN and not flags & TCP_ACK) or \
                        (proto == "UDP" and pkt.local_port >= 32768)
            if initiated:
                flow.unusual = True
                self._unusual_count += 1
                self._add_alert_locked(
                    now, "unusual",
                    f"Unusual outbound port {proto}/{pkt.remote_port} -> {flow.hostname or remote_ip} ({proc.name})",
                )
        self._flows[key] = flow
        ps = self._procs.get(proc.name)
        if ps is None:
            ps = self._new_proc_locked(proc.name, now)
        ps.active_flow_count += 1
        return flow

    def _merge_provisional_locked(self, provisional: Flow, flow: Flow) -> None:
        flow.bytes_in += provisional.bytes_in
        flow.bytes_out += provisional.bytes_out
        flow.packets_in += provisional.packets_in
        flow.packets_out += provisional.packets_out
        flow.f_bin, flow.f_bout = provisional.f_bin, provisional.f_bout
        flow.f_pin, flow.f_pout = provisional.f_pin, provisional.f_pout
        flow.first_seen = min(flow.first_seen, provisional.first_seen)
        flow.local_ports |= provisional.local_ports
        flow.hostname = flow.hostname or provisional.hostname
        del self._flows[provisional.key]
        unk = self._procs.get(UNKNOWN.name)
        if unk is not None:
            unk.active_flow_count = max(0, unk.active_flow_count - 1)
            unk.bytes_in = max(0, unk.bytes_in - provisional.bytes_in)
            unk.bytes_out = max(0, unk.bytes_out - provisional.bytes_out)
            unk.packets_in = max(0, unk.packets_in - provisional.packets_in)
            unk.packets_out = max(0, unk.packets_out - provisional.packets_out)
        ps = self._procs.get(flow.process)
        if ps is None:
            ps = self._new_proc_locked(flow.process, flow.first_seen)
        ps.bytes_in += provisional.bytes_in
        ps.bytes_out += provisional.bytes_out
        ps.packets_in += provisional.packets_in
        ps.packets_out += provisional.packets_out
        host = self._hosts.get(flow.remote_ip)
        if host is not None:
            host.procs.discard(UNKNOWN.name)

    def _new_host_locked(self, ip: str, flow: Flow, now: float) -> HostStat:
        if len(self._hosts) >= self._host_cap:
            victims = heapq.nsmallest(max(1, self._host_cap // 10), self._hosts.values(), key=lambda h: h.last_seen)
            for victim in victims:
                del self._hosts[victim.ip]
        host = HostStat(ip=ip, first_seen=now, last_seen=now, hostname=flow.hostname, lan=flow.lan)
        self._hosts[ip] = host
        if flow.unusual:
            host.unusual = True
        return host

    def _new_proc_locked(self, name: str, now: float) -> ProcStat:
        if len(self._procs) >= self._proc_cap:
            victims = heapq.nsmallest(
                max(1, self._proc_cap // 10),
                (p for p in self._procs.values() if p.active_flow_count == 0),
                key=lambda p: p.last_seen,
            )
            for victim in victims:
                del self._procs[victim.name]
        ps = ProcStat(name=name, first_seen=now, last_seen=now)
        self._procs[name] = ps
        return ps

    def _retire_flow_locked(self, flow: Flow, ts: float) -> None:
        row = flow.take_delta(ts)
        if row is not None:
            if len(self._retired) == self._retired.maxlen:
                self._retired_dropped += 1
            self._retired.append(row)
        self._flows.pop(flow.key, None)
        ps = self._procs.get(flow.process)
        if ps is not None:
            ps.active_flow_count = max(0, ps.active_flow_count - 1)
        self._evicted_flows += 1

    def _evict_flows_locked(self, now: float) -> None:
        target = int(self._flow_cap * 0.9)
        excess = len(self._flows) - target
        if excess <= 0:
            return
        for flow in heapq.nsmallest(excess, self._flows.values(), key=lambda f: f.last_seen):
            self._retire_flow_locked(flow, now)

    def _add_alert_locked(self, ts: float, kind: str, message: str) -> None:
        self._alert_seq += 1
        self._alerts.append(Alert(self._alert_seq, ts, kind, message))

    # ------------------------------------------------------------------------------
    # Inputs from other background threads
    # ------------------------------------------------------------------------------
    def update_bandwidth(self, sample: BandwidthSample) -> None:
        rx, tx = sample.all_rate
        with self._lock:
            self._sample = sample
            self._session_total_all = sample.all_total
            self._hist_down.append(rx)
            self._hist_up.append(tx)
            for nic, (nrx, ntx) in sample.rates.items():
                hist = self._nic_hist.get(nic)
                if hist is None:
                    hist = (deque(maxlen=self._history_len), deque(maxlen=self._history_len))
                    self._nic_hist[nic] = hist
                hist[0].append(nrx)
                hist[1].append(ntx)
            for gone in [nic for nic in self._nic_hist if nic not in sample.rates]:
                del self._nic_hist[gone]
                self._baseline_nic.pop(gone, None)
            for nic in [n for n, seen in self._iface_seen.items()
                        if n not in sample.rates and sample.ts - seen > 300]:
                del self._iface_seen[nic]

            triggered = []
            for label, cur, window in (("DOWN", rx, self._win_down), ("UP", tx, self._win_up)):
                if len(window) >= 3:
                    avg = sum(window) / len(window)
                    if cur > SPIKE_FLOOR_BPS and cur > SPIKE_FACTOR * avg:
                        triggered.append((label, cur, avg))
                window.append(cur)
            if triggered:
                label, cur, avg = max(triggered, key=lambda t: t[1])
                if not self._spike_active:
                    self._spike_count += 1
                    self._add_alert_locked(
                        sample.ts, "spike",
                        f"Bandwidth spike {label}: {cur / 1048576:.2f} MB/s (10s avg {avg / 1048576:.2f} MB/s)",
                    )
                self._spike_active = True
                self._spike_until = sample.ts + SPIKE_HOLD
                self._spike_info = {"direction": label, "rate": cur, "avg": avg, "ts": sample.ts}
            elif self._spike_active and sample.ts > self._spike_until:
                self._spike_active = False
            self._self_cpu = sample.self_cpu
            self._self_rss = sample.self_rss

    def set_capture_stats(self, stats: CaptureStats) -> None:
        snapshot = CaptureStats(
            packets=stats.packets, bytes=stats.bytes, parse_errors=stats.parse_errors,
            kernel_drops=stats.kernel_drops, ignored=stats.ignored, internal_errors=stats.internal_errors,
            dns_answers=stats.dns_answers, sni_names=stats.sni_names, rcvbuf=stats.rcvbuf, error=stats.error,
        )
        with self._lock:
            self._capture = snapshot

    def set_storage_status(self, **fields) -> None:
        with self._lock:
            self._storage_status.update(fields)

    # ------------------------------------------------------------------------------
    # Readers (UI / storage / export)
    # ------------------------------------------------------------------------------
    def interfaces(self) -> List[str]:
        with self._lock:
            names = set(self._iface_seen)
            if self._sample is not None:
                names.update(n for n in self._sample.rates if n in self._sample.up_nics or n in self._iface_seen)
        return sorted(names)

    def hud(self, iface: Optional[str] = None) -> dict:
        with self._lock:
            sample = self._sample
            if iface and sample is not None and iface in sample.rates:
                rate_down, rate_up = sample.rates[iface]
                tot = sample.totals.get(iface, (0, 0))
                base = self._baseline_nic.get(iface, (0, 0))
                hist = self._nic_hist.get(iface)
                hist_down = list(hist[0]) if hist else []
                hist_up = list(hist[1]) if hist else []
            elif iface:
                rate_down = rate_up = 0.0
                tot, base = (0, 0), (0, 0)
                hist_down, hist_up = [], []
            else:
                rate_down, rate_up = sample.all_rate if sample else (0.0, 0.0)
                tot = self._session_total_all
                base = self._baseline_all
                hist_down, hist_up = list(self._hist_down), list(self._hist_up)
            cap = self._capture
            ifaces = set(self._iface_seen)
            if sample is not None:
                ifaces.update(n for n in sample.rates if n in sample.up_nics)
            state = {
                "iface": iface or "ALL",
                "interfaces": sorted(ifaces),
                "primary": list(sample.primary_nics) if sample else [],
                "vpn": sorted(n for n in ifaces if is_vpn_interface(n)),
                "rate_down": rate_down,
                "rate_up": rate_up,
                "total_down": max(0, tot[0] - base[0]),
                "total_up": max(0, tot[1] - base[1]),
                "hist_down": hist_down,
                "hist_up": hist_up,
                "flows": len(self._flows),
                "hosts": len(self._hosts),
                "procs": len(self._procs),
                "spike": self._spike_active,
                "spike_info": dict(self._spike_info),
                "spike_count": self._spike_count,
                "unusual_count": self._unusual_count,
                "alert_seq": self._alert_seq,
                "feed_seq": self._seq,
                "wan_in": self._wan_in,
                "wan_out": self._wan_out,
                "lan_bytes": self._lan_bytes,
                "bcast_packets": self._dir_packets[DIR_BCAST],
                "mcast_packets": self._dir_packets[DIR_MCAST],
                "packets": sum(self._dir_packets.values()),
                "capture_packets": cap.packets,
                "parse_errors": cap.parse_errors,
                "kernel_drops": cap.kernel_drops,
                "internal_errors": cap.internal_errors,
                "capture_error": cap.error,
                "dns_answers": self._resolver.dns_records_seen,
                "sni_names": self._resolver.sni_seen,
                "rcvbuf": cap.rcvbuf,
                "cpu": self._self_cpu,
                "rss": self._self_rss,
                "evicted_flows": self._evicted_flows,
                "storage": dict(self._storage_status),
                "session_started": self.session_started,
            }
        return state

    def feed_since(self, last_seq: int) -> Tuple[int, List[FeedEntry], int]:
        """Return (current_seq, new entries oldest->newest, entries lost to ring overflow)."""
        with self._lock:
            cur = self._seq
            if last_seq >= cur:
                return cur, [], 0
            missing = cur - last_seq
            take = min(missing, len(self._feed))
            if take == len(self._feed):
                entries = list(self._feed)
            else:
                entries = list(self._feed)[-take:]
        return cur, entries, missing - take

    def alerts_since(self, last_seq: int) -> List[Alert]:
        with self._lock:
            return [a for a in self._alerts if a.seq > last_seq]

    def top_talkers(self, mode: str, iface: Optional[str], flt: Optional[TextFilter], limit: int = 100) -> List[dict]:
        rows: List[tuple] = []
        with self._lock:
            if mode == "processes":
                for p in self._procs.values():
                    if iface and iface not in p.ifaces:
                        continue
                    rows.append((
                        p.name, p.name, p.pid, p.bytes_in, p.bytes_out, p.packets_in + p.packets_out,
                        tuple(p.ports), tuple(p.hosts)[:8], p.cmdline[:200], p.active_flow_count, False,
                    ))
            else:
                for h in self._hosts.values():
                    if iface and iface not in h.ifaces:
                        continue
                    rows.append((
                        h.ip, h.hostname, h.ip, h.bytes_in, h.bytes_out, h.packets_in + h.packets_out,
                        tuple(h.ports), tuple(h.procs), "", 0, h.lan, h.unusual,
                    ))
        out: List[dict] = []
        for r in rows:
            if mode == "processes":
                key, name, pid, b_in, b_out, pkts, ports, hosts, cmd, nflows, _lan = r
                if flt:
                    hay = f"{name} {pid} {cmd} {' '.join(hosts)} {' '.join(p[0] for p in ports)}"
                    if not flt.match_row(hay, (p[1] for p in ports), b_in, b_out, False):
                        continue
                out.append({
                    "key": f"P:{key}", "label": f"{name} [{pid}]" if pid else name, "ports": ports,
                    "bytes_in": b_in, "bytes_out": b_out, "total": b_in + b_out, "packets": pkts,
                    "lan": False, "unusual": False, "flows": nflows,
                })
            else:
                key, hostname, ip, b_in, b_out, pkts, ports, procs, _cmd, _n, lan, unusual = r
                if flt:
                    hay = f"{ip} {hostname} {' '.join(procs)} {' '.join(p[0] for p in ports)}"
                    if not flt.match_row(hay, (p[1] for p in ports), b_in, b_out, lan):
                        continue
                label = hostname or ip
                proc_hint = next((p for p in procs if p not in ("unknown", "kernel")), procs[0] if procs else "")
                out.append({
                    "key": f"H:{key}", "label": label, "ip": ip, "proc": proc_hint, "ports": ports,
                    "bytes_in": b_in, "bytes_out": b_out, "total": b_in + b_out, "packets": pkts,
                    "lan": lan, "unusual": unusual,
                })
        out.sort(key=lambda d: d["total"], reverse=True)
        return out[:limit]

    def inspect(self, row_key: str) -> Optional[dict]:
        kind, _, key = row_key.partition(":")
        with self._lock:
            if kind == "H":
                h = self._hosts.get(key)
                if h is None:
                    return None
                flows = [f for f in self._flows.values() if f.remote_ip == key]
                flows.sort(key=lambda f: f.bytes_in + f.bytes_out, reverse=True)
                data = {
                    "kind": "host", "ip": h.ip, "hostname": h.hostname, "lan": h.lan, "unusual": h.unusual,
                    "bytes_in": h.bytes_in, "bytes_out": h.bytes_out,
                    "packets_in": h.packets_in, "packets_out": h.packets_out,
                    "first_seen": h.first_seen, "last_seen": h.last_seen,
                    "ports": sorted(h.ports, key=lambda p: (p[1], p[0])), "local_ports": sorted(h.local_ports),
                    "procs": sorted(h.procs), "pids": sorted(h.pids), "ifaces": sorted(h.ifaces),
                    "cmdlines": sorted({f.cmdline for f in flows if f.cmdline})[:6],
                    "flows": [f.as_dict() for f in flows[:20]],
                }
            elif kind == "P":
                p = self._procs.get(key)
                if p is None:
                    return None
                flows = [f for f in self._flows.values() if f.process == key]
                flows.sort(key=lambda f: f.bytes_in + f.bytes_out, reverse=True)
                data = {
                    "kind": "process", "name": p.name, "pid": p.pid, "pids": sorted(p.pids), "cmdline": p.cmdline,
                    "bytes_in": p.bytes_in, "bytes_out": p.bytes_out,
                    "packets_in": p.packets_in, "packets_out": p.packets_out,
                    "first_seen": p.first_seen, "last_seen": p.last_seen,
                    "active_flow_count": p.active_flow_count,
                    "ports": sorted(p.ports, key=lambda x: (x[1], x[0])), "hosts": sorted(p.hosts),
                    "ifaces": sorted(p.ifaces),
                    "flows": [f.as_dict() for f in flows[:20]],
                }
            else:
                return None
        if data["kind"] == "host":
            name, source = self._resolver.lookup_with_source(data["ip"])
            data["hostname"] = data["hostname"] or name
            data["hostname_source"] = source
        return data

    def collect_deltas(self) -> List[dict]:
        """Called by the storage thread every flush interval: returns unflushed per-flow
        deltas and evicts stale flows (their final delta is included)."""
        now = time.time()
        with self._lock:
            rows = list(self._retired)
            self._retired.clear()
            stale: List[Flow] = []
            for flow in self._flows.values():
                row = flow.take_delta(now)
                if row is not None:
                    rows.append(row)
                if now - flow.last_seen > self._stale_after:
                    stale.append(flow)
            for flow in stale:
                # Final delta was taken above, so retiring appends nothing new.
                self._retire_flow_locked(flow, now)
        return rows

    def session_totals(self) -> Tuple[int, int, List[str]]:
        with self._lock:
            rx, tx = self._session_total_all
            names = set(self._iface_seen)
            if self._sample is not None:
                names.update(self._sample.primary_nics)
        return rx, tx, sorted(names)

    def export_snapshot(self) -> dict:
        now = time.time()
        with self._lock:
            sample = self._sample
            flows = [f.as_dict() for f in self._flows.values()]
            hosts = [{
                "ip": h.ip, "hostname": h.hostname, "lan": h.lan, "unusual": h.unusual,
                "bytes_in": h.bytes_in, "bytes_out": h.bytes_out,
                "packets_in": h.packets_in, "packets_out": h.packets_out,
                "first_seen": h.first_seen, "last_seen": h.last_seen,
                "ports": [f"{p}/{n}" for p, n in sorted(h.ports, key=lambda x: (x[1], x[0]))],
                "processes": sorted(h.procs), "interfaces": sorted(h.ifaces),
            } for h in self._hosts.values()]
            procs = [{
                "name": p.name, "pid": p.pid, "pids": sorted(p.pids), "cmdline": p.cmdline,
                "bytes_in": p.bytes_in, "bytes_out": p.bytes_out,
                "packets_in": p.packets_in, "packets_out": p.packets_out,
                "active_flow_count": p.active_flow_count,
                "first_seen": p.first_seen, "last_seen": p.last_seen,
            } for p in self._procs.values()]
            alerts = [a._asdict() for a in self._alerts]
            cap = self._capture
            meta = {
                "generated_at": now,
                "session_started": self.session_started,
                "session_total_down": self._session_total_all[0],
                "session_total_up": self._session_total_all[1],
                "rate_down": sample.all_rate[0] if sample else 0.0,
                "rate_up": sample.all_rate[1] if sample else 0.0,
                "interfaces": {nic: {"rate_down": r[0], "rate_up": r[1],
                                     "total_down": sample.totals.get(nic, (0, 0))[0],
                                     "total_up": sample.totals.get(nic, (0, 0))[1]}
                               for nic, r in sample.rates.items()} if sample else {},
                "captured": {"wan_in": self._wan_in, "wan_out": self._wan_out, "lan_bytes": self._lan_bytes,
                             "by_direction_bytes": dict(self._dir_bytes),
                             "by_direction_packets": dict(self._dir_packets)},
                "telemetry": {"packets": cap.packets, "parse_errors": cap.parse_errors,
                              "kernel_drops": cap.kernel_drops, "internal_errors": cap.internal_errors,
                              "self_cpu_percent": self._self_cpu, "self_rss_bytes": self._self_rss,
                              "active_flows": len(self._flows), "evicted_flows": self._evicted_flows},
            }
        flows.sort(key=lambda f: f["bytes_in"] + f["bytes_out"], reverse=True)
        hosts.sort(key=lambda h: h["bytes_in"] + h["bytes_out"], reverse=True)
        procs.sort(key=lambda p: p["bytes_in"] + p["bytes_out"], reverse=True)
        return {"meta": meta, "flows": flows, "hosts": hosts, "processes": procs, "alerts": alerts}

    def reset_display(self) -> None:
        """Clear the live feed and reset display counters. Unflushed flow deltas are
        handed to storage first so nothing is lost from the database."""
        now = time.time()
        with self._lock:
            for flow in list(self._flows.values()):
                self._retire_flow_locked(flow, now)
            self._evicted_flows = 0
            self._flows.clear()
            self._hosts.clear()
            self._procs.clear()
            self._feed.clear()
            self._hist_down.clear()
            self._hist_up.clear()
            for down, up in self._nic_hist.values():
                down.clear()
                up.clear()
            self._win_down.clear()
            self._win_up.clear()
            self._spike_active = False
            self._spike_info = {}
            self._spike_count = 0
            self._unusual_count = 0
            for d in self._dir_bytes:
                self._dir_bytes[d] = 0
                self._dir_packets[d] = 0
            self._wan_in = self._wan_out = self._lan_bytes = 0
            self._baseline_all = self._session_total_all
            if self._sample is not None:
                self._baseline_nic = dict(self._sample.totals)
