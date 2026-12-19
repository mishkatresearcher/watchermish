"""Asynchronous Windows socket -> process attribution engine.

A daemon thread snapshots ``psutil.net_connections(kind="inet")`` every 1.5 s (via
Windows IP Helper ``GetExtendedTcpTable`` / ``GetExtendedUdpTable``) and publishes an
immutable lookup table ``(proto, local_port) -> ProcInfo``. Capture-thread lookups are
lock-free dict reads; short-lived connections remain attributable via a 10 s TTL cache.
"""

from __future__ import annotations

import logging
import socket
import sys
import threading
import time
from collections import OrderedDict
from typing import Dict, NamedTuple, Optional, Tuple

import psutil

log = logging.getLogger("netwatcher.process_map")


class ProcInfo(NamedTuple):
    pid: int
    name: str
    cmdline: str


UNKNOWN = ProcInfo(0, "unknown", "")
KERNEL = ProcInfo(0, "System", "")
WIN_SYSTEM = ProcInfo(4, "System", "Windows Kernel Networking")

_PROTO_BY_SOCKTYPE = {socket.SOCK_STREAM: "TCP", socket.SOCK_DGRAM: "UDP"}
_IS_WINDOWS = sys.platform == "win32"


class ProcessMapper(threading.Thread):
    """Background (proto, local_port) -> (pid, name, cmdline) attribution engine."""

    def __init__(self, interval: float = 1.5, ttl: float = 10.0, max_entries: int = 65536,
                 proc_cache_size: int = 2048) -> None:
        super().__init__(name="nw-procmap", daemon=True)
        self._interval = interval
        self._ttl = ttl
        self._max_entries = max_entries
        self._proc_cache_size = proc_cache_size
        self._stop_event = threading.Event()
        self._write_lock = threading.Lock()
        self._table: Dict[Tuple[str, int], ProcInfo] = {}
        self._entries: Dict[Tuple[str, int], Tuple[ProcInfo, float]] = {}
        self._proc_cache: "OrderedDict[int, Tuple[float, ProcInfo]]" = OrderedDict()
        self.last_refresh = 0.0
        self.last_error = ""
        self.socket_count = 0

    def lookup(self, proto: str, local_port: int) -> ProcInfo:
        """Lock-free lookup; returns ``UNKNOWN`` when no owning socket is known."""
        if not local_port:
            return UNKNOWN
        return self._table.get((proto, local_port), UNKNOWN)

    def stop(self) -> None:
        self._stop_event.set()

    def refresh_now(self) -> None:
        self._refresh()

    def run(self) -> None:
        while not self._stop_event.is_set():
            started = time.monotonic()
            try:
                self._refresh()
            except Exception as exc:
                self.last_error = str(exc)
                log.exception("process map refresh failed")
            elapsed = time.monotonic() - started
            self._stop_event.wait(max(0.1, self._interval - elapsed))

    def _proc_info(self, pid: int) -> ProcInfo:
        if _IS_WINDOWS and pid == 4:
            return WIN_SYSTEM
        cached = self._proc_cache.get(pid)
        try:
            proc = psutil.Process(pid)
            ctime = proc.create_time()
            if cached is not None and cached[0] == ctime:
                self._proc_cache.move_to_end(pid)
                return cached[1]
            with proc.oneshot():
                name = proc.name() or f"pid{pid}"
                try:
                    cmd = " ".join(proc.cmdline())
                except (psutil.AccessDenied, psutil.ZombieProcess):
                    cmd = ""
        except psutil.ZombieProcess:
            return ProcInfo(pid, f"<zombie:{pid}>", "")
        except psutil.NoSuchProcess:
            return cached[1] if cached is not None else UNKNOWN
        except psutil.AccessDenied:
            return cached[1] if cached is not None else ProcInfo(pid, f"pid{pid}", "")
        info = ProcInfo(pid, name, cmd[:4096])
        self._proc_cache[pid] = (ctime, info)
        self._proc_cache.move_to_end(pid)
        while len(self._proc_cache) > self._proc_cache_size:
            self._proc_cache.popitem(last=False)
        return info

    def _refresh(self) -> None:
        try:
            conns = psutil.net_connections(kind="inet")
        except psutil.AccessDenied as exc:
            self.last_error = f"access denied: {exc}"
            return
        except (OSError, RuntimeError) as exc:
            self.last_error = str(exc)
            return
        now = time.monotonic()
        expires = now + self._ttl
        seen: Dict[Tuple[str, int], ProcInfo] = {}
        for conn in conns:
            proto = _PROTO_BY_SOCKTYPE.get(conn.type)
            if proto is None or not conn.laddr:
                continue
            port = conn.laddr.port
            if not port:
                continue
            key = (proto, port)
            pid = conn.pid
            if not pid:
                continue
            info = self._proc_info(pid)
            if info is UNKNOWN:
                continue
            if key in seen and conn.status == psutil.CONN_LISTEN:
                continue
            seen[key] = info

        with self._write_lock:
            entries = self._entries
            for key, info in seen.items():
                entries[key] = (info, expires)
            for key in [k for k, (_info, exp) in entries.items() if exp < now]:
                del entries[key]
            if len(entries) > self._max_entries:
                ordered = sorted(entries.items(), key=lambda kv: kv[1][1])
                for key, _ in ordered[: len(entries) - self._max_entries]:
                    del entries[key]
            self._table = {key: info for key, (info, _exp) in entries.items()}
            self.socket_count = len(seen)
            self.last_refresh = time.time()
            self.last_error = ""

    def snapshot_size(self) -> int:
        return len(self._table)

    def find_by_pid(self, pid: int) -> Optional[ProcInfo]:
        for info in self._table.values():
            if info.pid == pid:
                return info
        return None
