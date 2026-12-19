"""SQLite WAL persistence, background delta flusher, snapshot exporter and the
root-ownership fix that hands data/ and logs/ back to the invoking user.

Only the ``StorageWorker`` thread ever touches the SQLite connection. Exports are
written from short-lived worker threads (never the UI or capture threads).
"""

from __future__ import annotations

import csv
import json
import logging
import os
import pwd
import sqlite3
import tempfile
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Deque, Iterable, List, Optional, Tuple

from . import APP_DIR, DATA_DIR, LOGS_DIR, __version__

log = logging.getLogger("netwatcher.storage")

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at       REAL    NOT NULL,
    ended_at         REAL,
    total_bytes_in   INTEGER NOT NULL DEFAULT 0,
    total_bytes_out  INTEGER NOT NULL DEFAULT 0,
    interfaces       TEXT    NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS flows (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id    INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    timestamp     REAL    NOT NULL,
    interface     TEXT    NOT NULL DEFAULT '',
    remote_ip     TEXT    NOT NULL,
    hostname      TEXT    NOT NULL DEFAULT '',
    remote_port   INTEGER NOT NULL DEFAULT 0,
    proto         TEXT    NOT NULL,
    process_name  TEXT    NOT NULL DEFAULT 'unknown',
    pid           INTEGER NOT NULL DEFAULT 0,
    bytes_in      INTEGER NOT NULL DEFAULT 0,
    bytes_out     INTEGER NOT NULL DEFAULT 0,
    packets_in    INTEGER NOT NULL DEFAULT 0,
    packets_out   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_flows_session   ON flows(session_id);
CREATE INDEX IF NOT EXISTS idx_flows_timestamp ON flows(timestamp);
CREATE INDEX IF NOT EXISTS idx_flows_remote_ip ON flows(remote_ip);
CREATE INDEX IF NOT EXISTS idx_flows_process   ON flows(process_name);
"""

FLOW_COLUMNS = (
    "timestamp", "interface", "remote_ip", "hostname", "remote_port", "proto",
    "process_name", "pid", "bytes_in", "bytes_out", "packets_in", "packets_out",
)


# --------------------------------------------------------------------------------------
# Ownership helpers
# --------------------------------------------------------------------------------------


def resolve_owner() -> Optional[Tuple[int, int]]:
    """Return (uid, gid) of the real user when running as root, else None.

    Prefers NETWATCHER_UID/NETWATCHER_GID exported by run.sh, then falls back to the
    variables sudo / pkexec set themselves.
    """
    if os.geteuid() != 0:
        return None
    env = os.environ
    for uid_var, gid_var in (("NETWATCHER_UID", "NETWATCHER_GID"), ("SUDO_UID", "SUDO_GID")):
        uid_s, gid_s = env.get(uid_var, ""), env.get(gid_var, "")
        if uid_s.isdigit() and gid_s.isdigit() and int(uid_s) != 0:
            return int(uid_s), int(gid_s)
    pk = env.get("PKEXEC_UID", "")
    if pk.isdigit() and int(pk) != 0:
        try:
            return int(pk), pwd.getpwuid(int(pk)).pw_gid
        except KeyError:
            return None
    return None


def chown_path(path: Path, owner: Optional[Tuple[int, int]]) -> None:
    if owner is None:
        return
    try:
        if path.exists() or path.is_symlink():
            os.chown(path, owner[0], owner[1], follow_symlinks=False)
    except OSError as exc:
        log.warning("chown %s failed: %s", path, exc)


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def ensure_dirs(db_path: Path, owner: Optional[Tuple[int, int]]) -> None:
    for d in (DATA_DIR, LOGS_DIR, db_path.parent):
        d.mkdir(parents=True, exist_ok=True)
    fix_ownership(db_path, owner)


def fix_ownership(db_path: Path, owner: Optional[Tuple[int, int]], extra: Iterable[Path] = ()) -> None:
    """chown data/, logs/, the DB (+ -wal/-shm), the runtime log and given files."""
    if owner is None:
        return
    targets: List[Path] = [DATA_DIR, LOGS_DIR]
    if db_path.parent not in targets and _is_within(db_path.parent, APP_DIR):
        targets.append(db_path.parent)
    targets += [db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm"), Path(f"{db_path}-journal")]
    targets += [p for p in LOGS_DIR.glob("netwatcher.log*")]
    targets += list(extra)
    for path in targets:
        chown_path(path, owner)


# --------------------------------------------------------------------------------------
# SQLite storage
# --------------------------------------------------------------------------------------


class Storage:
    """Owns the SQLite connection. Use from a single thread (StorageWorker)."""

    def __init__(self, db_path: Path, owner: Optional[Tuple[int, int]] = None) -> None:
        self.db_path = Path(db_path)
        self.owner = owner
        self._conn: Optional[sqlite3.Connection] = None

    def connect(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        conn.executescript(SCHEMA)
        conn.commit()
        self._conn = conn
        self._close_orphan_sessions()
        fix_ownership(self.db_path, self.owner)

    def _close_orphan_sessions(self) -> None:
        """Sessions left open by a crash / power loss get their last flow timestamp."""
        assert self._conn is not None
        with self._conn:
            self._conn.execute(
                """UPDATE sessions SET ended_at = COALESCE(
                       (SELECT MAX(timestamp) FROM flows WHERE flows.session_id = sessions.id), started_at)
                   WHERE ended_at IS NULL"""
            )

    def start_session(self, started_at: float, interfaces: Iterable[str]) -> int:
        assert self._conn is not None
        with self._conn:
            cur = self._conn.execute(
                "INSERT INTO sessions (started_at, interfaces) VALUES (?, ?)",
                (started_at, ",".join(sorted(interfaces))),
            )
        return int(cur.lastrowid)

    def write_flows(self, session_id: int, rows: List[dict]) -> int:
        if not rows:
            return 0
        assert self._conn is not None
        params = [(session_id, *(r[c] for c in FLOW_COLUMNS)) for r in rows]
        with self._conn:
            self._conn.executemany(
                f"INSERT INTO flows (session_id, {', '.join(FLOW_COLUMNS)}) "
                f"VALUES (?, {', '.join('?' for _ in FLOW_COLUMNS)})",
                params,
            )
        return len(params)

    def update_session(self, session_id: int, bytes_in: int, bytes_out: int, interfaces: Iterable[str],
                       ended_at: Optional[float] = None) -> None:
        assert self._conn is not None
        with self._conn:
            self._conn.execute(
                "UPDATE sessions SET total_bytes_in=?, total_bytes_out=?, interfaces=?, ended_at=? WHERE id=?",
                (bytes_in, bytes_out, ",".join(sorted(interfaces)), ended_at, session_id),
            )

    def prune(self, retention_days: int) -> int:
        if retention_days <= 0 or self._conn is None:
            return 0
        cutoff = time.time() - retention_days * 86400
        with self._conn:
            cur = self._conn.execute("DELETE FROM flows WHERE timestamp < ?", (cutoff,))
            self._conn.execute(
                "DELETE FROM sessions WHERE ended_at IS NOT NULL AND ended_at < ? "
                "AND NOT EXISTS (SELECT 1 FROM flows WHERE flows.session_id = sessions.id)",
                (cutoff,),
            )
        return cur.rowcount or 0

    def close(self) -> None:
        if self._conn is None:
            return
        try:
            self._conn.execute("PRAGMA optimize;")
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        except sqlite3.Error as exc:
            log.warning("final checkpoint failed: %s", exc)
        finally:
            self._conn.close()
            self._conn = None
            fix_ownership(self.db_path, self.owner)


class StorageWorker(threading.Thread):
    """Flushes aggregated flow deltas every ``interval`` seconds and once more on stop."""

    def __init__(self, storage: Storage, aggregator, interval: float = 10.0, retention_days: int = 30,
                 pending_cap: int = 100_000) -> None:
        super().__init__(name="nw-storage", daemon=True)
        self.storage = storage
        self.aggregator = aggregator
        self.interval = interval
        self.retention_days = retention_days
        self.session_id: Optional[int] = None
        self.rows_written = 0
        self._pending: Deque[dict] = deque(maxlen=pending_cap)
        self._stop_event = threading.Event()
        self._finished = threading.Event()
        self._last_prune = 0.0

    def stop(self) -> None:
        self._stop_event.set()

    def wait_finished(self, timeout: float) -> bool:
        return self._finished.wait(timeout)

    def _ensure_open(self) -> bool:
        if self.session_id is not None:
            return True
        try:
            self.storage.connect()
            _rx, _tx, ifaces = self.aggregator.session_totals()
            self.session_id = self.storage.start_session(self.aggregator.session_started, ifaces)
            self.aggregator.set_storage_status(error="", session_id=self.session_id,
                                               db_path=str(self.storage.db_path))
            return True
        except (sqlite3.Error, OSError) as exc:
            log.error("cannot open database %s: %s", self.storage.db_path, exc)
            self.aggregator.set_storage_status(error=f"DB open failed: {exc}")
            self.storage.close()
            return False

    def _flush(self, final: bool = False) -> None:
        self._pending.extend(self.aggregator.collect_deltas())
        if not self._ensure_open():
            return
        rows = list(self._pending)
        try:
            written = self.storage.write_flows(self.session_id, rows)  # type: ignore[arg-type]
            self._pending.clear()
            self.rows_written += written
            rx, tx, ifaces = self.aggregator.session_totals()
            self.storage.update_session(self.session_id, rx, tx, ifaces,  # type: ignore[arg-type]
                                        ended_at=time.time() if final else None)
            now = time.time()
            if now - self._last_prune > 3600:
                self._last_prune = now
                pruned = self.storage.prune(self.retention_days)
                if pruned:
                    log.info("retention: pruned %d flow rows older than %d days", pruned, self.retention_days)
            self.aggregator.set_storage_status(rows=self.rows_written, last_flush=now, error="",
                                               pending=len(self._pending))
        except sqlite3.Error as exc:
            log.error("flush failed (%d rows kept for retry): %s", len(rows), exc)
            self.aggregator.set_storage_status(error=f"flush failed: {exc}", pending=len(self._pending))

    def run(self) -> None:
        try:
            self._ensure_open()
            while not self._stop_event.wait(self.interval):
                self._flush()
        finally:
            try:
                self._flush(final=True)
            except Exception:
                log.exception("final flush failed")
            self.storage.close()
            self._finished.set()


# --------------------------------------------------------------------------------------
# Snapshot exporter
# --------------------------------------------------------------------------------------


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts).isoformat(timespec="seconds") if ts else ""


def _atomic_write(path: Path, writer) -> None:
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            writer(fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class Exporter:
    def __init__(self, logs_dir: Path = LOGS_DIR, owner: Optional[Tuple[int, int]] = None) -> None:
        self.logs_dir = Path(logs_dir)
        self.owner = owner
        self._lock = threading.Lock()

    def export(self, snapshot: dict) -> Tuple[Path, Path]:
        """Write logs/netwatcher_YYYY-MM-DD_HHMMSS.{csv,json}; returns both paths."""
        with self._lock:
            self.logs_dir.mkdir(parents=True, exist_ok=True)
            chown_path(self.logs_dir, self.owner)
            stamp = datetime.now().strftime("%Y-%m-%d_%H%M%S")
            base = f"netwatcher_{stamp}"
            suffix = 0
            while (self.logs_dir / f"{base}.csv").exists() or (self.logs_dir / f"{base}.json").exists():
                suffix += 1
                base = f"netwatcher_{stamp}_{suffix}"
            csv_path = self.logs_dir / f"{base}.csv"
            json_path = self.logs_dir / f"{base}.json"

            flows = snapshot.get("flows", [])
            columns = ["remote_ip", "hostname", "remote_port", "proto", "process_name", "pid", "interface",
                       "bytes_in", "bytes_out", "packets_in", "packets_out", "first_seen", "last_seen",
                       "local_ports", "lan", "unusual", "cmdline"]

            def write_csv(fh) -> None:
                w = csv.writer(fh)
                w.writerow(columns)
                for f in flows:
                    row = dict(f)
                    row["first_seen"] = _iso(f.get("first_seen", 0))
                    row["last_seen"] = _iso(f.get("last_seen", 0))
                    row["local_ports"] = " ".join(str(p) for p in f.get("local_ports", []))
                    w.writerow([row.get(c, "") for c in columns])

            def write_json(fh) -> None:
                doc = dict(snapshot)
                meta = dict(doc.get("meta", {}))
                meta["generator"] = f"NetWatcher {__version__}"
                meta["generated_at_iso"] = _iso(meta.get("generated_at", time.time()))
                meta["session_started_iso"] = _iso(meta.get("session_started", 0))
                doc["meta"] = meta
                json.dump(doc, fh, indent=2, default=str)
                fh.write("\n")

            _atomic_write(csv_path, write_csv)
            _atomic_write(json_path, write_json)
            chown_path(csv_path, self.owner)
            chown_path(json_path, self.owner)
            return csv_path, json_path
