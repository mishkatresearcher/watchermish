"""NetWatcher entry point: CLI parsing, privilege verification, wiring and clean shutdown."""

from __future__ import annotations

import argparse
import errno
import logging
import os
import signal
import sys
import termios
import threading
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import List, Optional, Tuple

from . import APP_DIR, DEFAULT_DB_PATH, LOGS_DIR, __app_name__, __version__
from .aggregator import Aggregator
from .capture import BandwidthPoller, HostnameResolver, PacketSniffer
from .process_map import ProcessMapper
from .storage import Exporter, Storage, StorageWorker, ensure_dirs, fix_ownership, resolve_owner
from .ui.dashboard import NetWatcherApp

CAP_NET_RAW = 13


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netwatcher",
        description="NetWatcher — real-time hacker-style network traffic monitor for Linux.",
    )
    parser.add_argument(
        "-i",
        "--interface",
        action="append",
        default=[],
        help="Capture only on the specified interface(s). May be repeated or comma-separated.",
    )
    parser.add_argument(
        "--include-loopback",
        action="store_true",
        help="Include loopback (lo) traffic (excluded by default).",
    )
    parser.add_argument(
        "--db-path",
        type=Path,
        default=DEFAULT_DB_PATH,
        help=f"Path to SQLite WAL database (default: {DEFAULT_DB_PATH}).",
    )
    parser.add_argument(
        "--no-rdns",
        action="store_true",
        help="Disable background reverse-DNS (PTR) lookups; rely solely on passive DNS and TLS SNI.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{__app_name__} {__version__}",
    )
    return parser


def parse_interfaces(raw_list: List[str]) -> Optional[List[str]]:
    ifaces: List[str] = []
    for item in raw_list:
        for part in item.split(","):
            name = part.strip()
            if name and name not in ifaces:
                ifaces.append(name)
    return ifaces or None


def has_cap_net_raw() -> bool:
    """Return True if running as root or holding effective CAP_NET_RAW."""
    if os.geteuid() == 0:
        return True
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("CapEff:"):
                    mask = int(line.split(":", 1)[1].strip(), 16)
                    return bool(mask & (1 << CAP_NET_RAW))
    except (OSError, ValueError):
        return False
    return False


def print_privilege_error(reason: str = "") -> None:
    run_sh = APP_DIR / "run.sh"
    detail = f"\n  Detail: {reason}" if reason else ""
    msg = (
        "\n[NetWatcher] Insufficient privileges for AF_PACKET raw socket capture.\n"
        "  NetWatcher requires root or the Linux CAP_NET_RAW capability."
        f"{detail}\n\n"
        "  Recommended launch command:\n"
        f"    {run_sh}\n\n"
        "  Or run directly with sudo while preserving terminal colors and ownership:\n"
        "    sudo --preserve-env=TERM,COLORTERM,NETWATCHER_UID,NETWATCHER_GID,NETWATCHER_USER \\\n"
        f"      {APP_DIR / 'venv' / 'bin' / 'python'} -m app.main\n"
    )
    sys.stderr.write(msg)
    sys.stderr.flush()


def configure_logging(owner: Optional[Tuple[int, int]]) -> None:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    log_file = LOGS_DIR / "netwatcher.log"
    handler = RotatingFileHandler(log_file, maxBytes=2 * 1024 * 1024, backupCount=2, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    root_logger = logging.getLogger("netwatcher")
    root_logger.setLevel(logging.INFO)
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.propagate = False
    fix_ownership(DEFAULT_DB_PATH, owner, extra=[log_file])


def _save_tty_state() -> Optional[list]:
    try:
        if sys.stdin.isatty():
            return termios.tcgetattr(sys.stdin.fileno())
    except (OSError, termios.error, ValueError):
        pass
    return None


def _restore_tty_state(saved: Optional[list]) -> None:
    if saved is None:
        return
    try:
        if sys.stdin.isatty():
            termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, saved)
    except (OSError, termios.error, ValueError):
        pass


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    interfaces = parse_interfaces(args.interface)
    db_path = args.db_path.expanduser()
    if not db_path.is_absolute():
        db_path = (Path.cwd() / db_path).resolve()

    if not has_cap_net_raw():
        print_privilege_error("Neither root (uid 0) nor CAP_NET_RAW is active.")
        return 1

    owner = resolve_owner()
    ensure_dirs(db_path, owner)
    configure_logging(owner)
    log = logging.getLogger("netwatcher.main")
    log.info(
        "Starting %s %s (ifaces=%s, loopback=%s, db=%s, owner=%s)",
        __app_name__,
        __version__,
        interfaces or "ALL",
        args.include_loopback,
        db_path,
        owner,
    )

    resolver = HostnameResolver(enable_rdns=not args.no_rdns)
    mapper = ProcessMapper(interval=1.5)
    aggregator = Aggregator(resolver=resolver, mapper=mapper)
    sniffer = PacketSniffer(
        on_packet=aggregator.ingest,
        on_stats=aggregator.set_capture_stats,
        resolver=resolver,
        interfaces=interfaces,
        include_loopback=args.include_loopback,
    )

    # Open the raw socket BEFORE switching the terminal to Textual's alt-screen so
    # permission/interface errors fail fast with a clean stderr message.
    try:
        sniffer.open()
    except PermissionError as exc:
        print_privilege_error(str(exc))
        return 1
    except OSError as exc:
        if exc.errno in (errno.EPERM, errno.EACCES):
            print_privilege_error(str(exc))
            return 1
        sys.stderr.write(f"[NetWatcher] Failed to open capture socket: {exc}\n")
        return 1

    bandwidth = BandwidthPoller(
        on_sample=aggregator.update_bandwidth,
        include_loopback=args.include_loopback,
        interfaces=interfaces,
        interval=1.0,
    )
    storage = Storage(db_path=db_path, owner=owner)
    storage_worker = StorageWorker(storage=storage, aggregator=aggregator, interval=10.0)
    exporter = Exporter(logs_dir=LOGS_DIR, owner=owner)

    shutdown_once = threading.Lock()
    shutdown_done = False

    def shutdown_services() -> None:
        nonlocal shutdown_done
        with shutdown_once:
            if shutdown_done:
                return
            shutdown_done = True
        log.info("Shutting down NetWatcher services...")
        sniffer.stop()
        bandwidth.stop()
        mapper.stop()
        resolver.stop()

        for worker, timeout in ((sniffer, 2.0), (bandwidth, 2.0), (mapper, 2.0)):
            if worker.is_alive():
                worker.join(timeout)
        resolver.join(1.0)

        # Flush final SQLite deltas AFTER capture stops so no last-millisecond packets are missed.
        storage_worker.stop()
        if storage_worker.is_alive():
            storage_worker.join(5.0)
        else:
            storage.close()
        fix_ownership(db_path, owner)
        log.info("NetWatcher shutdown complete.")

    initial_iface = interfaces[0] if interfaces and len(interfaces) == 1 else None
    app = NetWatcherApp(
        aggregator=aggregator,
        exporter=exporter,
        initial_interface=initial_iface,
        on_shutdown=shutdown_services,
    )

    def _signal_handler(signum: int, _frame) -> None:
        sig_name = signal.Signals(signum).name
        log.info("Received signal %s; initiating graceful shutdown.", sig_name)
        if app.is_running:
            app.exit()
        else:
            shutdown_services()
            raise SystemExit(0)

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    saved_tty = _save_tty_state()
    exit_code = 0
    try:
        mapper.refresh_now()
        resolver.start()
        mapper.start()
        bandwidth.start()
        storage_worker.start()
        sniffer.start()

        app.run()
    except KeyboardInterrupt:
        exit_code = 0
    except SystemExit as exc:
        exit_code = int(exc.code) if isinstance(exc.code, int) else 0
    except Exception:
        log.exception("Unhandled exception in NetWatcher TUI")
        exit_code = 1
        raise
    finally:
        shutdown_services()
        _restore_tty_state(saved_tty)
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
