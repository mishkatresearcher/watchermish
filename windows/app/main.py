"""NetWatcher Windows entry point: CLI parsing, Admin check, Win32 VT console setup,
signal/console-close handlers, and graceful shutdown."""

from __future__ import annotations

import argparse
import ctypes
import errno
import logging
import os
import signal
import sys
import threading
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import List, Optional, Tuple

import psutil

from . import APP_DIR, DEFAULT_DB_PATH, LOGS_DIR, __app_name__, __version__
from .aggregator import Aggregator
from .capture import BandwidthPoller, HostnameResolver, PacketSniffer, is_loopback_interface, is_vpn_interface
from .process_map import ProcessMapper
from .storage import (
    Exporter,
    Storage,
    StorageWorker,
    ensure_dirs,
    fix_permissions,
    resolve_user_principal,
)
from .ui.dashboard import NetWatcherApp

_IS_WINDOWS = sys.platform == "win32"

# Win32 console constants
_STD_INPUT_HANDLE = -10
_STD_OUTPUT_HANDLE = -11
_ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
_CTRL_C_EVENT = 0
_CTRL_BREAK_EVENT = 1
_CTRL_CLOSE_EVENT = 2
_CTRL_LOGOFF_EVENT = 5
_CTRL_SHUTDOWN_EVENT = 6


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netwatcher",
        description="NetWatcher — real-time hacker-style network traffic monitor for Windows.",
    )
    parser.add_argument(
        "-i",
        "--interface",
        action="append",
        default=[],
        help="Capture only on the specified Windows adapter name(s) (e.g. 'Wi-Fi', 'Ethernet'). Repeatable or comma-separated.",
    )
    parser.add_argument(
        "--include-loopback",
        action="store_true",
        help="Include loopback adapter counters/traffic (excluded by default).",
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
        "--list-interfaces",
        action="store_true",
        help="List detected network adapters and exit.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{__app_name__} {__version__} (Windows)",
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


def is_admin() -> bool:
    """Return True if the process holds Administrator privileges on Windows."""
    if _IS_WINDOWS:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    return os.geteuid() == 0 if hasattr(os, "geteuid") else False


def print_privilege_error(reason: str = "") -> None:
    run_bat = APP_DIR / "run.bat"
    run_ps1 = APP_DIR / "run.ps1"
    detail = f"\n  Detail: {reason}" if reason else ""
    msg = (
        "\n[NetWatcher] Administrator privileges are required for Windows raw socket capture (SIO_RCVALL).\n"
        f"{detail}\n\n"
        "  Recommended launch options:\n"
        f"    1. Double-click or run:  {run_bat}\n"
        f"    2. PowerShell launcher:  powershell -ExecutionPolicy Bypass -File \"{run_ps1}\"\n"
        "    3. Or open Windows Terminal as Administrator and run:\n"
        f"       \"{APP_DIR / 'venv' / 'Scripts' / 'python.exe'}\" -m app.main\n"
    )
    sys.stderr.write(msg)
    sys.stderr.flush()


def print_interfaces() -> None:
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    print(f"{'ADAPTER':<32} {'STATE':<6} {'FLAGS':<10} IP ADDRESSES")
    print("-" * 82)
    for name in sorted(addrs):
        st = stats.get(name)
        state = "UP" if (st and st.isup) else "DOWN"
        flags = []
        if is_vpn_interface(name):
            flags.append("VPN")
        if is_loopback_interface(name):
            flags.append("LOOP")
        ips = [
            a.address.split("%", 1)[0]
            for a in addrs[name]
            if a.family in (2, 23, 10)  # AF_INET / AF_INET6 (Win & POSIX)
        ]
        print(f"{name:<32} {state:<6} {','.join(flags) or '-':<10} {', '.join(ips[:4])}")


def configure_logging(principal: Optional[str]) -> None:
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    log_file = LOGS_DIR / "netwatcher.log"
    handler = RotatingFileHandler(log_file, maxBytes=2 * 1024 * 1024, backupCount=2, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    root_logger = logging.getLogger("netwatcher")
    root_logger.setLevel(logging.INFO)
    root_logger.handlers.clear()
    root_logger.addHandler(handler)
    root_logger.propagate = False
    fix_permissions(DEFAULT_DB_PATH, principal, extra=[log_file])


def _setup_windows_console() -> Optional[Tuple[int, int, int, int]]:
    """Enable UTF-8 and ANSI TrueColor VT processing on Windows; return saved modes."""
    if not _IS_WINDOWS:
        return None
    try:
        k32 = ctypes.windll.kernel32
        k32.SetConsoleOutputCP(65001)
        k32.SetConsoleCP(65001)
        h_in = k32.GetStdHandle(_STD_INPUT_HANDLE)
        h_out = k32.GetStdHandle(_STD_OUTPUT_HANDLE)
        in_mode = ctypes.c_uint32()
        out_mode = ctypes.c_uint32()
        ok_in = bool(k32.GetConsoleMode(h_in, ctypes.byref(in_mode)))
        ok_out = bool(k32.GetConsoleMode(h_out, ctypes.byref(out_mode)))
        if ok_out:
            k32.SetConsoleMode(h_out, out_mode.value | _ENABLE_VIRTUAL_TERMINAL_PROCESSING)
        return (
            h_in if ok_in else 0,
            in_mode.value,
            h_out if ok_out else 0,
            out_mode.value,
        )
    except (AttributeError, OSError):
        return None


def _restore_windows_console(saved: Optional[Tuple[int, int, int, int]]) -> None:
    if not _IS_WINDOWS or saved is None:
        return
    try:
        k32 = ctypes.windll.kernel32
        h_in, in_mode, h_out, out_mode = saved
        if h_in:
            k32.SetConsoleMode(h_in, in_mode)
        if h_out:
            k32.SetConsoleMode(h_out, out_mode)
    except (AttributeError, OSError):
        pass


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.list_interfaces:
        print_interfaces()
        return 0

    interfaces = parse_interfaces(args.interface)
    db_path = args.db_path.expanduser()
    if not db_path.is_absolute():
        db_path = (Path.cwd() / db_path).resolve()

    if not is_admin():
        print_privilege_error("Current process is not running with Administrator elevation.")
        return 1

    principal = resolve_user_principal()
    ensure_dirs(db_path, principal)
    configure_logging(principal)
    log = logging.getLogger("netwatcher.main")
    log.info(
        "Starting %s %s Windows (ifaces=%s, loopback=%s, db=%s, principal=%s)",
        __app_name__,
        __version__,
        interfaces or "ALL",
        args.include_loopback,
        db_path,
        principal,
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

    # Open raw Winsock SIO_RCVALL sockets before switching console to alt-screen.
    try:
        sniffer.open()
    except PermissionError as exc:
        print_privilege_error(str(exc))
        return 1
    except OSError as exc:
        err = getattr(exc, "winerror", None) or exc.errno
        if err in (errno.EPERM, errno.EACCES, 10013):
            print_privilege_error(str(exc))
            return 1
        sys.stderr.write(f"[NetWatcher] Failed to open Windows capture sockets: {exc}\n")
        return 1

    bandwidth = BandwidthPoller(
        on_sample=aggregator.update_bandwidth,
        include_loopback=args.include_loopback,
        interfaces=interfaces,
        interval=1.0,
    )
    storage = Storage(db_path=db_path, principal=principal)
    storage_worker = StorageWorker(storage=storage, aggregator=aggregator, interval=10.0)
    exporter = Exporter(logs_dir=LOGS_DIR, principal=principal)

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

        storage_worker.stop()
        if storage_worker.is_alive():
            storage_worker.join(5.0)
        else:
            storage.close()
        fix_permissions(db_path, principal)
        log.info("NetWatcher shutdown complete.")

    initial_iface = interfaces[0] if interfaces and len(interfaces) == 1 else None
    app = NetWatcherApp(
        aggregator=aggregator,
        exporter=exporter,
        initial_interface=initial_iface,
        on_shutdown=shutdown_services,
    )

    def _signal_handler(signum: int, _frame) -> None:
        log.info("Received signal %d; initiating graceful shutdown.", signum)
        if app.is_running:
            app.exit()
        else:
            shutdown_services()
            raise SystemExit(0)

    prev_sigint = signal.getsignal(signal.SIGINT)
    prev_sigterm = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)
    prev_sigbreak = None
    if hasattr(signal, "SIGBREAK"):
        prev_sigbreak = signal.getsignal(signal.SIGBREAK)
        signal.signal(signal.SIGBREAK, _signal_handler)

    # Keep a strong reference to the Win32 console handler callback while active.
    win_ctrl_callback = None
    if _IS_WINDOWS:
        try:
            handler_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_uint32)

            def _win_ctrl_handler(ctrl_type: int) -> bool:
                if ctrl_type in (_CTRL_CLOSE_EVENT, _CTRL_LOGOFF_EVENT, _CTRL_SHUTDOWN_EVENT):
                    log.info("Received Win32 console event %d; flushing & closing.", ctrl_type)
                    if app.is_running:
                        app.exit()
                    shutdown_services()
                    return True
                return False

            win_ctrl_callback = handler_type(_win_ctrl_handler)
            ctypes.windll.kernel32.SetConsoleCtrlHandler(win_ctrl_callback, True)
        except (AttributeError, OSError):
            win_ctrl_callback = None

    saved_console = _setup_windows_console()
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
        _restore_windows_console(saved_console)
        if _IS_WINDOWS and win_ctrl_callback is not None:
            try:
                ctypes.windll.kernel32.SetConsoleCtrlHandler(win_ctrl_callback, False)
            except (AttributeError, OSError):
                pass
        signal.signal(signal.SIGINT, prev_sigint)
        signal.signal(signal.SIGTERM, prev_sigterm)
        if prev_sigbreak is not None and hasattr(signal, "SIGBREAK"):
            signal.signal(signal.SIGBREAK, prev_sigbreak)

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
