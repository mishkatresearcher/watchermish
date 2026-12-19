"""NetWatcher Textual TUI dashboard, widgets and detail inspector modal.

Design rules:
* UI refresh ticks are capped at 4 FPS (0.25 s interval) to keep CPU low and avoid
  flicker.
* Zero blocking disk, DNS or network I/O on the UI thread; exports run on a worker
  thread and deliver a Toast notification on completion.
* All untrusted strings (hostnames, process names, cmdlines) are rendered through
  ``rich.text.Text`` rather than markup strings so brackets never break rendering.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from rich.text import Text
from textual import events
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.theme import Theme
from textual.widgets import DataTable, Footer, Input, RichLog, Sparkline, Static

from ..aggregator import Aggregator, FeedEntry, TextFilter
from ..capture import DIR_BCAST, DIR_IN, DIR_MCAST, DIR_OUT
from ..storage import Exporter

log = logging.getLogger("netwatcher.ui")

# Palette constants shared between Rich Text renderers and styles.tcss
C_GREEN = "#00ff41"
C_CYAN = "#00f0ff"
C_AMBER = "#ffb800"
C_CRIMSON = "#ff2a6d"
C_GRAY = "#5a7a5f"
C_TEXT = "#c8f7d0"
C_DIM = "#3b5740"

REFRESH_INTERVAL = 0.25  # 4 FPS hard cap
SPARK_LEN = 60
MAX_FEED_PER_TICK = 120
TALKER_LIMIT = 100

NETWATCHER_THEME = Theme(
    name="netwatcher",
    primary=C_GREEN,
    secondary=C_CYAN,
    warning=C_AMBER,
    error=C_CRIMSON,
    success=C_GREEN,
    accent=C_CYAN,
    foreground=C_TEXT,
    background="#050805",
    surface="#0a110a",
    panel="#0a110a",
    dark=True,
    variables={
        "footer-background": "#0a110a",
        "footer-foreground": C_GRAY,
        "footer-key-foreground": C_GREEN,
        "footer-key-background": "#14331a",
        "footer-description-foreground": "#a8d8b0",
        "footer-description-background": "#0a110a",
        "footer-item-background": "#0a110a",
        "block-cursor-background": "#14331a",
        "block-cursor-foreground": C_GREEN,
        "block-cursor-text-style": "bold",
    },
)


# --------------------------------------------------------------------------------------
# Formatting helpers
# --------------------------------------------------------------------------------------


def fmt_bytes(n: float) -> str:
    val = float(max(0.0, n))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(val)} B"
            return f"{val:.1f} {unit}" if val < 100 else f"{val:.0f} {unit}"
        val /= 1024.0
    return f"{int(n)} B"


def fmt_rate(bps: float) -> str:
    val = float(max(0.0, bps))
    for unit in ("B/s", "KB/s", "MB/s", "GB/s"):
        if val < 1024.0 or unit == "GB/s":
            if unit == "B/s":
                return f"{int(val)} B/s"
            return f"{val:.2f} {unit}" if val < 10 else f"{val:.1f} {unit}"
        val /= 1024.0
    return "0 B/s"


def fmt_mbps(bps: float) -> str:
    mbps = max(0.0, bps) * 8.0 / 1_000_000.0
    if mbps >= 100:
        return f"{mbps:.0f} Mbps"
    if mbps >= 10:
        return f"{mbps:.1f} Mbps"
    return f"{mbps:.2f} Mbps"


def fmt_ts(ts: float) -> str:
    if not ts:
        return "-"
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def fmt_age(ts: float) -> str:
    if not ts:
        return "-"
    delta = max(0, int(time.time() - ts))
    if delta < 60:
        return f"{delta}s ago"
    if delta < 3600:
        return f"{delta // 60}m {delta % 60}s ago"
    return f"{delta // 3600}h {(delta % 3600) // 60}m ago"


def fmt_ports_summary(ports: Tuple[Tuple[str, int], ...]) -> str:
    if not ports:
        return "-"
    ordered = sorted(ports, key=lambda p: (p[1], p[0]))
    shown = [f"{proto}/{port}" if port else proto for proto, port in ordered[:2]]
    extra = len(ordered) - len(shown)
    return ", ".join(shown) + (f" +{extra}" if extra > 0 else "")


def truncate(s: str, width: int) -> str:
    if len(s) <= width:
        return s
    if width <= 1:
        return s[:width]
    return s[: width - 1] + "~"


def pad_spark(values: List[float], length: int = SPARK_LEN) -> List[float]:
    if len(values) >= length:
        return values[-length:]
    return [0.0] * (length - len(values)) + values


def format_feed_line(e: FeedEntry) -> Text:
    """Format a single packet line:
    ``HH:MM:SS [IN/OUT] PROC -> HOST/IP:PORT PROTO SIZE``
    """
    line = Text(no_wrap=True)
    ts_str = datetime.fromtimestamp(e.ts).strftime("%H:%M:%S")
    line.append(ts_str + " ", style=C_GRAY)

    if e.spike or e.unusual:
        dir_style = f"bold {C_CRIMSON}"
    elif e.direction == DIR_IN and not e.lan:
        dir_style = f"bold {C_GREEN}"
    elif e.direction == DIR_OUT and not e.lan:
        dir_style = f"bold {C_CYAN}"
    else:
        dir_style = f"bold {C_AMBER}"

    tag = f"[{e.direction}]"
    line.append(f"{tag:<7} ", style=dir_style)

    proc_style = C_GRAY if e.process in ("unknown", "kernel") else C_TEXT
    line.append(f"{truncate(e.process, 14):<14} ", style=proc_style)
    line.append("-> ", style=C_DIM)

    target = f"{e.host}:{e.port}" if e.port else e.host
    target_style = C_CRIMSON if e.unusual else (C_AMBER if e.lan else C_TEXT)
    line.append(f"{truncate(target, 32):<32} ", style=target_style)

    proto_txt = f"{e.proto}/{e.flags}" if e.flags else e.proto
    line.append(f"{truncate(proto_txt, 8):<8} ", style=C_GRAY)
    line.append(f"{fmt_bytes(e.size):>8}", style=dir_style)
    if e.unusual:
        line.append(" [!PORT]", style=f"bold {C_CRIMSON}")
    elif e.spike:
        line.append(" [SPIKE]", style=f"bold {C_CRIMSON}")
    return line


def _ratio_bar(bytes_in: int, bytes_out: int, width: int = 36) -> Text:
    total = bytes_in + bytes_out
    bar = Text()
    if total <= 0:
        bar.append("." * width, style=C_GRAY)
        bar.append("  0% IN / 0% OUT", style=C_GRAY)
        return bar
    pct_in = bytes_in * 100.0 / total
    pct_out = 100.0 - pct_in
    n_in = int(round(width * bytes_in / total))
    n_out = width - n_in
    bar.append("#" * n_in, style=f"bold {C_GREEN}")
    bar.append("#" * n_out, style=f"bold {C_CYAN}")
    bar.append(f"  {pct_in:.1f}% IN", style=C_GREEN)
    bar.append(" / ", style=C_GRAY)
    bar.append(f"{pct_out:.1f}% OUT", style=C_CYAN)
    return bar


# --------------------------------------------------------------------------------------
# Detail Inspector Modal
# --------------------------------------------------------------------------------------


class InspectorModal(ModalScreen[None]):
    """Modal displaying full details for the selected Host or Process row."""

    BINDINGS = [
        Binding("escape", "dismiss", "Close"),
        Binding("enter", "dismiss", "Close", show=False),
        Binding("q", "dismiss", "Close", show=False),
    ]

    def __init__(self, details: dict) -> None:
        super().__init__()
        self._details = details

    def compose(self) -> ComposeResult:
        title = self._build_title()
        with Vertical(id="inspector-dialog"):
            yield Static(title, id="inspector-title", markup=False)
            with VerticalScroll(id="inspector-body"):
                yield Static(self._render_body(), id="inspector-content", markup=False)
            yield Static(
                " [ESC / ENTER / Q] Close inspector    [UP / DOWN] Scroll ",
                id="inspector-footer",
                markup=False,
            )

    def _build_title(self) -> str:
        d = self._details
        if d["kind"] == "host":
            label = f"{d['hostname']} ({d['ip']})" if d.get("hostname") else d["ip"]
            return f" DETAIL INSPECTOR :: HOST :: {label} "
        return f" DETAIL INSPECTOR :: PROCESS :: {d['name']} (PID {d.get('pid') or '?'}) "

    def _kv(self, doc: Text, key: str, value: str, value_style: str = C_TEXT) -> None:
        doc.append(f"{key:<18}", style=C_GRAY)
        doc.append(value + "\n", style=value_style)

    def _render_body(self) -> Text:
        d = self._details
        doc = Text()
        total = d["bytes_in"] + d["bytes_out"]

        if d["kind"] == "host":
            self._kv(doc, "Remote IP:", d["ip"], f"bold {C_TEXT}")
            host_label = d.get("hostname") or "(unresolved)"
            if d.get("hostname_source"):
                host_label += f"  [{d['hostname_source']}]"
            self._kv(doc, "Resolved Domain:", host_label, C_GREEN if d.get("hostname") else C_GRAY)
            scope = "LAN / Local" if d.get("lan") else "WAN / Internet"
            if d.get("unusual"):
                scope += "  [UNUSUAL OUTBOUND PORT]"
            self._kv(doc, "Classification:", scope, C_CRIMSON if d.get("unusual") else (C_AMBER if d.get("lan") else C_CYAN))
            self._kv(doc, "Interfaces:", ", ".join(d.get("ifaces") or ["-"]), C_TEXT)
            ports = [f"{p}/{n}" if n else p for p, n in d.get("ports") or ()]
            self._kv(doc, "Remote Ports:", ", ".join(ports) if ports else "-", C_CYAN)
            lports = [str(p) for p in (d.get("local_ports") or ())[:24]]
            self._kv(doc, "Local Ports:", ", ".join(lports) if lports else "-", C_GRAY)
            procs = ", ".join(d.get("procs") or ["unknown"])
            pids = ", ".join(str(p) for p in d.get("pids") or ()) or "-"
            self._kv(doc, "Owning Process:", f"{procs}   (PIDs: {pids})", C_TEXT)
            cmds = d.get("cmdlines") or []
            self._kv(doc, "Command Line:", cmds[0] if cmds else "-", C_TEXT)
            for extra_cmd in cmds[1:]:
                self._kv(doc, "", extra_cmd, C_GRAY)
        else:
            self._kv(doc, "Process Name:", d["name"], f"bold {C_GREEN}")
            pids = ", ".join(str(p) for p in d.get("pids") or ()) or str(d.get("pid") or "-")
            self._kv(doc, "Owning PID(s):", pids, C_TEXT)
            self._kv(doc, "Command Line:", d.get("cmdline") or "-", C_TEXT)
            self._kv(doc, "Active Flows:", str(d.get("active_flow_count", 0)), C_CYAN)
            self._kv(doc, "Interfaces:", ", ".join(d.get("ifaces") or ["-"]), C_TEXT)
            ports = [f"{p}/{n}" if n else p for p, n in d.get("ports") or ()]
            self._kv(doc, "Ports Used:", ", ".join(ports[:32]) if ports else "-", C_CYAN)
            hosts = d.get("hosts") or []
            self._kv(doc, "Remote IPs:", ", ".join(hosts[:16]) + (f" (+{len(hosts) - 16} more)" if len(hosts) > 16 else ""), C_TEXT)

        doc.append("\n")
        self._kv(doc, "Download (IN):", f"{fmt_bytes(d['bytes_in'])}  ({d['packets_in']:,} pkts)", C_GREEN)
        self._kv(doc, "Upload (OUT):", f"{fmt_bytes(d['bytes_out'])}  ({d['packets_out']:,} pkts)", C_CYAN)
        self._kv(doc, "Total Volume:", f"{fmt_bytes(total)}  ({d['packets_in'] + d['packets_out']:,} pkts)", f"bold {C_TEXT}")
        doc.append(f"{'IN / OUT Ratio:':<18}", style=C_GRAY)
        doc.append_text(_ratio_bar(d["bytes_in"], d["bytes_out"]))
        doc.append("\n")
        self._kv(doc, "First Seen:", f"{fmt_ts(d['first_seen'])}  ({fmt_age(d['first_seen'])})", C_GRAY)
        self._kv(doc, "Last Seen:", f"{fmt_ts(d['last_seen'])}  ({fmt_age(d['last_seen'])})", C_GRAY)

        flows = d.get("flows") or []
        if flows:
            doc.append("\nACTIVE FLOWS (top by bytes)\n", style=f"bold {C_GREEN}")
            doc.append(
                f"{'IFACE':<8} {'PROTO/PORT':<12} {'PEER / PROCESS':<32} {'DOWN':>10} {'UP':>10} {'PKTS':>8}\n",
                style=C_GRAY,
            )
            doc.append("-" * 86 + "\n", style=C_DIM)
            for f in flows[:15]:
                pp = f"{f['proto']}/{f['remote_port']}" if f["remote_port"] else f["proto"]
                peer = f["process_name"] if d["kind"] == "host" else (f["hostname"] or f["remote_ip"])
                pkts = f["packets_in"] + f["packets_out"]
                doc.append(f"{truncate(f['interface'], 8):<8} ", style=C_GRAY)
                doc.append(f"{truncate(pp, 12):<12} ", style=C_CRIMSON if f.get("unusual") else C_CYAN)
                doc.append(f"{truncate(peer, 32):<32} ", style=C_TEXT)
                doc.append(f"{fmt_bytes(f['bytes_in']):>10} ", style=C_GREEN)
                doc.append(f"{fmt_bytes(f['bytes_out']):>10} ", style=C_CYAN)
                doc.append(f"{pkts:>8,}\n", style=C_GRAY)
        return doc


# --------------------------------------------------------------------------------------
# Main Textual Application
# --------------------------------------------------------------------------------------


class NetWatcherApp(App[None]):
    """NetWatcher real-time hacker-style network traffic monitor."""

    TITLE = "NetWatcher"
    CSS_PATH = "styles.tcss"

    BINDINGS = [
        Binding("/", "focus_filter", "Filter"),
        Binding("enter", "inspect_selected", "Inspect"),
        Binding("i", "cycle_interface", "Interface"),
        Binding("v", "toggle_view", "Hosts/Procs"),
        Binding("p", "toggle_pause", "Pause"),
        Binding("c", "clear_display", "Clear"),
        Binding("e", "export_snapshot", "Export"),
        Binding("q", "quit", "Quit"),
        Binding("ctrl+c", "quit", "Quit", show=False, priority=True),
    ]

    def __init__(
        self,
        aggregator: Aggregator,
        exporter: Exporter,
        initial_interface: Optional[str] = None,
        on_shutdown: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__()
        self.aggregator = aggregator
        self.exporter = exporter
        self._on_shutdown = on_shutdown

        self._iface_filter: Optional[str] = initial_interface
        self._talker_mode: str = "hosts"  # "hosts" | "processes"
        self._paused: bool = False
        self._filter = TextFilter("")
        self._feed_seq: int = 0
        self._alert_seq: int = 0
        self._paused_skipped: int = 0
        self._row_keys: List[str] = []
        self._col_keys: List = []
        self._exporting: bool = False
        self._export_lock = threading.Lock()
        self._capture_error_notified: bool = False
        self._storage_error_last: str = ""

    def compose(self) -> ComposeResult:
        with Vertical(id="hud-bar"):
            yield Static(id="hud-row-1")
            yield Static(id="hud-row-2")

        with Horizontal(id="spark-strip"):
            with Vertical(id="spark-down-box", classes="spark-box"):
                yield Static(id="spark-down-hdr", classes="spark-header")
                yield Sparkline([0.0] * SPARK_LEN, id="spark-down")
            with Vertical(id="spark-up-box", classes="spark-box"):
                yield Static(id="spark-up-hdr", classes="spark-header")
                yield Sparkline([0.0] * SPARK_LEN, id="spark-up")

        with Horizontal(id="filter-bar"):
            yield Static("FILTER /", id="filter-prompt", markup=False)
            yield Input(
                placeholder="ip, host, proc, port, tcp/udp, in/out/lan  (Enter=apply, Esc=clear)",
                id="filter-input",
            )
            yield Static("[/] focus  [Esc] clear", id="filter-hint", markup=False)

        with Horizontal(id="workspace"):
            with Vertical(id="feed-pane", classes="pane"):
                yield Static(id="feed-header", classes="pane-header")
                yield RichLog(
                    id="feed-log",
                    max_lines=1000,
                    min_width=40,
                    wrap=False,
                    highlight=False,
                    markup=False,
                    auto_scroll=True,
                )
            with Vertical(id="talkers-pane", classes="pane"):
                yield Static(id="talkers-header", classes="pane-header")
                yield DataTable(id="talkers-table", cursor_type="row", zebra_stripes=True)

        yield Footer()

    def on_mount(self) -> None:
        self.register_theme(NETWATCHER_THEME)
        self.theme = "netwatcher"

        table = self.query_one("#talkers-table", DataTable)
        self._col_keys = list(
            table.add_columns("Host / Process", "Proto/Port", "Down", "Up", "Total", "Packets")
        )
        table.focus()

        self._refresh_tick()
        self.set_interval(REFRESH_INTERVAL, self._refresh_tick)

    def on_unmount(self) -> None:
        if self._on_shutdown is not None:
            try:
                self._on_shutdown()
            except Exception:
                log.exception("shutdown hook failed")

    # ------------------------------------------------------------------------------
    # Refresh tick (4 FPS)
    # ------------------------------------------------------------------------------
    def _refresh_tick(self) -> None:
        hud = self.aggregator.hud(self._iface_filter)
        self._render_hud(hud)
        self._render_sparklines(hud)
        self._render_feed(hud)
        self._render_talkers()
        self._surface_alerts(hud)

    def _render_hud(self, hud: dict) -> None:
        hud_box = self.query_one("#hud-bar", Vertical)
        hud_box.set_class(bool(hud["spike"]), "spike-active")

        row1 = Text(no_wrap=True)
        row1.append(" NETWATCHER ", style=f"bold #050805 on {C_GREEN}")
        row1.append("  IF:", style=C_GRAY)
        ifaces_txt = hud["iface"]
        if hud["iface"] == "ALL" and hud["primary"]:
            ifaces_txt = f"ALL ({','.join(hud['primary'][:3])})"
        row1.append(f" {ifaces_txt} ", style=f"bold {C_TEXT}")

        if hud["vpn"]:
            row1.append(f" VPN:{','.join(hud['vpn'][:2])} ", style=f"bold #050805 on {C_CYAN}")
            row1.append(" ", style=C_GRAY)

        row1.append("  DL ", style=C_GRAY)
        row1.append(f"{fmt_rate(hud['rate_down'])}", style=f"bold {C_GREEN}")
        row1.append(f" ({fmt_mbps(hud['rate_down'])})", style=C_GRAY)
        row1.append("  UL ", style=C_GRAY)
        row1.append(f"{fmt_rate(hud['rate_up'])}", style=f"bold {C_CYAN}")
        row1.append(f" ({fmt_mbps(hud['rate_up'])})", style=C_GRAY)

        row1.append("  ", style=C_GRAY)
        if hud["spike"]:
            info = hud.get("spike_info") or {}
            sdir = info.get("direction", "BW")
            row1.append(f" [!] SPIKE {sdir} ", style=f"bold #050805 on {C_CRIMSON}")
        elif hud["unusual_count"] > 0:
            row1.append(f" !PORTS:{hud['unusual_count']} ", style=f"bold #050805 on {C_AMBER}")
        else:
            row1.append(" NOMINAL ", style=f"bold {C_GREEN}")

        row2 = Text(no_wrap=True)
        row2.append(" SESSION ", style=C_GRAY)
        row2.append(f"IN {fmt_bytes(hud['total_down'])}", style=C_GREEN)
        row2.append(" / ", style=C_DIM)
        row2.append(f"OUT {fmt_bytes(hud['total_up'])}", style=C_CYAN)
        row2.append("  |  LAN ", style=C_GRAY)
        row2.append(fmt_bytes(hud["lan_bytes"]), style=C_AMBER)
        row2.append("  |  FLOWS ", style=C_GRAY)
        row2.append(f"{hud['flows']}", style=C_TEXT)
        row2.append("  PKTS ", style=C_GRAY)
        row2.append(f"{hud['packets']:,}", style=C_TEXT)
        row2.append("  DNS/SNI ", style=C_GRAY)
        row2.append(f"{hud['dns_answers']}/{hud['sni_names']}", style=C_TEXT)
        if hud["parse_errors"] or hud["kernel_drops"]:
            row2.append(f"  ERR:{hud['parse_errors']} DROP:{hud['kernel_drops']}", style=C_AMBER)
        rss_mb = hud["rss"] / (1024.0 * 1024.0)
        row2.append("  |  SELF ", style=C_GRAY)
        row2.append(f"{hud['cpu']:.1f}% CPU  {rss_mb:.1f} MB", style=C_GRAY)

        self.query_one("#hud-row-1", Static).update(row1)
        self.query_one("#hud-row-2", Static).update(row2)

    def _render_sparklines(self, hud: dict) -> None:
        h_down = pad_spark(hud["hist_down"])
        h_up = pad_spark(hud["hist_up"])
        peak_down = max(h_down) if h_down else 0.0
        peak_up = max(h_up) if h_up else 0.0

        dl_hdr = Text(no_wrap=True)
        dl_hdr.append("DOWNLINK (60s)  ", style=f"bold {C_GREEN}")
        dl_hdr.append(f"NOW {fmt_rate(hud['rate_down'])}", style=C_TEXT)
        dl_hdr.append(f"   PEAK {fmt_rate(peak_down)}", style=C_GRAY)
        self.query_one("#spark-down-hdr", Static).update(dl_hdr)
        self.query_one("#spark-down", Sparkline).data = h_down

        ul_hdr = Text(no_wrap=True)
        ul_hdr.append("UPLINK   (60s)  ", style=f"bold {C_CYAN}")
        ul_hdr.append(f"NOW {fmt_rate(hud['rate_up'])}", style=C_TEXT)
        ul_hdr.append(f"   PEAK {fmt_rate(peak_up)}", style=C_GRAY)
        self.query_one("#spark-up-hdr", Static).update(ul_hdr)
        self.query_one("#spark-up", Sparkline).data = h_up

    def _entry_matches(self, e: FeedEntry) -> bool:
        if self._iface_filter and e.iface != self._iface_filter:
            return False
        if self._filter and not self._filter.match_feed(e):
            return False
        return True

    def _render_feed(self, hud: dict) -> None:
        hdr = Text(no_wrap=True)
        hdr.append("LIVE TRAFFIC STREAM", style=f"bold {C_GREEN}")
        if self._paused:
            hdr.append(f"  [PAUSED +{self._paused_skipped}]", style=f"bold {C_AMBER}")
        if self._iface_filter:
            hdr.append(f"  IF:{self._iface_filter}", style=C_CYAN)
        if self._filter:
            hdr.append(f"  FLT:{truncate(self._filter.text, 24)}", style=C_AMBER)
        self.query_one("#feed-header", Static).update(hdr)

        cur_seq, entries, _overflow = self.aggregator.feed_since(self._feed_seq)
        if self._paused:
            self._paused_skipped = max(0, cur_seq - self._feed_seq)
            return

        self._feed_seq = cur_seq
        self._paused_skipped = 0
        if not entries:
            return

        matched = [e for e in entries if self._entry_matches(e)]
        if not matched:
            return
        if len(matched) > MAX_FEED_PER_TICK:
            matched = matched[-MAX_FEED_PER_TICK:]
        feed_log = self.query_one("#feed-log", RichLog)
        for entry in matched:
            feed_log.write(format_feed_line(entry))

    def _rebuild_feed(self) -> None:
        """Replay the bounded ring buffer through the current filter + interface."""
        feed_log = self.query_one("#feed-log", RichLog)
        feed_log.clear()
        cur_seq, entries, _ = self.aggregator.feed_since(0)
        self._feed_seq = cur_seq
        self._paused_skipped = 0
        matched = [e for e in entries if self._entry_matches(e)]
        for entry in matched[-MAX_FEED_PER_TICK:]:
            feed_log.write(format_feed_line(entry))

    def _render_talkers(self) -> None:
        mode_lbl = "HOSTS" if self._talker_mode == "hosts" else "PROCESSES"
        hdr = Text(no_wrap=True)
        hdr.append(f"TOP TALKERS :: {mode_lbl}", style=f"bold {C_CYAN}")
        if self._iface_filter:
            hdr.append(f"  [{self._iface_filter}]", style=C_AMBER)
        hdr.append("  [V] switch  [Enter] inspect", style=C_GRAY)
        self.query_one("#talkers-header", Static).update(hdr)

        rows = self.aggregator.top_talkers(
            self._talker_mode, self._iface_filter, self._filter if self._filter else None, limit=TALKER_LIMIT
        )
        table = self.query_one("#talkers-table", DataTable)

        selected_key: Optional[str] = None
        if self._row_keys and 0 <= table.cursor_row < len(self._row_keys):
            selected_key = self._row_keys[table.cursor_row]

        new_keys = [r["key"] for r in rows]
        formatted_rows = [self._format_talker_cells(r) for r in rows]

        if new_keys == self._row_keys and self._col_keys:
            for row_key, cells in zip(new_keys, formatted_rows):
                for col_key, val in zip(self._col_keys, cells):
                    table.update_cell(row_key, col_key, val, update_width=True)
            return

        saved_scroll_y = table.scroll_y
        table.clear(columns=False)
        for row_key, cells in zip(new_keys, formatted_rows):
            table.add_row(*cells, key=row_key)
        self._row_keys = new_keys

        if new_keys:
            if selected_key and selected_key in new_keys:
                idx = new_keys.index(selected_key)
            else:
                idx = min(max(0, table.cursor_row), len(new_keys) - 1)
            table.move_cursor(row=idx, animate=False, scroll=False)
            table.scroll_y = saved_scroll_y

    def _format_talker_cells(self, r: dict) -> Tuple[Text, Text, Text, Text, Text, Text]:
        label_style = C_CRIMSON if r.get("unusual") else (C_AMBER if r.get("lan") else C_TEXT)
        name_cell = Text(truncate(r["label"], 26), style=label_style, no_wrap=True)
        port_cell = Text(truncate(fmt_ports_summary(r["ports"]), 14), style=C_GRAY, no_wrap=True)
        down_cell = Text(fmt_bytes(r["bytes_in"]), style=C_GREEN, no_wrap=True, justify="right")
        up_cell = Text(fmt_bytes(r["bytes_out"]), style=C_CYAN, no_wrap=True, justify="right")
        tot_cell = Text(fmt_bytes(r["total"]), style=f"bold {C_TEXT}", no_wrap=True, justify="right")
        pkt_cell = Text(f"{r['packets']:,}", style=C_GRAY, no_wrap=True, justify="right")
        return name_cell, port_cell, down_cell, up_cell, tot_cell, pkt_cell

    def _surface_alerts(self, hud: dict) -> None:
        if hud["capture_error"] and not self._capture_error_notified:
            self._capture_error_notified = True
            self.notify(hud["capture_error"], title="Capture Error", severity="error", timeout=10)
        st_err = str((hud.get("storage") or {}).get("error") or "")
        if st_err and st_err != self._storage_error_last:
            self._storage_error_last = st_err
            self.notify(st_err, title="Storage Warning", severity="warning", timeout=8)
        elif not st_err:
            self._storage_error_last = ""

        alerts = self.aggregator.alerts_since(self._alert_seq)
        if alerts:
            self._alert_seq = alerts[-1].seq
            for alert in alerts[-2:]:
                sev = "error" if alert.kind == "spike" else "warning"
                self.notify(alert.message, title=alert.kind.upper(), severity=sev, timeout=5)

    # ------------------------------------------------------------------------------
    # Input / Filter events
    # ------------------------------------------------------------------------------
    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id != "filter-input":
            return
        self._filter = TextFilter(event.value)
        self.query_one("#filter-bar", Horizontal).set_class(bool(self._filter), "filter-active")
        self._rebuild_feed()
        self._render_talkers()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id != "filter-input":
            return
        self.query_one("#talkers-table", DataTable).focus()

    def on_key(self, event: events.Key) -> None:
        if event.key == "escape" and len(self.screen_stack) == 1:
            inp = self.query_one("#filter-input", Input)
            if inp.has_focus or inp.value:
                inp.value = ""
                self._filter = TextFilter("")
                self.query_one("#filter-bar", Horizontal).set_class(False, "filter-active")
                self.query_one("#talkers-table", DataTable).focus()
                self._rebuild_feed()
                self._render_talkers()
                event.stop()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "talkers-table" and event.row_key.value is not None:
            self._open_inspector(str(event.row_key.value))

    # ------------------------------------------------------------------------------
    # Actions (Keybindings)
    # ------------------------------------------------------------------------------
    def action_focus_filter(self) -> None:
        inp = self.query_one("#filter-input", Input)
        inp.focus()

    def action_inspect_selected(self) -> None:
        if self.query_one("#filter-input", Input).has_focus:
            return
        table = self.query_one("#talkers-table", DataTable)
        if not self._row_keys:
            self.notify("No talkers captured yet to inspect.", severity="information", timeout=3)
            return
        idx = min(max(0, table.cursor_row), len(self._row_keys) - 1)
        self._open_inspector(self._row_keys[idx])

    def _open_inspector(self, row_key: str) -> None:
        details = self.aggregator.inspect(row_key)
        if details is None:
            self.notify("Entry expired before inspection.", severity="warning", timeout=3)
            return
        self.push_screen(InspectorModal(details))

    def action_cycle_interface(self) -> None:
        ifaces = self.aggregator.interfaces()
        choices: List[Optional[str]] = [None] + ifaces
        try:
            pos = choices.index(self._iface_filter)
            self._iface_filter = choices[(pos + 1) % len(choices)]
        except ValueError:
            self._iface_filter = None
        label = self._iface_filter or "ALL"
        self.notify(f"Interface filter: {label}", title="Interface", timeout=2.5)
        self._rebuild_feed()
        self._refresh_tick()

    def action_toggle_view(self) -> None:
        self._talker_mode = "processes" if self._talker_mode == "hosts" else "hosts"
        self._row_keys = []
        self._render_talkers()
        self.notify(f"Top Talkers mode: {self._talker_mode.upper()}", title="View", timeout=2.5)

    def action_toggle_pause(self) -> None:
        self._paused = not self._paused
        if not self._paused:
            self._render_feed(self.aggregator.hud(self._iface_filter))
        state = "PAUSED (capture running)" if self._paused else "RESUMED"
        self.notify(f"Live feed {state}", title="Stream", timeout=2.5)

    def action_clear_display(self) -> None:
        self.aggregator.reset_display()
        self.query_one("#feed-log", RichLog).clear()
        self.query_one("#talkers-table", DataTable).clear(columns=False)
        self._row_keys = []
        self._paused_skipped = 0
        self._feed_seq = self.aggregator.hud(self._iface_filter)["feed_seq"]
        self._refresh_tick()
        self.notify("Live feed and session counters cleared.", title="Cleared", timeout=2.5)

    def action_export_snapshot(self) -> None:
        with self._export_lock:
            if self._exporting:
                self.notify("Export already in progress...", severity="information", timeout=2)
                return
            self._exporting = True
        snapshot = self.aggregator.export_snapshot()
        threading.Thread(
            target=self._export_worker, args=(snapshot,), name="nw-export", daemon=True
        ).start()

    def _export_worker(self, snapshot: dict) -> None:
        try:
            csv_path, json_path = self.exporter.export(snapshot)
            self.call_from_thread(self._on_export_done, csv_path, json_path, None)
        except Exception as exc:
            log.exception("snapshot export failed")
            self.call_from_thread(self._on_export_done, None, None, str(exc))
        finally:
            with self._export_lock:
                self._exporting = False

    def _on_export_done(self, csv_path: Optional[Path], json_path: Optional[Path], err: Optional[str]) -> None:
        if err is not None:
            self.notify(f"Export failed: {err}", title="Export Error", severity="error", timeout=6)
            return
        assert csv_path is not None and json_path is not None
        self.notify(
            f"Saved:\n  {csv_path}\n  {json_path}",
            title="Snapshot Exported",
            severity="information",
            timeout=6,
        )
