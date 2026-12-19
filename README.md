# NetWatcher (`watchermish`)

**NetWatcher** is a self-contained, real-time, cyberpunk-styled network traffic monitor for **Arch Linux** and **Windows 10 / 11**. It watches every packet entering and leaving your machine using **native OS raw sockets** and pure Python `struct.unpack` dissectors — **no Scapy, no libpcap, and no Npcap driver required**.

---

## Key Features

- **Zero External Packet Capture Drivers**
  - **Arch Linux (`linux/`):** Native `AF_PACKET` (`SOCK_RAW`, `ETH_P_ALL`) kernel socket with 4 MB `SO_RCVBUF`, Ethernet + 802.1Q VLAN stripping, raw-IP VPN support (`ARPHRD_NONE` for WireGuard `wg*` / OpenVPN `tun*`), and kernel-authoritative direction via `sll_pkttype` (`IN` / `OUT` / `BCAST` / `MCAST`).
  - **Windows 10/11 (`windows/`):** Native Winsock2 `SIO_RCVALL` raw sockets (`AF_INET` + `AF_INET6`) multiplexed across all active adapters with 5-second hot-plug NIC/VPN rescanning and guaranteed `RCVALL_OFF` cleanup on shutdown.
- **Ground-Truth Bandwidth Tracking:** 1-second `psutil.net_io_counters(pernic=True)` polling ensures multi-gigabit bursts never undercount, while deduplicating VPN tunnels and virtual bridges (`docker0`, `vEthernet`, WSL) from the primary `"ALL"` total.
- **Passive Hostname Resolution (Zero Extra Packets):**
  - **Passive DNS Sniffer:** Inspects UDP/53 & 5353 responses (`QR == 1`) with loop-guarded `0xC0` pointer decompression to cache `A` and `AAAA` records (`ip -> domain`, LRU max 4096).
  - **Passive TLS SNI Extractor:** Extracts `server_name` (extension `0x0000`) from outbound TCP/443 TLS ClientHellos — including multi-segment post-quantum ClientHellos — so domains resolve **even when DNS-over-HTTPS (DoH) is enabled**.
  - **Optional Background Reverse DNS:** Bounded, strict-timeout worker thread (never blocks capture or UI).
- **Async Process Attribution:** Background daemon refreshes `psutil.net_connections(kind="inet")` every 1.5 s into a lock-free copy-on-write lookup table with a 10 s TTL cache so brief sockets still attribute to their owning PID, binary name, and full command line.
- **Bounded Memory for 24/7 Operation:** Fixed-size ring buffers (`deque(maxlen=1000)` feed, `deque(maxlen=60)` sparklines), bounded LRU caches (4096 entries), and idle flow eviction above 5000 active flows (flushing deltas before retiring).
- **Spike & Anomaly Detection:** Tracks a 10-second rolling throughput average and flags crimson bandwidth spikes (`> 2.5x` rolling average above a 1 MB/s floor) plus unusual outbound ports to public hosts.
- **SQLite WAL Persistence & Atomic Exports:** Batched 10-second flow delta flushes (never per-packet writes) to `data/traffic.db` in WAL mode, plus instant non-blocking CSV + JSON snapshots to `logs/`. Automatically restores normal user ownership (`chown` on Linux, `icacls` by user SID on Windows) so root/Admin elevation never locks you out of your own logs or database.
- **Modern Hacker-Style TUI (Textual):** Void-black (`#050805`), phosphor-green (`#00ff41` IN), electric-cyan (`#00f0ff` OUT), amber (`#ffb800` LAN/warnings), and crimson-magenta (`#ff2a6d` spikes/alerts), hard-capped at **4 FPS** (`0.25s`) for ultra-low CPU usage and zero flicker.

---

## Repository Contents & Quick Downloads

| Path | Description |
|---|---|
| [`NetWatcher.zip`](NetWatcher.zip) | Ready-to-extract portable bundle for **Arch Linux** (includes executable permissions on `install.sh` and `run.sh`). |
| [`NetWatcher-Windows.zip`](NetWatcher-Windows.zip) | Ready-to-extract portable bundle for **Windows 10 / 11** (CRLF `.ps1` & `.bat` scripts). |
| [`linux/`](linux/) | Complete unpacked source tree for the **Arch Linux** edition. |
| [`windows/`](windows/) | Complete unpacked source tree for the **Windows 10 / 11** edition. |

---

## Architecture Overview

```text
  [Kernel Raw Socket]         [psutil 1s Poller]       [psutil 1.5s Mapper]
  AF_PACKET (Linux) /         Ground-truth NIC         (proto, local_port)
  SIO_RCVALL (Windows)        DL/UL rates & totals      -> (pid, name, cmdline)
         │                            │                         │
         ▼                            │                         │
   struct.unpack L2/L3/L4             │                         │
   + Passive DNS & TLS SNI            │                         │
         │                            │                         │
         └──────────────┬─────────────┴─────────────────────────┘
                        ▼
               [Thread-Safe Aggregator]  (threading.Lock, in-memory only)
               • Feed ring buffer (1000) • 60s sparkline history
               • Active flows (cap 5000) • Spike & unusual-port alerts
                 │                                      │
                 ▼ (every 0.25s, 4 FPS)                 ▼ (every 10s + shutdown)
         [Textual Cyberpunk TUI]               [StorageWorker -> SQLite WAL]
         • HUD + VPN badge                     • data/traffic.db (sessions, flows)
         • Dual 60s Sparklines                 • Async CSV/JSON -> logs/
         • Live Stream + Top Talkers           • User chown (Linux) / icacls (Win)
         • Filter + Detail Inspector Modal
```

---

## Detailed File-by-File Description

### Arch Linux Edition (`linux/`)

| File | Role & Implementation Details |
|---|---|
| [`linux/app/__init__.py`](linux/app/__init__.py) | Package metadata (`__version__`, `__app_name__`) and dynamic path resolution (`APP_DIR`, `DATA_DIR`, `LOGS_DIR`, `DEFAULT_DB_PATH`) computed from `Path(__file__).resolve()` so the folder is 100% portable with no hardcoded usernames or home directories. |
| [`linux/app/main.py`](linux/app/main.py) | CLI entry point (`--interface`, `--include-loopback`, `--db-path`, `--no-rdns`, `--version`). Checks root (`euid == 0`) or effective `CAP_NET_RAW` bit 13 in `/proc/self/status`, opens the raw socket *before* switching to the Textual alternate screen, saves/restores TTY `termios` state, and wires `SIGINT`/`SIGTERM` handlers for ordered thread shutdown, final SQLite delta flush, and `chown`. |
| [`linux/app/capture.py`](linux/app/capture.py) | Core capture engine: (1) `PacketSniffer` opens `AF_PACKET` (`SOCK_RAW`, `ETH_P_ALL`) with 4 MB `SO_RCVBUF` (`SO_RCVBUFFORCE` fallback) and `0.5s` timeout; (2) `parse_frame` handles Ethernet (`ARPHRD_ETHER`), 802.1Q/QinQ VLAN tags, raw-IP VPN interfaces (`ARPHRD_NONE`: `wg*`/`tun*`), and maps `pkttype` directly to `IN`/`OUT`/`BCAST`/`MCAST`; (3) bounds-checked `struct.unpack` dissectors for IPv4 (dynamic IHL + TSO handling), IPv6 (with extension header walk), TCP (SYN/ACK/FIN/RST/PSH), UDP, ICMP/ICMPv6, and ARP; (4) `parse_dns_answers` (loop-guarded `0xC0` pointer decompression, A/AAAA), `parse_tls_sni` + `TLSClientHelloAssembler` (multi-segment PQ ClientHello reassembly), bounded `LRUCache` (4096), and deadline-enforced `ReverseDNSWorker`; (5) `BandwidthPoller` polling `psutil.net_io_counters(pernic=True)` every 1 s. |
| [`linux/app/process_map.py`](linux/app/process_map.py) | Background daemon (`ProcessMapper`) refreshing `psutil.net_connections(kind="inet")` every 1.5 s. Resolves PID name & command line via `psutil.Process(pid)` (safely catching `NoSuchProcess`, `AccessDenied`, `ZombieProcess`), publishes an immutable copy-on-write lookup dictionary `(proto, local_port) -> ProcInfo(pid, name, cmdline)` for lock-free capture-thread reads, retains entries for a 10 s TTL, and falls back to `ProcInfo(0, "unknown", "")`. |
| [`linux/app/aggregator.py`](linux/app/aggregator.py) | Lock-protected shared state store (`Aggregator`): maintains the 1000-entry live `FeedEntry` ring buffer, 60-second per-NIC and aggregate throughput histories, active flows keyed by `(remote_ip, remote_port, proto, process_name)` capped at 5000 (retiring oldest idle flows to storage), per-host & per-process aggregates, provisional `"unknown"` flow merging once attributed, 10-second moving-average spike detection (`> 2.5x` above 1 MB/s floor), unusual outbound port alerts, live `TextFilter`, and self-telemetry (parse errors, kernel drops via `PACKET_STATISTICS`, CPU%, RSS MB). |
| [`linux/app/storage.py`](linux/app/storage.py) | Single-thread SQLite WAL engine (`Storage` + `StorageWorker`) with `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;` and normalized `sessions` + `flows` tables. Flushes flow deltas every 10 s and on graceful shutdown, prunes rows older than 30 days, and checkpoints WAL on close. Includes atomic CSV + JSON snapshot `Exporter` (`logs/netwatcher_YYYY-MM-DD_HHMMSS.{csv,json}`) and `fix_ownership()` reading `NETWATCHER_UID`/`NETWATCHER_GID` (or `SUDO_UID`/`PKEXEC_UID`) to `os.chown()` `data/`, `logs/`, `traffic.db` (`-wal`/`-shm`), and all exports back to the normal user. |
| [`linux/app/ui/__init__.py`](linux/app/ui/__init__.py) | Exports `NetWatcherApp` from the `app.ui` package. |
| [`linux/app/ui/dashboard.py`](linux/app/ui/dashboard.py) | Textual 8 TUI (`NetWatcherApp`) and Detail Inspector (`InspectorModal`), hard-capped at 4 FPS (`0.25s`). Renders the 2-row telemetry HUD (active interfaces, VPN badge, auto-scaled Down/Up + Mbps, session totals, LAN bucket, flows, packets, DNS/SNI hit counts, spike status, self CPU/RAM), side-by-side 60 s Down/Up `Sparkline`s with peak labels, color-coded `RichLog` stream (`HH:MM:SS [IN/OUT] PROC -> HOST/IP:PORT PROTO SIZE`), sortable `DataTable` of Top Talkers (Hosts / Processes modes), live filter input, and background-thread snapshot exporter with Toast notifications. All untrusted text uses `rich.text.Text` and `markup=False` to prevent markup injection. |
| [`linux/app/ui/styles.tcss`](linux/app/ui/styles.tcss) | Cyberpunk/phosphor Textual stylesheet defining void black (`#050805`), dark surfaces (`#0a110a`), phosphor borders (`#14331a`), matrix green (`#00ff41`), electric cyan (`#00f0ff`), amber (`#ffb800`), crimson-magenta (`#ff2a6d`), muted phosphor gray (`#5a7a5f`), sparkline gradients, spike-alert HUD borders, and modal overlay styling. |
| [`linux/run.sh`](linux/run.sh) | Smart privilege launcher resolving `APP_DIR` dynamically. Preserves `TERM`, `COLORTERM=truecolor`, `NETWATCHER_UID`, `NETWATCHER_GID`, and `NETWATCHER_USER`. Runs directly when `EUID == 0`, uses `sudo --preserve-env=...` on interactive TTYs (reliable on Hyprland/Sway/i3 without a Polkit GUI agent), falls back to `pkexec env ...` when a Polkit agent is running in a GUI session, and pauses on non-zero exit when launched from `.desktop` so tracebacks remain readable. |
| [`linux/install.sh`](linux/install.sh) | Idempotent Arch Linux setup script: installs `python polkit desktop-file-utils` via `pacman -S --needed`, creates `data/` and `logs/`, builds an isolated PEP 668-compliant `venv/` with **only** `textual` and `psutil`, auto-detects installed terminals (`kitty`, `alacritty`, `foot`, `wezterm`, `ghostty`, `konsole`, `gnome-terminal`, `xfce4-terminal`, `xterm`) with exact `Exec=` flags, dynamically generates and validates `netwatcher.desktop` via `desktop-file-validate`, symlinks it to `~/.local/share/applications/netwatcher.desktop`, and supports `--passwordless` to install a `visudo -cf`-validated `/etc/sudoers.d/netwatcher` rule (`0440`). |

### Windows 10 / 11 Edition (`windows/`)

| File | Role & Implementation Details |
|---|---|
| [`windows/app/__init__.py`](windows/app/__init__.py) | Package metadata and dynamic `APP_DIR`/`DATA_DIR`/`LOGS_DIR`/`DEFAULT_DB_PATH` resolution (portable to any drive or user folder). |
| [`windows/app/main.py`](windows/app/main.py) | Windows CLI entry point (`--interface`, `--include-loopback`, `--db-path`, `--no-rdns`, `--list-interfaces`, `--version`). Verifies elevation via `ctypes.windll.shell32.IsUserAnAdmin()`, enables UTF-8 console codepage (`65001`) + Win32 `ENABLE_VIRTUAL_TERMINAL_PROCESSING` for 24-bit TrueColor, saves/restores console modes, and registers `SIGINT`, `SIGTERM`, `SIGBREAK`, and Win32 `SetConsoleCtrlHandler` (`CTRL_CLOSE_EVENT`) so closing the terminal still disables `SIO_RCVALL` and flushes SQLite cleanly. |
| [`windows/app/capture.py`](windows/app/capture.py) | Native Winsock2 raw packet sniffer (`PacketSniffer`) using `SIO_RCVALL` (`RCVALL_ON`/`RCVALL_OFF`) on `AF_INET` and `AF_INET6` sockets across all active UP adapters via `select.select` (avoiding empty-list `WinError 10022`). Automatically classifies `IN`/`OUT`/`BCAST`/`MCAST` from each adapter's local unicast IPs and computed subnet broadcast, hot-rescans adapters every 5 s as Wi-Fi/VPN tunnels connect or disconnect, detects Windows VPN adapters (`WireGuard`, `Wintun`, `OpenVPN`, `Tailscale`, `NordLynx`, `Proton`, `Mullvad`, `ZeroTier`, `AnyConnect`, `GlobalProtect`) and deduplicates virtual switches (`vEthernet`, WSL, Hyper-V, Docker, VMware, VirtualBox), and runs the same pure-`struct` IPv4/IPv6/TCP/UDP/ICMP, passive DNS, and multi-segment TLS SNI parsers + 1 s `BandwidthPoller`. |
| [`windows/app/process_map.py`](windows/app/process_map.py) | Background 1.5 s `psutil.net_connections(kind="inet")` mapper backed by Windows `GetExtendedTcpTable`/`GetExtendedUdpTable`, with lock-free copy-on-write lookups, 10 s TTL cache, and dedicated handling for Windows PID 4 (`System` kernel networking). |
| [`windows/app/aggregator.py`](windows/app/aggregator.py) | Same bounded lock-protected flow/host/process aggregator, 10 s moving-average spike detector, unusual outbound port detector (ephemeral ports `>= 49152` on Windows UDP), `TextFilter`, and telemetry tracking including active open capture sockets. |
| [`windows/app/storage.py`](windows/app/storage.py) | Same SQLite WAL persistence (`Storage` + `StorageWorker`) and atomic CSV/JSON `Exporter`, using Windows-native `icacls` (`CREATE_NO_WINDOW`, locale-independent `*<SID>:(OI)(CI)F` from `NETWATCHER_USER_SID`) so standard users always keep Full Control over `data\traffic.db` and `logs\` exports created under UAC elevation. |
| [`windows/app/ui/__init__.py`](windows/app/ui/__init__.py) | Exports `NetWatcherApp` from `app.ui`. |
| [`windows/app/ui/dashboard.py`](windows/app/ui/dashboard.py) | Identical 4 FPS Textual cyberpunk TUI dashboard and `InspectorModal`, adapted to cleanly truncate long Windows adapter names (e.g., `WireGuard Tunnel`, `vEthernet (WSL)`) without pushing live rate metrics off screen. |
| [`windows/app/ui/styles.tcss`](windows/app/ui/styles.tcss) | Identical void-black / phosphor-green / electric-cyan / amber / crimson Textual CSS stylesheet. |
| [`windows/run.ps1`](windows/run.ps1) | Smart PowerShell launcher resolving `$PSScriptRoot` dynamically, exporting `COLORTERM=truecolor`, `PYTHONUTF8=1`, `NETWATCHER_USER`, and `NETWATCHER_USER_SID` *before* UAC elevation. Runs directly when already Administrator, triggers the `\NetWatcher\LaunchElevated` Scheduled Task if installed via `-Passwordless`, or elevates via `Start-Process -Verb RunAs` into Windows Terminal (`wt.exe`), WezTerm, Alacritty, `pwsh.exe`, or `powershell.exe`. Pauses on non-zero exit when launched via shortcut (`-Desktop`). |
| [`windows/run.bat`](windows/run.bat) | Double-clickable `cmd.exe` wrapper invoking `run.ps1` with `-NoProfile -ExecutionPolicy Bypass` so users never hit PowerShell's default script execution policy block. |
| [`windows/install.ps1`](windows/install.ps1) | Idempotent Windows 10/11 installer: verifies Python 3.10+ (with `winget` hint if missing), creates `data\` and `logs\`, builds isolated `venv\` with **only** `textual` and `psutil`, auto-detects the best terminal (`wt.exe`, `wezterm-gui.exe`, `alacritty.exe`, `pwsh.exe`, `powershell.exe`), generates clickable `NetWatcher.lnk` shortcuts in the app folder, Desktop, and Start Menu (setting the MS-SHLLINK `RunAs` flag `0x20` for clean single-UAC launch), and supports `-Passwordless` to register a strictly scoped Windows Scheduled Task (`\NetWatcher\LaunchElevated`, `RunLevel Highest`, `Interactive`) for zero-UAC launching. |
| [`windows/install.bat`](windows/install.bat) | Double-clickable wrapper around `install.ps1` that bypasses ExecutionPolicy and pauses on completion so installation output stays visible. |

---

## How to Use — Arch Linux

### 1. Download / Clone & Install

**Option A — Using `NetWatcher.zip`:**
```bash
unzip NetWatcher.zip -d ~
cd ~/NetWatcher
./install.sh                  # Standard install (sudo prompt on launch)
# OR:
./install.sh --passwordless   # Also install validated /etc/sudoers.d/netwatcher (0440)
```

**Option B — Cloning this repository:**
```bash
git clone https://github.com/mishkatresearcher/watchermish.git
cp -r watchermish/linux ~/NetWatcher
cd ~/NetWatcher
chmod +x install.sh run.sh
./install.sh                  # or ./install.sh --passwordless
```

*(Optional crisp monospace font: `sudo pacman -S --needed ttf-jetbrains-mono-nerd`)*

### 2. Launch on Arch Linux

- **Terminal:**
  ```bash
  ~/NetWatcher/run.sh
  # Optional CLI arguments:
  ~/NetWatcher/run.sh --interface wlan0
  ~/NetWatcher/run.sh --include-loopback
  ~/NetWatcher/run.sh --db-path ~/NetWatcher/data/custom.db
  ```
- **Desktop / File Manager:** Double-click `~/NetWatcher/netwatcher.desktop`.
- **App Launcher (`rofi`, `wofi`, `fuzzel`, KDE, GNOME):** Search for **NetWatcher** (symlinked to `~/.local/share/applications/netwatcher.desktop`).

### 3. Verify on Arch Linux (in a second terminal while running)

```bash
# Confirm non-root launch fails cleanly with exit code 1
~/NetWatcher/venv/bin/python -m app.main; echo "Exit: $?"

# Generate DNS + HTTPS (TLS SNI) traffic to confirm passive hostname & process attribution
curl -fsS -o /dev/null https://archlinux.org/
curl -fsS -o /dev/null https://github.com/

# Confirm files created while running as root are owned by your user (not root)
stat -c '%U:%G %a %n' ~/NetWatcher/data/traffic.db ~/NetWatcher/logs/netwatcher_*.{csv,json}

# Confirm SQLite WAL mode and persisted rows
sqlite3 ~/NetWatcher/data/traffic.db "PRAGMA journal_mode; SELECT COUNT(*) FROM sessions; SELECT COUNT(*) FROM flows;"
```

---

## How to Use — Windows 10 / 11

### 1. Download / Clone & Install

**Option A — Using `NetWatcher-Windows.zip`:**
1. Download and extract `NetWatcher-Windows.zip` anywhere (e.g. `C:\Users\<You>\NetWatcher-Windows\`).
2. Double-click **`install.bat`** (standard install with UAC prompt on launch), **or** open PowerShell in that folder:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\install.ps1

   # Optional: register UAC-free elevated Scheduled Task (\NetWatcher\LaunchElevated)
   powershell -ExecutionPolicy Bypass -File .\install.ps1 -Passwordless
   ```

**Option B — Cloning this repository:**
```powershell
git clone https://github.com/mishkatresearcher/watchermish.git
Copy-Item -Recurse .\watchermish\windows "$env:USERPROFILE\NetWatcher-Windows"
cd "$env:USERPROFILE\NetWatcher-Windows"
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

*(Optional for crisp 24-bit TrueColor rendering: `winget install --id Microsoft.WindowsTerminal -e` and `winget install --id DEVCOM.JetBrainsMonoNerdFont -e`)*

### 2. Launch on Windows

- **One-Click Shortcut:** Double-click **`NetWatcher.lnk`** in the folder, on your **Desktop**, or from the **Start Menu**.
- **Terminal / Command Prompt:**
  ```powershell
  .\run.bat
  # Optional CLI arguments:
  .\run.bat --list-interfaces
  .\run.bat --interface "Wi-Fi"
  .\run.bat --include-loopback
  ```

### 3. Verify on Windows (in a second PowerShell window while running)

```powershell
# Confirm non-admin launch fails cleanly with exit code 1
.\venv\Scripts\python.exe -m app.main; "Exit code: $LASTEXITCODE"

# Generate live HTTPS (TLS SNI) + DNS traffic (shows curl.exe -> github.com:443)
curl.exe -fsS -o NUL https://github.com/
curl.exe -fsS -o NUL https://www.microsoft.com/

# Confirm SQLite WAL mode, exported snapshots, and user Full Control ACLs
.\venv\Scripts\python.exe -c "import sqlite3; c=sqlite3.connect(r'data\traffic.db'); print(c.execute('PRAGMA journal_mode').fetchone(), c.execute('SELECT COUNT(*) FROM sessions').fetchone(), c.execute('SELECT COUNT(*) FROM flows').fetchone())"
Get-ChildItem .\logs\netwatcher_*
icacls .\data\traffic.db
```

> **Windows Firewall Note:** Winsock `SIO_RCVALL` captures outbound traffic and inbound traffic permitted by Windows Defender Firewall. Even if an unsolicited inbound packet is dropped by Windows Firewall before reaching the raw socket, the 1-second `psutil` ground-truth NIC counters still display exact wire throughput.

---

## Interactive TUI Controls & Keybindings

| Key | Action |
|---|---|
| `/` | Focus the live filter bar (space-separated AND terms over IP, hostname, process, port, protocol, interface, or direction tokens `in` / `out` / `bcast` / `mcast` / `lan`). Press `Enter` to apply & return focus to the table, or `Esc` to clear. |
| `Enter` | Open the **Detail Inspector Modal** for the highlighted Top Talker row (shows IP, resolved domain + source `[TLS-SNI]`/`[DNS]`/`[rDNS]`, remote & local ports, owning process/PIDs, full command line, IN/OUT ratio bar, first/last seen, and top active flows). |
| `I` | Cycle interface/adapter filter (`ALL` → each active NIC / VPN tunnel). |
| `V` | Toggle Top Talkers table between **Hosts** and **Processes** views. |
| `P` | Pause / Resume Live Traffic Stream scrolling (background packet capture continues uninterrupted). |
| `C` | Clear the live feed and reset session display counters (unflushed deltas are preserved for SQLite). |
| `E` | Export an instant snapshot (`logs/netwatcher_YYYY-MM-DD_HHMMSS.csv` + `.json`) on a background thread and show a Toast notification with the saved paths. |
| `Q` / `Ctrl+C` | Graceful shutdown: stops capture (`RCVALL_OFF` on Windows), flushes final SQLite deltas, applies user file permissions, and restores terminal state cleanly. |

---

## CLI Options Reference

| Flag | Platforms | Description |
|---|---|---|
| `-i`, `--interface NAME` | Linux & Windows | Capture only on the named interface/adapter (repeatable or comma-separated, e.g., `--interface wlan0,wg0` or `--interface "Wi-Fi"`). |
| `--include-loopback` | Linux & Windows | Include loopback (`lo` / `Loopback Pseudo-Interface`) traffic (excluded by default). |
| `--db-path PATH` | Linux & Windows | Custom path for the SQLite WAL database (default: `<APP_DIR>/data/traffic.db`). |
| `--no-rdns` | Linux & Windows | Disable background reverse-DNS PTR lookups and rely exclusively on passive DNS + TLS SNI. |
| `--list-interfaces` | Windows | Print all detected Windows network adapters, UP/DOWN status, VPN/LOOP flags, and IP addresses, then exit. |
| `--version` | Linux & Windows | Print NetWatcher version and exit. |

---

## SQLite Database Schema (`data/traffic.db`)

- **`sessions`**: `(id, started_at, ended_at, total_bytes_in, total_bytes_out, interfaces)`
- **`flows`**: `(id, session_id, timestamp, interface, remote_ip, hostname, remote_port, proto, process_name, pid, bytes_in, bytes_out, packets_in, packets_out)`

Snapshots exported via `E` are written atomically to `logs/netwatcher_YYYY-MM-DD_HHMMSS.csv` (flat flow table) and `logs/netwatcher_YYYY-MM-DD_HHMMSS.json` (complete metadata, per-interface rates, flows, hosts, processes, and spike/port alerts).
