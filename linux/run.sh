#!/usr/bin/env bash
# NetWatcher smart launcher with TrueColor, user-ownership preservation, and
# clean privilege elevation (root / interactive sudo / GUI pkexec fallback).

set -uo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_BIN="$APP_DIR/venv/bin/python"

# Preserve terminal color capabilities and real user ownership before elevation.
export TERM="${TERM:-xterm-256color}"
export COLORTERM="truecolor"
export NETWATCHER_UID="${NETWATCHER_UID:-$(id -u)}"
export NETWATCHER_GID="${NETWATCHER_GID:-$(id -g)}"
export NETWATCHER_USER="${NETWATCHER_USER:-${USER:-$(id -un)}}"

pause_on_desktop_error() {
    local code="$1"
    if [[ "$code" -ne 0 && -t 0 && "${NETWATCHER_DESKTOP:-0}" == "1" ]]; then
        printf '\n\033[1;31m[NetWatcher exited with status %d]\033[0m\n' "$code" >&2
        read -n 1 -r -p "Press any key to close..." </dev/tty || true
        printf '\n' >&2
    fi
}

if [[ ! -x "$PYTHON_BIN" ]]; then
    printf '\033[1;31m[NetWatcher] Virtual environment not found at %s\033[0m\n' "$APP_DIR/venv" >&2
    printf 'Run %s/install.sh first to install dependencies.\n' "$APP_DIR" >&2
    pause_on_desktop_error 1
    exit 1
fi

has_polkit_agent() {
    pgrep -f 'polkit.*agent|polkit-gnome|polkit-kde|lxpolkit|lxqt-policykit|hyprpolkitagent|xfce-polkit|mate-polkit|pantheon-agent-polkit|ukui-polkit|sway-polkit' >/dev/null 2>&1
}

cd "$APP_DIR" || exit 1

EXIT_CODE=0

if [[ "$EUID" -eq 0 ]]; then
    "$PYTHON_BIN" -m app.main "$@"
    EXIT_CODE=$?
elif [[ -t 0 ]]; then
    # Interactive TTY: use sudo so minimal Arch WMs (Hyprland/Sway/i3) work
    # reliably even without a running Polkit GUI authentication agent.
    if ! sudo -n --preserve-env=TERM,COLORTERM,NETWATCHER_UID,NETWATCHER_GID,NETWATCHER_USER \
        "$PYTHON_BIN" -m app.main --version >/dev/null 2>&1; then
        printf '\033[38;2;0;255;65m╔══════════════════════════════════════════════════════════╗\033[0m\n'
        printf '\033[38;2;0;255;65m║  NETWATCHER // RAW AF_PACKET CAPTURE PRIVILEGE GATE      ║\033[0m\n'
        printf '\033[38;2;0;255;65m╚══════════════════════════════════════════════════════════╝\033[0m\n'
        printf '\033[38;2;90;122;95m  Authenticating with sudo for raw packet capture (CAP_NET_RAW)...\033[0m\n'
    fi
    sudo --preserve-env=TERM,COLORTERM,NETWATCHER_UID,NETWATCHER_GID,NETWATCHER_USER \
        "$PYTHON_BIN" -m app.main "$@"
    EXIT_CODE=$?
elif [[ -n "${DISPLAY:-}" || -n "${WAYLAND_DISPLAY:-}" ]] && command -v pkexec >/dev/null 2>&1 && has_polkit_agent; then
    pkexec env \
        TERM="$TERM" \
        COLORTERM="truecolor" \
        PYTHONPATH="$APP_DIR" \
        NETWATCHER_UID="$NETWATCHER_UID" \
        NETWATCHER_GID="$NETWATCHER_GID" \
        NETWATCHER_USER="$NETWATCHER_USER" \
        "$PYTHON_BIN" -m app.main "$@"
    EXIT_CODE=$?
else
    printf '[NetWatcher] Cannot elevate privileges: no interactive TTY and no active Polkit agent.\n' >&2
    printf 'Launch from a terminal emulator or run: %s/run.sh\n' "$APP_DIR" >&2
    EXIT_CODE=1
fi

pause_on_desktop_error "$EXIT_CODE"
exit "$EXIT_CODE"
