#!/usr/bin/env bash
# NetWatcher idempotent Arch Linux installer & .desktop launcher generator.
# Usage:
#   ./install.sh                  # Standard install (sudo password prompt on launch)
#   ./install.sh --passwordless   # Also install validated /etc/sudoers.d/netwatcher rule

set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_BIN="$APP_DIR/venv/bin/python"
PIP_BIN="$APP_DIR/venv/bin/pip"
DESKTOP_FILE="$APP_DIR/netwatcher.desktop"
APPLICATIONS_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/applications"

PASSWORDLESS=0

usage() {
    cat <<EOF
Usage: $(basename "$0") [--passwordless] [-h|--help]

Options:
  --passwordless   Install a restricted /etc/sudoers.d/netwatcher rule (validated
                   via visudo -cf) so the current user can launch NetWatcher without
                   typing a sudo password.
  -h, --help       Show this help message.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --passwordless)
            PASSWORDLESS=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            printf '[NetWatcher] Unknown option: %s\n' "$1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

if [[ "$EUID" -eq 0 ]]; then
    printf '[NetWatcher] Do not run install.sh as root.\n' >&2
    printf 'Run ./install.sh as your normal user; sudo will be invoked only when needed.\n' >&2
    exit 1
fi

GREEN='\033[38;2;0;255;65m'
CYAN='\033[38;2;0;240;255m'
AMBER='\033[38;2;255;184;0m'
GRAY='\033[38;2;90;122;95m'
RESET='\033[0m'

step() { printf "${GREEN}[+]${RESET} %s\n" "$1"; }
info() { printf "${CYAN}[i]${RESET} %s\n" "$1"; }
warn() { printf "${AMBER}[!]${RESET} %s\n" "$1" >&2; }

printf "${GREEN}============================================================${RESET}\n"
printf "${GREEN}  NETWATCHER // ARCH LINUX INSTALLER${RESET}\n"
printf "${GRAY}  APP_DIR: %s${RESET}\n" "$APP_DIR"
printf "${GREEN}============================================================${RESET}\n"

# 1. Install required Arch Linux packages
step "Installing system dependencies via pacman..."
if command -v pacman >/dev/null 2>&1; then
    sudo pacman -S --needed python polkit desktop-file-utils
    if ! pacman -Qi ttf-jetbrains-mono-nerd >/dev/null 2>&1; then
        info "Tip: for razor-sharp monospace rendering, consider installing:"
        info "     sudo pacman -S --needed ttf-jetbrains-mono-nerd"
    fi
else
    warn "pacman not found (not running on Arch Linux?). Skipping system package install."
    info "Ensure python3, python3-venv, polkit, and desktop-file-utils are installed."
fi

# 2. Create portable runtime directories
step "Creating data/ and logs/ directories..."
mkdir -p "$APP_DIR/data" "$APP_DIR/logs"

# 3. Create isolated venv (PEP 668 compliant) and install ONLY textual + psutil
step "Setting up isolated Python virtual environment in $APP_DIR/venv..."
SYS_PYTHON="$(command -v python || command -v python3)"
if [[ ! -x "$PYTHON_BIN" ]]; then
    "$SYS_PYTHON" -m venv "$APP_DIR/venv"
fi
"$PIP_BIN" install --upgrade pip >/dev/null 2>&1 || true
"$PIP_BIN" install --upgrade textual psutil

# 4. Auto-detect installed terminal emulator in priority order
detect_terminal_exec() {
    local run_cmd="$APP_DIR/run.sh"
    local term=""
    for candidate in kitty alacritty foot wezterm ghostty konsole gnome-terminal xfce4-terminal xterm; do
        if command -v "$candidate" >/dev/null 2>&1; then
            term="$candidate"
            break
        fi
    done

    case "$term" in
        kitty)
            printf 'kitty --title="NetWatcher" -e env NETWATCHER_DESKTOP=1 "%s"' "$run_cmd"
            ;;
        alacritty)
            printf 'alacritty --title "NetWatcher" -e env NETWATCHER_DESKTOP=1 "%s"' "$run_cmd"
            ;;
        foot)
            printf 'foot --title="NetWatcher" env NETWATCHER_DESKTOP=1 "%s"' "$run_cmd"
            ;;
        wezterm)
            printf 'wezterm start -- env NETWATCHER_DESKTOP=1 "%s"' "$run_cmd"
            ;;
        ghostty)
            printf 'ghostty --title="NetWatcher" -e env NETWATCHER_DESKTOP=1 "%s"' "$run_cmd"
            ;;
        konsole)
            printf 'konsole -e env NETWATCHER_DESKTOP=1 "%s"' "$run_cmd"
            ;;
        gnome-terminal)
            printf 'gnome-terminal --title="NetWatcher" -- env NETWATCHER_DESKTOP=1 "%s"' "$run_cmd"
            ;;
        xfce4-terminal)
            printf 'xfce4-terminal --title="NetWatcher" -x env NETWATCHER_DESKTOP=1 "%s"' "$run_cmd"
            ;;
        xterm)
            printf 'xterm -T "NetWatcher" -e env NETWATCHER_DESKTOP=1 "%s"' "$run_cmd"
            ;;
        *)
            printf ''
            ;;
    esac
}

step "Detecting terminal emulator for desktop launcher..."
EXEC_LINE="$(detect_terminal_exec)"
DESKTOP_TERMINAL="false"
if [[ -n "$EXEC_LINE" ]]; then
    DETECTED_TERM="${EXEC_LINE%% *}"
    info "Detected terminal emulator: $DETECTED_TERM"
else
    warn "None of (kitty, alacritty, foot, wezterm, ghostty, konsole, gnome-terminal, xfce4-terminal, xterm) found."
    warn "Falling back to Terminal=true in netwatcher.desktop."
    EXEC_LINE="env NETWATCHER_DESKTOP=1 \"$APP_DIR/run.sh\""
    DESKTOP_TERMINAL="true"
fi

# 5. Generate netwatcher.desktop dynamically using resolved $APP_DIR
step "Generating $DESKTOP_FILE..."
cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Version=1.0
Type=Application
Name=NetWatcher
Comment=Real-Time Hacker-Style Network Traffic Monitor
Exec=${EXEC_LINE}
Path=${APP_DIR}
Icon=utilities-system-monitor
Terminal=${DESKTOP_TERMINAL}
Categories=System;Network;Monitor;
Keywords=network;traffic;monitor;packet;sniffer;bandwidth;
StartupNotify=false
EOF

# 6. Mark scripts and .desktop launcher executable
step "Setting executable permissions..."
chmod +x "$APP_DIR/run.sh" "$APP_DIR/install.sh" "$DESKTOP_FILE"

# 7. Validate desktop file and symlink into user's applications directory
step "Validating netwatcher.desktop and linking into $APPLICATIONS_DIR..."
if command -v desktop-file-validate >/dev/null 2>&1; then
    desktop-file-validate "$DESKTOP_FILE"
    info "desktop-file-validate passed."
else
    warn "desktop-file-validate not found; skipping validation."
fi

mkdir -p "$APPLICATIONS_DIR"
ln -sfn "$DESKTOP_FILE" "$APPLICATIONS_DIR/netwatcher.desktop"
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$APPLICATIONS_DIR" >/dev/null 2>&1 || true
fi

# 8. Optional --passwordless sudoers setup (strictly scoped & visudo-validated)
if [[ "$PASSWORDLESS" -eq 1 ]]; then
    step "Configuring passwordless sudoers rule for current user..."
    TARGET_USER="$(id -un)"
    # Escape any spaces or sudoers metacharacters in the resolved python path
    ESCAPED_PYTHON="$(printf '%s' "$PYTHON_BIN" | sed 's/[\\[:space:],:=]/\\&/g')"
    TMP_SUDOERS="$(mktemp /tmp/netwatcher-sudoers.XXXXXX)"
    trap 'rm -f "${TMP_SUDOERS:-}"' EXIT

    cat > "$TMP_SUDOERS" <<EOF
# NetWatcher passwordless elevation rule (generated by install.sh)
# Grants ONLY ${TARGET_USER} permission to launch NetWatcher with preserved
# terminal color and real user ownership environment variables.
Defaults:${TARGET_USER} env_keep += "TERM COLORTERM NETWATCHER_UID NETWATCHER_GID NETWATCHER_USER"
${TARGET_USER} ALL=(root) NOPASSWD: ${ESCAPED_PYTHON} -m app.main, ${ESCAPED_PYTHON} -m app.main *
EOF

    chmod 0440 "$TMP_SUDOERS"
    if sudo visudo -cf "$TMP_SUDOERS"; then
        sudo install -m 0440 -o root -g root "$TMP_SUDOERS" /etc/sudoers.d/netwatcher
        info "Installed validated /etc/sudoers.d/netwatcher (mode 0440)."
    else
        warn "visudo validation failed! Refusing to install /etc/sudoers.d/netwatcher."
        exit 1
    fi
    rm -f "$TMP_SUDOERS"
    trap - EXIT
fi

printf "\n${GREEN}[✓] NetWatcher installation complete.${RESET}\n"
printf "${GRAY}    Launch from terminal : %s/run.sh${RESET}\n" "$APP_DIR"
printf "${GRAY}    Desktop launcher     : %s${RESET}\n" "$DESKTOP_FILE"
printf "${GRAY}    App menu symlink     : %s/netwatcher.desktop${RESET}\n" "$APPLICATIONS_DIR"
