#!/usr/bin/env bash
# Torrent Guard installer for Omarchy / Arch Linux.
#
#   ./install.sh            install everything (asks before using sudo)
#   ./install.sh --yes      no questions
#   ./install.sh --no-deps  only install the launcher (packages are already set up)
#   ./install.sh --no-pull  skip pre-downloading the container images
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"

YES=0 DEPS=1 PULL=1
for arg in "$@"; do
  case "$arg" in
    -y|--yes) YES=1 ;;
    --no-deps) DEPS=0 ;;
    --no-pull) PULL=0 ;;
    -h|--help) sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $arg (see --help)" >&2; exit 2 ;;
  esac
done

if [[ -t 1 ]]; then B=$'\e[1m' G=$'\e[32m' Y=$'\e[33m' R=$'\e[31m' D=$'\e[2m' N=$'\e[0m'; else B='' G='' Y='' R='' D='' N=''; fi
step() { printf '\n%s==>%s %s%s%s\n' "$G" "$N" "$B" "$1" "$N"; }
ok()   { printf '    %s✓%s %s\n' "$G" "$N" "$1"; }
warn() { printf '    %s!%s %s\n' "$Y" "$N" "$1"; }
die()  { printf '\n%sError:%s %s\n' "$R" "$N" "$1" >&2; exit 1; }
confirm() {
  [[ $YES == 1 ]] && return 0
  read -r -p "    $1 [Y/n] " answer </dev/tty || return 1
  [[ -z $answer || $answer =~ ^[YyJj] ]]
}

cat <<EOF
${B}Torrent Guard$N ${D}$(python3 -c 'import guard; print(guard.__version__)' 2>/dev/null || true)$N
VPN-only torrents · ClamAV quarantine · manual release
EOF

step "Checking your system"
[[ $EUID -ne 0 ]] || die "Run this as your normal user. sudo is used only where needed."
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null || die "Python 3.11 or newer is required."
ok "Python $(python3 -c 'import platform; print(platform.python_version())')"
if ! command -v pacman >/dev/null; then
  warn "This is not Arch/Omarchy. Install docker, docker compose and clamav yourself, then run: ./install.sh --no-deps"
  DEPS=0
fi

if [[ $DEPS == 1 ]]; then
  step "Installing packages"
  missing=()
  for pkg in docker docker-compose clamav; do pacman -Q "$pkg" &>/dev/null || missing+=("$pkg"); done
  if ((${#missing[@]})); then
    confirm "Install ${missing[*]} with pacman?" || die "Cancelled."
    sudo pacman -S --needed --noconfirm "${missing[@]}"
  fi
  ok "docker, docker-compose and clamav are installed"

  step "Enabling services"
  sudo systemctl enable --now docker.socket >/dev/null
  ok "Docker starts on demand (docker.socket)"
  if ! compgen -G "/var/lib/clamav/*.c[vl]d" >/dev/null; then
    echo "    Downloading virus signatures (about 300 MB, once)…"
    sudo freshclam --quiet || warn "freshclam failed; the updater service will retry."
  fi
  sudo systemctl enable --now clamav-freshclam.service >/dev/null
  ok "Virus signatures update automatically (clamav-freshclam)"
  if [[ ! -e /dev/net/tun ]]; then sudo modprobe tun || warn "Could not load the tun module; WireGuard needs /dev/net/tun."; fi
  [[ -e /dev/net/tun ]] && ok "WireGuard tunnel device is available"
  if groups | grep -qw docker; then
    warn "Your user is in the 'docker' group, which is root-equivalent. Torrent Guard does not need it."
  fi
fi

if [[ $PULL == 1 ]] && command -v docker >/dev/null; then
  step "Downloading the VPN and torrent containers"
  if confirm "Pre-download the images now (about 150 MB) so the first Connect is fast?"; then
    if sudo env APP_DATA=/nonexistent APP_UID="$(id -u)" APP_GID="$(id -g)" docker compose -f compose.yaml pull --quiet; then
      ok "Images ready"
    else
      warn "Download failed; Connect will retry."
    fi
  fi
fi

step "Installing the app launcher"
python3 install_launcher.py | sed 's/^/    /'

cat <<EOF

${G}${B}Done.$N Open ${B}Torrent Guard$N from the app launcher (Super + Space)${D}, or run: torrent-guard$N

Next steps:
  1. Create a WireGuard configuration at ${B}mullvad.net$N → Account → WireGuard configuration.
  2. Import the .conf or .zip in Torrent Guard and click ${B}Connect$N.
  3. Paste a magnet link. Scanned downloads wait for your approval before reaching ~/Downloads.
EOF

if [[ -t 0 && $YES == 0 ]] && confirm "Start Torrent Guard now?"; then
  python3 launch.py
fi
