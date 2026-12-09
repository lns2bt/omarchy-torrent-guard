#!/usr/bin/env bash
# Remove Torrent Guard's launcher and containers.
#
#   ./uninstall.sh          stop everything, remove launcher, icon and command (keeps your data)
#   ./uninstall.sh --purge  also delete profiles, quarantine and logs (asks first)
#
# System packages (docker, clamav) are left installed; remove them with pacman if you like.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
DATA="${TORRENT_GUARD_DATA:-$HOME/.local/share/omarchy-torrent-guard}"
STATE="${XDG_STATE_HOME:-$HOME/.local/state}/omarchy-torrent-guard"

python3 launch.py --stop || true
if [[ -f "$DATA/compose.env" ]] && command -v docker >/dev/null; then
  echo "Removing the containers (may ask for your password)…"
  sudo docker compose --project-directory . --env-file "$DATA/compose.env" -f compose.yaml down --timeout 20 || true
fi
python3 install_launcher.py --remove

if [[ "${1:-}" == "--purge" ]]; then
  echo
  echo "This deletes your VPN profiles (private keys), quarantined downloads and logs:"
  echo "  $DATA"
  echo "  $STATE"
  read -r -p "Type 'delete' to confirm: " answer </dev/tty
  if [[ $answer == delete ]]; then
    rm -rf -- "$DATA" "$STATE"
    echo "Deleted."
  else
    echo "Kept your data."
  fi
fi
echo "Torrent Guard is uninstalled. Files you released to ~/Downloads are untouched."
