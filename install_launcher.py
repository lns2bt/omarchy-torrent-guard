#!/usr/bin/env python3
"""Install (or remove) the app-launcher entry, icon and `torrent-guard` command for this user.

Only files in your home directory are written; nothing system-wide changes.
"""
from pathlib import Path
import shutil
import sys


PROJECT = Path(__file__).resolve().parent
HOME = Path.home()
DESKTOP = HOME / ".local/share/applications/omarchy-torrent-guard.desktop"
ICON = HOME / ".local/share/icons/hicolor/scalable/apps/torrent-guard.svg"
COMMAND = HOME / ".local/bin/torrent-guard"


def desktop_argument(path):
    # Desktop Entry Exec quoting is not shell quoting.
    return '"' + str(path).replace("\\", "\\\\").replace('"', '\\"') + '"'


def install():
    launcher = PROJECT / "launch.py"
    launcher.chmod(0o755)
    exec_line = f"/usr/bin/python3 {desktop_argument(launcher)}"
    DESKTOP.parent.mkdir(parents=True, exist_ok=True)
    ICON.parent.mkdir(parents=True, exist_ok=True)
    COMMAND.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(PROJECT / "web/icon.svg", ICON)
    DESKTOP.write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Torrent Guard\n"
        "GenericName=Torrent Client\n"
        "Comment=VPN-only torrents with quarantine, virus scan and manual release\n"
        f"Exec={exec_line}\n"
        f"Icon={ICON}\n"
        "Terminal=false\n"
        "Categories=Network;FileTransfer;P2P;\n"
        "Keywords=torrent;magnet;vpn;wireguard;mullvad;clamav;\n"
        "StartupNotify=true\n"
        "Actions=Stop;\n\n"
        "[Desktop Action Stop]\n"
        "Name=Safe shutdown\n"
        f"Exec={exec_line} --stop\n",
        encoding="utf-8",
    )
    if COMMAND.is_symlink() or COMMAND.exists():
        COMMAND.unlink()
    COMMAND.symlink_to(launcher)
    print(f"Launcher: {DESKTOP}\nCommand:  {COMMAND}")
    if str(COMMAND.parent) not in __import__("os").environ.get("PATH", "").split(":"):
        print(f"Note: {COMMAND.parent} is not on your PATH; use the app launcher instead.")


def remove():
    for path in (DESKTOP, ICON, COMMAND):
        if path.is_symlink() or path.exists():
            path.unlink()
            print(f"Removed {path}")


if __name__ == "__main__":
    remove() if "--remove" in sys.argv[1:] else install()
