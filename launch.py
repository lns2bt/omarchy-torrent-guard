#!/usr/bin/env python3
"""Start Torrent Guard and open it as an app window.

    torrent-guard            start the local service if needed and open the window
    torrent-guard --status   print the VPN and download status
    torrent-guard --stop     safe shutdown: pause downloads, stop the VPN containers and the service
    torrent-guard --version
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request


PROJECT = Path(__file__).resolve().parent
URL = "http://127.0.0.1:18765/"
LOG = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "omarchy-torrent-guard/guard.log"
sys.path.insert(0, str(PROJECT))
from guard import __version__  # noqa: E402


def status():
    try:
        with urllib.request.urlopen(URL + "api/status", timeout=3) as response:
            return json.load(response)
    except (urllib.error.URLError, TimeoutError, ValueError):
        return None


def open_log():
    """Append to a private log; keep one previous file once it passes 1 MB."""
    LOG.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if LOG.exists() and LOG.stat().st_size > 1024 * 1024:
        LOG.replace(LOG.with_suffix(".log.1"))
    fd = os.open(LOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    return os.fdopen(fd, "ab")


def notify(text):
    if shutil.which("notify-send"):
        subprocess.Popen(["notify-send", "-u", "critical", "Torrent Guard", text])


def start():
    if status() is None:
        env = os.environ.copy()
        env["PYTHONPATH"] = str(PROJECT)
        with open_log() as log:
            log.write(f"\n--- start {time.strftime('%Y-%m-%d %H:%M:%S')} ---\n".encode())
            log.flush()
            process = subprocess.Popen([sys.executable, "-m", "guard.app"], cwd=PROJECT, env=env,
                                       stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
        for _ in range(50):
            if status() is not None or process.poll() is not None:
                break
            time.sleep(.2)
        if status() is None:
            notify(f"The app service could not start. Details: {LOG}")
            sys.exit(f"Torrent Guard could not start. See {LOG}")
    opener = shutil.which("omarchy-launch-webapp") or shutil.which("xdg-open")
    if opener:
        subprocess.Popen([opener, URL], start_new_session=True,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        print(f"Open {URL} in your browser.")


def stop():
    if status() is None:
        print("Torrent Guard is not running.")
        return
    # Same checks as the UI: session token from the page, exact local Origin.
    with urllib.request.urlopen(URL, timeout=3) as response:
        token = re.search(rb'name="guard-token" content="([^"]+)"', response.read())[1].decode()
    request = urllib.request.Request(URL + "api/shutdown", json.dumps({"confirm_active": True}).encode(), {
        "Content-Type": "application/json", "Origin": URL.rstrip("/"), "X-Guard-Token": token}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=180) as response:
            paused = json.load(response).get("paused", 0)
        print(f"Stopped. {paused} download(s) paused; quarantined files are kept.")
    except urllib.error.HTTPError as exc:
        sys.exit("Could not stop: " + json.load(exc).get("error", str(exc)))


def show_status():
    info = status()
    if info is None:
        print("Torrent Guard is not running.")
        return
    vpn = "connected" if info["vpn"] == "running" and info["rpc"] else "not connected"
    exit_ip = info.get("exit") or {}
    print(f"Torrent Guard {info.get('version', '')} — VPN {vpn}"
          + (f" via {exit_ip.get('ip')} ({exit_ip.get('city') or exit_ip.get('country')})" if exit_ip else ""))
    for item in info["torrents"]:
        print(f"  {item['state']:<12} {round(item['progress'] * 100):>3}%  {item['name']}")
    if not info["torrents"]:
        print("  No downloads.")


def main():
    parser = argparse.ArgumentParser(prog="torrent-guard", description="VPN-only torrents with quarantine and virus scan.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--status", action="store_true", help="show VPN and download status")
    group.add_argument("--stop", action="store_true", help="safe shutdown of downloads, VPN and service")
    group.add_argument("--version", action="version", version=f"Torrent Guard {__version__}")
    args = parser.parse_args()
    if args.status:
        show_status()
    elif args.stop:
        stop()
    else:
        start()


if __name__ == "__main__":
    main()
