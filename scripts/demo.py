#!/usr/bin/env python3
"""Run Torrent Guard against fake VPN and torrent services — no Docker, VPN, or password needed.

    python3 scripts/demo.py            # then open http://127.0.0.1:18765/

Everything lives in a temporary directory that is deleted on exit; your real data,
~/Downloads and Docker are never touched. Used for UI development and the README screenshots.
"""
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parent.parent
TEMP = tempfile.TemporaryDirectory(prefix="torrent-guard-demo-")
DATA, DOWNLOADS = Path(TEMP.name) / "data", Path(TEMP.name) / "Downloads"
os.environ.update(TORRENT_GUARD_DATA=str(DATA), TORRENT_GUARD_DOWNLOADS=str(DOWNLOADS),
                  TORRENT_GUARD_DEMO="1", TORRENT_GUARD_THEME=os.environ.get("TORRENT_GUARD_THEME", "default"))
sys.path.insert(0, str(ROOT))

from guard import app  # noqa: E402  (environment must be set first)
from guard.scanner import snapshot  # noqa: E402

GiB, MiB = 1024**3, 1024**2
VPN = {"status": "running"}
TORRENTS = {
    "a" * 40: {"name": "Big Buck Bunny (2008) 4K", "size": 2.43 * GiB, "done": .64, "rate": 7.8 * MiB, "peers": 41, "status": 4},
    "b" * 40: {"name": "archlinux-2026.12.01-x86_64.iso", "size": 1.21 * GiB, "done": .27, "rate": 3.1 * MiB, "peers": 12, "status": 4},
    "c" * 40: {"name": "Tears of Steel (2012) 1080p", "size": 1.12 * GiB, "done": .45, "rate": 0, "peers": 0, "status": 0},
}


def free(port):
    with socket.socket() as probe:
        return probe.connect_ex(("127.0.0.1", port)) != 0


class Json(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, value):
        body = json.dumps(value).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class FakeGluetun(Json):
    def do_GET(self):
        if self.path == "/v1/vpn/status":
            return self.reply(VPN)
        if self.path == "/v1/publicip/ip" and VPN["status"] == "running":
            # 203.0.113.0/24 is reserved for documentation.
            return self.reply({"public_ip": "203.0.113.42", "city": "Vienna", "country": "Austria",
                               "organization": "Example Hosting"})
        self.send_error(404)


class FakeTransmission(Json):
    def do_POST(self):
        if VPN["status"] != "running":
            self.send_error(503)
            return
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method, args = request["method"], request.get("arguments", {})
        ids = args.get("ids", [])
        if method == "torrent-get":
            return self.reply({"result": "success", "arguments": {"torrents": [row(k) for k in TORRENTS]}})
        if method in {"torrent-start", "torrent-stop"}:
            for key in ids:
                if key in TORRENTS:
                    TORRENTS[key]["status"] = 4 if method == "torrent-start" else 0
                    TORRENTS[key]["rate"] = 2.4 * MiB if method == "torrent-start" else 0
                    TORRENTS[key]["peers"] = 9 if method == "torrent-start" else 0
        if method == "torrent-remove":
            for key in ids:
                TORRENTS.pop(key, None)
        if method == "torrent-add":
            return self.reply({"result": "Demo mode: adding torrents is disabled.", "arguments": {}})
        self.reply({"result": "success", "arguments": {}})


def row(key):
    torrent, folder = TORRENTS[key], FOLDERS[key]
    if torrent["status"] == 4:  # Advance slowly, but never complete (completion would start a real scan).
        torrent["done"] = min(.97, torrent["done"] + torrent["rate"] / torrent["size"] * .5)
    size = int(torrent["size"])
    left = int(size * (1 - torrent["done"]))
    return {"id": 1, "hashString": key, "name": torrent["name"], "status": torrent["status"],
            "percentDone": torrent["done"], "rateDownload": int(torrent["rate"]),
            "rateUpload": int(torrent["rate"] * .08), "totalSize": size, "sizeWhenDone": size,
            "leftUntilDone": left, "isFinished": False, "downloadDir": "/downloads/" + folder,
            "files": [], "fileStats": [], "errorString": "", "trackerStats": [],
            "peersConnected": torrent["peers"], "peersSendingToUs": torrent["peers"] // 3,
            "eta": int(left / torrent["rate"]) if torrent["rate"] else -1}


def seed():
    """Write a demo state.json with one example of every state."""
    for name in ("profiles", "quarantine", "snapshots"):
        (DATA / name).mkdir(parents=True, exist_ok=True, mode=0o700)
    profiles = [{"id": f"{i:032x}", "name": name} for i, name in enumerate(
        ["at-vie-wg-001", "at-vie-wg-002", "ch-zrh-wg-005", "de-fra-wg-101", "nl-ams-wg-004",
         "se-sto-wg-010", "Vienna – fast"])]
    for profile in profiles:
        (DATA / "profiles" / (profile["id"] + ".conf")).write_text("# demo\n")
    torrents = {}
    for key, torrent in TORRENTS.items():
        torrents[key] = {"folder": FOLDERS[key], "name": torrent["name"],
                         "state": "downloading" if torrent["status"] else "paused", "progress": torrent["done"]}
    torrents["c" * 40]["report"] = "Paused — resume manually when ready."
    # A clean, scanned download with a real snapshot, so "Release" works inside the demo folder.
    folder = "d" * 32
    source = DATA / "quarantine" / folder / "Sintel"
    source.mkdir(parents=True)
    (source / "sintel-1080p.mkv").write_bytes(b"demo video" * 1000)
    (source / "sintel.srt").write_text("1\n00:00:01,000 --> 00:00:03,000\nDemo subtitle\n")
    files = [{"name": "Sintel/" + p.name, "length": p.stat().st_size, "bytesCompleted": p.stat().st_size}
             for p in sorted(source.iterdir())]
    hashes = snapshot(source.parent, DATA / "snapshots" / folder, files)
    torrents["d" * 40] = {"folder": folder, "name": "Sintel (2010) 1080p", "state": "ready", "progress": 1,
                          "size": int(1.05 * GiB), "hashes": hashes,
                          "report": "ClamAV completed with no findings. This is not a guarantee of safety."}
    torrents["e" * 40] = {"folder": "e" * 32, "name": "Cosmos Laundromat (2015) 4K", "state": "blocked",
                          "progress": 1, "size": int(3.4 * GiB), "too_large": True,
                          "report": 'Too large to scan: "cosmos-laundromat-4k.mkv" (3.4 GiB). ClamAV can only check '
                                    "files up to 2 GiB, so this download cannot be released. Remove it, or choose a "
                                    "release that splits the content into smaller files."}
    torrents["f" * 40] = {"folder": "f" * 32, "name": "free-office-suite-cracked", "state": "blocked",
                          "progress": 1, "size": int(84 * MiB),
                          "report": 'Blocked — Malware detected in "setup.exe": Win.Trojan.Agent-1234567.'}
    released = DOWNLOADS / "debian-13.2.0-amd64-netinst.iso"
    released.mkdir(parents=True)
    torrents["0" * 40] = {"folder": "0" * 32, "name": "debian-13.2.0-amd64-netinst.iso", "state": "released",
                          "progress": 1, "size": int(784 * MiB), "destination": str(released),
                          "report": "Released after manual approval."}
    state = {"profiles": profiles, "active": profiles[0]["id"], "torrents": dict(reversed(list(torrents.items()))),
             "pending_removal": {}}
    (DATA / "state.json").write_text(json.dumps(state))


def fake_compose(self, *args, timeout):
    time.sleep(2)
    VPN["status"] = "running" if args[0] == "up" else "stopped"
    return app.subprocess.CompletedProcess(args, 0, "", "")


FOLDERS = {key: key[0] * 32 for key in TORRENTS}

if __name__ == "__main__":
    busy = [port for port in (18000, 19091, app.PORT) if not free(port)]
    if busy:
        sys.exit(f"Ports {busy} are in use. Stop Torrent Guard (Safe shutdown) before running the demo.")
    seed()
    app.Guard._compose = fake_compose
    app.stack_running = lambda: VPN["status"] == "running"
    for handler, port in ((FakeGluetun, 18000), (FakeTransmission, 19091)):
        threading.Thread(target=ThreadingHTTPServer(("127.0.0.1", port), handler).serve_forever, daemon=True).start()
    print(f"Demo data: {TEMP.name} (deleted on exit). Press Ctrl+C to stop.", flush=True)
    try:
        app.main()
    except KeyboardInterrupt:
        pass
    finally:
        TEMP.cleanup()
