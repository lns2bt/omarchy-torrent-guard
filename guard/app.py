#!/usr/bin/env python3
"""English-only loopback web UI and quarantine controller."""
import base64
import binascii
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import threading
import time
import tomllib
import urllib.parse
import urllib.error
import urllib.request
import uuid

from . import __version__
from .profiles import InvalidProfile, clean_name, import_profiles
from .resources import Usage, host_tunnels, stack_running, transmission_running
from .scanner import (TooLarge, UnsafeFile, check_sizes, clamd_ready, human, release, scan,
                      signature_age, snapshot)
from .transmission import RPCError, Transmission


PROJECT = Path(__file__).resolve().parent.parent
DATA = Path(os.environ.get("TORRENT_GUARD_DATA", Path.home() / ".local/share/omarchy-torrent-guard"))
DOWNLOADS = Path(os.environ.get("TORRENT_GUARD_DOWNLOADS", Path.home() / "Downloads"))
# Demo mode (scripts/demo.py) never runs Docker or Polkit; it talks to fake local services.
DEMO = os.environ.get("TORRENT_GUARD_DEMO") == "1"
# Looked up directly from this computer (deliberately not through the tunnel) to show the
# address the VPN hides. Only on start and after a disconnect; can be turned off in the UI.
HOME_IP_URL = "https://ipinfo.io/json"
DEMO_HOME_IP = {"ip": "198.51.100.23", "city": "Innsbruck", "country": "AT", "organization": "Example Telecom"}
COMPOSE_PLUGINS = ("/usr/lib/docker/cli-plugins/docker-compose", "/usr/libexec/docker/cli-plugins/docker-compose",
                   "/usr/local/lib/docker/cli-plugins/docker-compose")
PORT = 18765
log = logging.getLogger("torrent-guard")


def natural(text):
    return [int(part) if part.isdigit() else part.lower() for part in re.split(r"(\d+)", text)]


def save_json(path, value):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(value, indent=2), encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)


FALLBACK_THEME = (":root{--accent:#7aa2f7;--background:#1a1b26;--lighter-background:#24283b;--foreground:#c0caf5;"
                  "--muted:#414868;--green:#9ece6a;--red:#f7768e;--yellow:#e0af68;}")


def theme_css():
    if os.environ.get("TORRENT_GUARD_THEME") == "default":
        return FALLBACK_THEME
    try:
        name = subprocess.check_output(["omarchy", "theme", "current"], text=True, timeout=3).strip()
        slug = re.sub(r"[^a-z0-9-]", "-", name.lower()).strip("-")
        for path in (Path.home() / ".config/omarchy/themes" / slug / "colors.toml",
                     Path("/usr/share/omarchy/themes") / slug / "colors.toml"):
            if path.is_file():
                colors = tomllib.loads(path.read_text())
                keys = ("accent", "background", "lighter_background", "foreground", "muted", "green", "red", "yellow")
                if all(re.fullmatch(r"#[0-9a-fA-F]{6}", str(colors[key])) for key in keys):
                    return ":root{" + "".join(f"--{key.replace('_', '-')}: {colors[key]};" for key in keys) + "}"
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        pass
    return FALLBACK_THEME


MAGNET_HASH = re.compile(r"urn:btih:(?:[a-fA-F0-9]{40}|[A-Za-z2-7]{32})")
IDLE = dict(speed=0, upload_speed=0, peers=0, active_peers=0, eta=-1)


def valid_magnet(magnet):
    """Accept any parameter order (e.g. dn= before xt=) and hybrid v1/v2 links with a btih hash."""
    if not isinstance(magnet, str) or len(magnet) > 4096 or not magnet.startswith("magnet:?"):
        return False
    params = urllib.parse.parse_qs(magnet[len("magnet:?"):])
    return any(MAGNET_HASH.fullmatch(value) for value in params.get("xt", []))


def connection_report(torrent, vpn):
    """Explain tracker failures without mistaking them for a broken VPN tunnel."""
    if vpn != "running":
        return "VPN unavailable — download paused."
    error = torrent.get("errorString", "")
    if error and error != "Connection failed":
        return error[:240]
    if torrent.get("peersConnected", 0):
        return "Connected to peers; waiting for metadata or file pieces."
    trackers = torrent.get("trackerStats", [])
    working = [tracker for tracker in trackers if tracker.get("lastAnnounceSucceeded")]
    if working and all(tracker.get("seederCount") == 0 for tracker in working):
        return "Tracker reachable, but reports no seeders; still searching DHT."
    if working:
        return "Tracker reachable; waiting for peer connections."
    if trackers and all(tracker.get("hasAnnounced") for tracker in trackers):
        return "Tracker unreachable; searching DHT for peers."
    return "Looking for peers and tracker connections…"


class Guard:
    def __init__(self, root=DATA, downloads=DOWNLOADS, rpc=None):
        os.umask(0o077)
        self.root, self.downloads = Path(root), Path(downloads)
        self.lock = threading.RLock()
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root.chmod(0o700)
        for name in ("profiles", "active", "transmission", "quarantine", "snapshots"):
            (self.root / name).mkdir(exist_ok=True, mode=0o700)
        self.database = self.root / "state.json"
        self.state = json.loads(self.database.read_text()) if self.database.exists() else {
            "profiles": [], "active": None, "torrents": {}}
        self.state.setdefault("pending_removal", {})
        recovered = False
        for item in self.state["torrents"].values():
            if item["state"] == "scanning":
                item.update(state="blocked", rescan_pending=True,
                            report="Scan interrupted. Rescanning when the torrent client is available.")
                recovered = True
        if recovered:
            self.persist()
        password_file = self.root / "rpc-password"
        if not password_file.exists():
            password_file.write_text(secrets.token_urlsafe(36))
            password_file.chmod(0o600)
        self.rpc = rpc or Transmission(password_file.read_text().strip())
        env = self.root / "compose.env"
        env.write_text(f"APP_DATA={self.root}\nAPP_UID={os.getuid()}\nAPP_GID={os.getgid()}\n")
        env.chmod(0o600)
        self.rpc_online = False
        self.vpn = "unavailable"
        self.usage = Usage(self.root)
        self.stopping = threading.Event()
        # Long operations (Polkit prompt, Docker, copying gigabytes) run outside self.lock,
        # so the status API stays responsive. These flags keep them mutually exclusive.
        self.busy = None
        self.releasing = set()
        self.exit_ip, self.exit_checked = None, 0
        self.home_ip, self.home_checked, self.home_pending = None, 0, False
        self.addresses, self.shared, self.shared_checked = {}, {}, 0
        self.state.setdefault("settings", {}).setdefault("home_ip", True)

    def _claim(self, name):
        if self.busy:
            raise ValueError(f"Please wait: {self.busy} is still in progress.")
        self.busy = name

    def _compose(self, *args, timeout):
        # A polkit dialog grants one explicit Docker Compose action; no Docker socket in the UI.
        command = ["pkexec", "/usr/bin/docker", "compose", "--project-directory", str(PROJECT),
                   "--env-file", str(self.root / "compose.env"), "-f", str(PROJECT / "compose.yaml"), *args]
        return subprocess.run(command, capture_output=True, text=True, timeout=timeout)

    def persist(self):
        save_json(self.database, self.state)

    def vpn_status(self):
        try:
            with urllib.request.urlopen("http://127.0.0.1:18000/v1/vpn/status", timeout=2) as response:
                value = json.load(response).get("status", "unavailable")
            return value if value in {"running", "stopped"} else "unavailable"
        except (OSError, ValueError):
            return "unavailable"

    def public(self):
        with self.lock:
            self.vpn = self.vpn_status()
            items = []
            for key, item in self.state["torrents"].items():
                live = item["state"] == "downloading"
                items.append({"hash": key, "name": item["name"],
                      "state": "releasing" if key in self.releasing else item["state"],
                      "progress": item.get("progress", 0), "speed": item.get("speed", 0) if live else 0,
                      "upload_speed": item.get("upload_speed", 0) if live else 0, "size": item.get("size", 0),
                      "downloaded": item.get("downloaded", item.get("size", 0) if item.get("progress") == 1 else 0),
                      "peers": item.get("peers", 0) if live else 0,
                      "active_peers": item.get("active_peers", 0) if live else 0,
                      "eta": item.get("eta", -1) if live else -1,
                      "report": item.get("report", ""), "too_large": item.get("too_large", False),
                      "resume_after_connect": item.get("resume_after_connect", False),
                      "destination": item.get("destination", "")})
            backend = "clamd" if clamd_ready()[0] else ("clamscan" if shutil.which("clamscan") else None)
            return {"vpn": self.vpn, "rpc": self.rpc_online, "busy": self.busy,
                    "containers": self.vpn == "running" or stack_running(),
                    "exit": self.public_ip(), "home": self.home_status(),
                    "leak": self._leak(), "shared_key": self.shared_key(), "profiles": self.state["profiles"],
                    "active": self.state["active"], "torrents": items,
                    "scanner": backend is not None, "scanner_backend": backend,
                    "checks": self.checks(), "version": __version__,
                    "usage": self.usage.sample()}

    def checks(self):
        """First-run checklist shown in the UI until everything is ready."""
        age = signature_age()
        return {"clamav": DEMO or shutil.which("clamscan") is not None,
                "signatures": 2.0 if DEMO else (None if age is None else round(age, 1)),
                "docker": DEMO or (Path("/usr/bin/docker").exists() and any(Path(p).exists() for p in COMPOSE_PLUGINS)),
                "tun": DEMO or Path("/dev/net/tun").exists(),
                "profiles": bool(self.state["profiles"])}

    def public_ip(self):
        """Exit address as seen by Gluetun inside the tunnel; cached because it rarely changes."""
        if self.vpn != "running":
            self.exit_ip, self.exit_checked = None, 0
            return None
        if time.monotonic() - self.exit_checked > (60 if self.exit_ip else 10):
            self.exit_checked = time.monotonic()
            try:
                with urllib.request.urlopen("http://127.0.0.1:18000/v1/publicip/ip", timeout=2) as response:
                    data = json.load(response)
                ip = str(data.get("public_ip", ""))
                self.exit_ip = {"ip": ip[:45], **{key: re.sub(r"^AS\d+\s+", "", str(data.get(key, "")))[:60]
                                                  for key in ("city", "country", "organization")}} if ip else None
            except (OSError, ValueError, AttributeError):
                self.exit_ip = None
        return self.exit_ip

    def _address(self, profile_id):
        """Tunnel IPv4 of a stored profile. Mullvad assigns it per key, so it identifies the key."""
        if profile_id not in self.addresses:
            try:
                text = (self.root / "profiles" / (profile_id + ".conf")).read_text()
                match = re.search(r"(?im)^\s*Address\s*=\s*([0-9.]+)", text)
                self.addresses[profile_id] = match[1] if match else None
            except OSError:
                return None
        return self.addresses[profile_id]

    def shared_key(self, fresh=False):
        """Profiles whose key is already used by a VPN on this computer: profile id → connection name.

        Two tunnels with one Mullvad key do not work reliably, so the UI warns before connecting.
        """
        if fresh or time.monotonic() - self.shared_checked > 15:
            host = {} if DEMO else host_tunnels()
            self.shared = {profile["id"]: host[address] for profile in self.state["profiles"]
                           if (address := self._address(profile["id"])) and address in host}
            self.shared_checked = time.monotonic()
        return self.shared

    def _leak(self):
        """The tunnel is up but traffic leaves with the real address."""
        return bool(self.vpn == "running" and self.exit_ip and self.home_ip
                    and self.exit_ip["ip"] == self.home_ip["ip"])

    def home_status(self):
        enabled = self.state["settings"]["home_ip"]
        if enabled and not self.home_ip and not self.home_pending and \
                time.monotonic() - self.home_checked > 60:
            self.refresh_home_ip()
        return {"enabled": enabled, "pending": self.home_pending, "ip": self.home_ip if enabled else None}

    def refresh_home_ip(self):
        """Fetch the real public address in the background, so status requests never wait on it."""
        if not self.state["settings"]["home_ip"] or self.home_pending:
            return
        self.home_pending = True
        threading.Thread(target=self._fetch_home_ip, daemon=True).start()

    def _fetch_home_ip(self):
        result = None
        try:
            if DEMO:
                result = dict(DEMO_HOME_IP)
            else:
                request = urllib.request.Request(HOME_IP_URL, headers={"Accept": "application/json",
                                                                       "User-Agent": "torrent-guard"})
                with urllib.request.urlopen(request, timeout=5) as response:
                    data = json.load(response)
                ip = str(data.get("ip", ""))[:45]
                if ip:
                    result = {"ip": ip, "city": str(data.get("city", ""))[:60],
                              "country": str(data.get("country", ""))[:60],
                              "organization": re.sub(r"^AS\d+\s+", "", str(data.get("org", "")))[:60]}
        except (OSError, ValueError, AttributeError) as exc:
            log.info("Could not look up the public address: %s", exc)
        with self.lock:
            self.home_pending, self.home_checked = False, time.monotonic()
            if self.state["settings"]["home_ip"]:
                self.home_ip = result or self.home_ip

    def set_home_ip(self, enabled):
        with self.lock:
            self.state["settings"]["home_ip"] = bool(enabled)
            if not enabled:
                self.home_ip, self.home_checked = None, 0
            self.persist()
        if enabled:
            self.refresh_home_ip()

    def import_vpn(self, filename, blob, replace=False):
        """Add profiles from a .conf or .zip. With replace, old profiles are removed first.

        The file is validated before anything is deleted, so a broken file never leaves you without profiles.
        """
        profiles = import_profiles(blob, filename)
        with self.lock:
            if replace:
                self._delete_profiles()
            known = set()
            for profile in self.state["profiles"]:
                try:
                    known.add((self.root / "profiles" / (profile["id"] + ".conf")).read_text())
                except OSError:
                    pass
            added = 0
            for profile in profiles:
                if profile["config"] in known:
                    continue  # Same server and key already imported.
                known.add(profile["config"])
                path = self.root / "profiles" / (profile["id"] + ".conf")
                path.write_text(profile["config"])
                path.chmod(0o600)
                self.state["profiles"].append({"id": profile["id"], "name": profile["name"]})
                added += 1
            self.state["profiles"].sort(key=lambda profile: natural(profile["name"]))
            self.persist()
            self.shared_key(fresh=True)
        return added, len(profiles) - added

    def _profile(self, profile_id):
        profile = next((p for p in self.state["profiles"] if p["id"] == profile_id), None)
        if not profile:
            raise ValueError("Unknown VPN profile.")
        return profile

    def rename_profile(self, profile_id, name):
        name = clean_name(name)
        if not name:
            raise ValueError("Enter a profile name.")
        with self.lock:
            self._profile(profile_id)["name"] = name
            self.state["profiles"].sort(key=lambda profile: natural(profile["name"]))
            self.persist()

    def _in_use(self, profile_id):
        return profile_id == self.state["active"] and bool(
            self.busy or self.vpn_status() == "running" or stack_running())

    def _remove_profile(self, profile):
        self.state["profiles"].remove(profile)
        (self.root / "profiles" / (profile["id"] + ".conf")).unlink(missing_ok=True)
        self.addresses.pop(profile["id"], None)
        if self.state["active"] == profile["id"]:
            self.state["active"] = None
            (self.root / "active/wg0.conf").unlink(missing_ok=True)

    def _delete_profiles(self):
        """Remove every profile except the one the running VPN uses. Returns (deleted, kept)."""
        in_use = self.state["active"] if self._in_use(self.state["active"]) else None
        doomed = [profile for profile in self.state["profiles"] if profile["id"] != in_use]
        for profile in doomed:
            self._remove_profile(profile)
        self.persist()
        self.shared_key(fresh=True)
        return len(doomed), int(in_use is not None and any(p["id"] == in_use for p in self.state["profiles"]))

    def delete_profile(self, profile_id):
        with self.lock:
            profile = self._profile(profile_id)
            if self._in_use(profile_id):
                raise ValueError("This profile is in use. Disconnect before deleting it.")
            self._remove_profile(profile)
            self.persist()

    def delete_all_profiles(self):
        with self.lock:
            return self._delete_profiles()

    def apply_profile(self, profile_id, confirm_active=False):
        with self.lock:
            self._claim("connecting")
        try:
            self._apply_profile(profile_id, confirm_active)
        except Exception:
            with self.lock:
                for item in self.state["torrents"].values():
                    if item.pop("resume_after_connect", False):
                        item["report"] = "Paused — the VPN switch failed; resume manually."
                self.persist()
            raise
        finally:
            self.busy = None

    def _apply_profile(self, profile_id, confirm_active):
        with self.lock:
            self._profile(profile_id)
            active = [item for item in self.state["torrents"].values() if item["state"] == "downloading"]
            if active and confirm_active is not True:
                raise ValueError("Confirm pausing active downloads while the VPN switches.")
            # Stop all torrents before replacing their shared network namespace.
            try:
                for torrent in self.rpc.list():
                    self.rpc.stop(torrent["hashString"])
            except RPCError as exc:
                if active:
                    raise ValueError("Torrent client unavailable; could not pause downloads for the switch.") from exc
            for item in active:
                item.update(state="paused", **IDLE, resume_after_connect=True,
                            report="Paused for the VPN switch — resumes automatically on the new connection.")
            self.persist()
            selected = (self.root / "profiles" / (profile_id + ".conf")).read_bytes()
            current = self.root / "active/wg0.conf"
            previous = current.read_bytes() if current.exists() else None
            temp = current.with_suffix(".tmp")
            temp.write_bytes(selected)
            temp.chmod(0o600)
            temp.replace(current)
        try:
            result = self._compose("up", "-d", "--force-recreate", timeout=240)
            if result.returncode:
                raise ValueError("Docker could not start the VPN and torrent client. " + result.stderr[-350:])
        except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
            if previous is None:
                current.unlink(missing_ok=True)
            else:
                current.write_bytes(previous)
                current.chmod(0o600)
            raise ValueError(str(exc)) from exc
        with self.lock:
            self.state["active"] = profile_id
            self.exit_ip, self.exit_checked = None, 0
            self.persist()
        log.info("VPN profile started")

    def pause_torrent(self, key):
        with self.lock:
            item = self.state["torrents"].get(key)
            if not item or item["state"] != "downloading":
                raise ValueError("Only active downloads can be paused.")
            row = next((r for r in self.rpc.list() if r["hashString"] == key), None)
            if not row or row["isFinished"] and row["leftUntilDone"] == 0:
                raise ValueError("This download is already complete; wait for its scan.")
            self.rpc.stop(key)
            item.update(state="paused", speed=0, upload_speed=0, peers=0, active_peers=0,
                        eta=-1, report="Paused — resume manually when ready.")
            self.persist()

    def resume_torrent(self, key):
        with self.lock:
            self._ready_to_resume()
            self._resume({row["hashString"]: row for row in self.rpc.list()}, key)

    def resume_all(self):
        with self.lock:
            self._ready_to_resume()
            rows = {row["hashString"]: row for row in self.rpc.list()}
            resumed, failed = 0, 0
            for key, item in list(self.state["torrents"].items()):
                if item["state"] == "paused":
                    try:
                        self._resume(rows, key)
                        resumed += 1
                    except ValueError:
                        failed += 1
            return resumed, failed

    def _ready_to_resume(self):
        if self.busy:
            raise ValueError(f"Please wait: {self.busy} is still in progress.")
        if self.vpn_status() != "running":
            raise ValueError("Connect the VPN before resuming downloads.")

    def _resume(self, rows, key):
        """Caller holds self.lock and has checked that the VPN is running."""
        item = self.state["torrents"].get(key)
        if not item or item["state"] != "paused":
            raise ValueError("Only paused downloads can be resumed.")
        row = rows.get(key)
        if not row or row["downloadDir"] != "/downloads/" + item["folder"] or row["status"] != 0:
            raise ValueError("The torrent is missing, in an unexpected location, or already running.")
        if row["isFinished"] and row["leftUntilDone"] == 0:
            raise ValueError("This download is complete and should be scanned instead.")
        self.rpc.set_safety()
        self.rpc.start(key)
        item.pop("resume_after_connect", None)
        item.update(state="downloading", report="Looking for peers and tracker connections…")
        self.persist()

    def disconnect(self, confirm_active=False, shutdown=False):
        with self.lock:
            self._claim("disconnecting")
        try:
            paused = self._disconnect(confirm_active, shutdown)
        finally:
            self.busy = None
        if not shutdown:
            # The network may have changed while connected; show the current real address.
            self.refresh_home_ip()
        return paused

    def _disconnect(self, confirm_active, shutdown):
        with self.lock:
            if shutdown and any(item["state"] == "scanning" for item in self.state["torrents"].values()):
                raise ValueError("Wait for the virus scan to finish before safe shutdown.")
            active = [item for item in self.state["torrents"].values() if item["state"] == "downloading"]
            if active and confirm_active is not True:
                raise ValueError("Confirm pausing active downloads before disconnecting.")
            try:
                for row in self.rpc.list():
                    if row["status"] not in (0, 1, 2):
                        self.rpc.stop(row["hashString"])
            except RPCError as exc:
                # Without a Transmission process nothing can download, so stopping is safe. This
                # happens when the VPN container never became healthy and Transmission never started.
                if self.vpn_status() == "running" and transmission_running():
                    raise ValueError("Torrent client unavailable; could not confirm downloads are paused.") from exc
            for item in active:
                item.update(state="paused", **IDLE, report="Paused — reconnect the VPN, then resume manually.")
            for item in self.state["torrents"].values():
                if item.pop("resume_after_connect", False):
                    item["report"] = "Paused — reconnect the VPN, then resume manually."
            self.persist()
            running = self.vpn_status() == "running" or stack_running()
        if not running:
            # Nothing is running, so skip the password prompt.
            with self.lock:
                self.vpn, self.rpc_online = "unavailable", False
                if shutdown:
                    self.stopping.set()
                return len(active)
        try:
            result = self._compose("down", "--timeout", "20", timeout=120)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ValueError("Could not stop Docker containers; downloads remain paused.") from exc
        if result.returncode:
            raise ValueError("Could not stop Docker containers; downloads remain paused. " + result.stderr[-350:])
        with self.lock:
            self.vpn, self.rpc_online = "unavailable", False
            if shutdown:
                self.stopping.set()
            return len(active)

    def add_torrent(self, magnet=None, blob=None):
        if self.vpn_status() != "running":
            raise ValueError("VPN unavailable — download paused. Select and start a VPN profile first.")
        with self.lock:
            if self.busy:
                raise ValueError(f"Please wait: {self.busy} is still in progress.")
            self.rpc.set_safety()
            folder = uuid.uuid4().hex
            if magnet:
                if not valid_magnet(magnet):
                    raise ValueError("Enter a valid BitTorrent magnet link.")
            elif blob is None or len(blob) > 4 * 1024 * 1024 or not blob.startswith(b"d") or not blob.endswith(b"e"):
                raise ValueError("Choose a valid .torrent file under 4 MB.")
            (self.root / "quarantine" / folder).mkdir(mode=0o700)
            try:
                hash_string = self.rpc.add(folder, magnet, blob)
            except Exception:
                (self.root / "quarantine" / folder).rmdir()
                raise
            self.state["torrents"][hash_string] = {"folder": folder, "name": "Fetching metadata…",
                                                    "state": "downloading", "progress": 0}
            self.persist()
            self.rpc.start(hash_string)
            return hash_string

    def poll(self):
        with self.lock:
            self.vpn = self.vpn_status()
            try:
                torrents = {row["hashString"]: row for row in self.rpc.list()}
                self.rpc_online = True
                self.rpc.set_safety()
            except RPCError:
                self.rpc_online = False
                return
            self._cleanup(torrents)
            if self.vpn == "running" and not self.busy and any(
                    item.get("resume_after_connect") for item in self.state["torrents"].values()):
                for key, item in self.state["torrents"].items():
                    if item.get("resume_after_connect") and item["state"] == "paused":
                        try:
                            self._resume(torrents, key)
                        except ValueError as exc:
                            item.pop("resume_after_connect", None)
                            item["report"] = f"Could not resume after the VPN switch: {exc}"
                torrents = {row["hashString"]: row for row in self.rpc.list()}
            for key, item in self.state["torrents"].items():
                row = torrents.get(key)
                if not row or item["state"] in {"ready", "scanning", "released"}:
                    continue
                if item.get("rescan_pending"):
                    if (row["status"] == 0 and row["isFinished"] and row["leftUntilDone"] == 0
                            and row["downloadDir"] == "/downloads/" + item["folder"]):
                        item.update(state="scanning", **IDLE, report="Scanning completed download…", rescan_pending=False)
                        self.persist()
                        threading.Thread(target=self._scan_job, args=(key, row["files"]), daemon=True).start()
                    continue
                if item["state"] == "blocked":
                    continue
                size = row.get("sizeWhenDone", row["totalSize"])
                item.update(name=row["name"], progress=row["percentDone"],
                            speed=row["rateDownload"] if item["state"] == "downloading" else 0,
                            upload_speed=row.get("rateUpload", 0) if item["state"] == "downloading" else 0,
                            size=size, downloaded=max(0, size - row["leftUntilDone"]),
                            peers=row.get("peersConnected", 0) if item["state"] == "downloading" else 0,
                            active_peers=row.get("peersSendingToUs", 0) if item["state"] == "downloading" else 0,
                            eta=row.get("eta", -1) if item["state"] == "downloading" else -1)
                if item["state"] == "downloading":
                    item["report"] = connection_report(row, self.vpn)
                if row["leftUntilDone"] == 0 and row["isFinished"] and row["files"]:
                    if row["status"] != 0:
                        self.rpc.stop(key)
                        continue
                    if row["downloadDir"] != "/downloads/" + item["folder"]:
                        item.update(state="blocked", **IDLE, report="Unexpected download location.")
                        continue
                    item.update(state="scanning", **IDLE, report="Scanning completed download…")
                    self.persist()
                    threading.Thread(target=self._scan_job, args=(key, row["files"]), daemon=True).start()
                elif item["state"] == "downloading" and row["status"] == 0:
                    item.update(state="paused", **IDLE, report="Paused — resume manually when ready.")
            self.persist()

    def _cleanup(self, torrents):
        """Finish Transmission cleanup that was deferred while the client was offline."""
        pending = self.state["pending_removal"]
        for key, item in self.state["torrents"].items():
            if item["state"] == "released" and key in torrents:
                pending.setdefault(key, item["folder"])
        handled = set(pending)
        for key, folder in list(pending.items()):
            if key in torrents:
                self.rpc.stop(key)
                self.rpc.remove(key)
            source = self.root / "quarantine" / folder
            if re.fullmatch(r"[0-9a-f]{32}", folder) and source.is_dir() and not source.is_symlink():
                shutil.rmtree(source)
            del pending[key]
        # Never let a torrent the app does not track (e.g. auto-restarted container) download.
        for key, row in torrents.items():
            if key not in self.state["torrents"] and key not in handled and row["status"] != 0:
                self.rpc.stop(key)

    def _scan_job(self, key, files):
        with self.lock:
            item = self.state["torrents"][key]
            folder = item["folder"]
        source = self.root / "quarantine" / folder
        target = self.root / "snapshots" / folder

        def phase(text):
            with self.lock:
                item["report"] = text

        try:
            check_sizes(files)
            if target.exists():
                shutil.rmtree(target)
            if source.is_symlink() or not source.is_dir():
                raise UnsafeFile("Quarantine folder was replaced.")
            total = sum(file.get("length", 0) for file in files)
            phase(f"Step 1/2 · Making a private scan copy of {len(files)} file(s), {human(total)}…")
            hashes = snapshot(source, target, files)
            engine = "clamd" if clamd_ready()[0] else "clamscan"
            phase(f"Step 2/2 · ClamAV ({engine}) is scanning {len(files)} file(s), {human(total)}…")
            report = scan(target)
            with self.lock:
                item.update(state="ready", hashes=hashes, report=report, progress=1, too_large=False)
                self.persist()
            self.notify("Scan complete", "No findings. Manual release is available.")
        except Exception as exc:  # noqa: BLE001 - any failure must fail closed, never stay "scanning"
            if isinstance(exc, OSError) and exc.errno == 28:
                message = "Not enough free disk space for the scan copy. Free some space, then retry."
            elif isinstance(exc, (UnsafeFile, ValueError)):
                message = str(exc)
            else:
                message = f"Scan failed unexpectedly ({type(exc).__name__}). See the log, then retry."
                log.exception("Scan failed")
            with self.lock:
                item.update(state="blocked", report=message[:700], too_large=isinstance(exc, TooLarge))
                self.persist()
            self.notify("Download blocked", message[:200])

    def release_torrent(self, key):
        # Release copies from the app-owned, hash-verified snapshot, which the torrent
        # container cannot reach. It therefore works while the VPN is disconnected.
        with self.lock:
            item = self.state["torrents"].get(key)
            if not item or item["state"] != "ready" or key in self.releasing:
                raise ValueError("Only completed, scanned downloads can be released.")
            self.releasing.add(key)
        try:
            path = release(self.root / "snapshots" / item["folder"], self.downloads,
                           item["hashes"], item["name"])
        except OSError as exc:
            log.exception("Release failed")
            raise ValueError("Could not copy to Downloads"
                             + (": not enough free disk space." if exc.errno == 28 else f" ({exc.strerror}).")) from exc
        finally:
            with self.lock:
                self.releasing.discard(key)
        with self.lock:
            item.update(state="released", **IDLE, destination=path, report="Released after manual approval.")
            item.pop("hashes", None)
            self.state["pending_removal"][key] = item["folder"]
            self.persist()
            shutil.rmtree(self.root / "snapshots" / item["folder"], ignore_errors=True)
            try:
                self._cleanup({row["hashString"]: row for row in self.rpc.list()})
                self.persist()
            except RPCError:
                pass  # Finished by poll() after the next Connect.
        self.notify("Files released", "Your download is now in Downloads.")
        return path

    def retry_scan(self, key):
        with self.lock:
            item = self.state["torrents"].get(key)
            if not item or item["state"] != "blocked":
                raise ValueError("Only blocked downloads can be scanned again.")
            if item.get("too_large"):
                raise ValueError("This download contains a file over 2 GiB, which ClamAV cannot scan. Retrying cannot help.")
            row = next((torrent for torrent in self.rpc.list() if torrent["hashString"] == key), None)
            if not row or row["status"] != 0 or not row["isFinished"] or row["leftUntilDone"] != 0:
                raise ValueError("The torrent must be complete and stopped before scanning.")
            if row["downloadDir"] != "/downloads/" + item["folder"]:
                raise ValueError("Unexpected download location.")
            item.update(state="scanning", **IDLE, report="Scanning again…", rescan_pending=False)
            self.persist()
            threading.Thread(target=self._scan_job, args=(key, row["files"]), daemon=True).start()

    def remove_torrent(self, key):
        with self.lock:
            item = self.state["torrents"].get(key)
            if not item or item["state"] == "scanning" or key in self.releasing:
                raise ValueError("Wait for the scan or release to finish before removing this torrent.")
            try:
                if any(row["hashString"] == key for row in self.rpc.list()):
                    self.rpc.stop(key)
                    self.rpc.remove(key)
            except RPCError:
                # Client offline: finish removal from Transmission after the next Connect.
                self.state["pending_removal"][key] = item["folder"]
            for name in ("quarantine", "snapshots"):
                path = self.root / name / item["folder"]
                if path.is_symlink():
                    raise UnsafeFile("Unexpected linked folder; removal cancelled.")
                if path.exists():
                    shutil.rmtree(path)
            del self.state["torrents"][key]
            self.persist()

    def open_folder(self, key):
        with self.lock:
            item = self.state["torrents"].get(key)
            if not item or item["state"] != "released":
                raise ValueError("Only released downloads can be opened.")
            path = Path(item.get("destination", ""))
        if path.is_symlink() or not path.exists() or path.parent.resolve() != self.downloads.resolve():
            raise ValueError("The released files are no longer in Downloads.")
        if DEMO or not shutil.which("xdg-open"):
            return str(path)
        subprocess.Popen(["xdg-open", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True)
        return str(path)

    def clear_released(self):
        with self.lock:
            keys = [key for key, item in self.state["torrents"].items() if item["state"] == "released"]
            for key in keys:
                self.remove_torrent(key)
            return len(keys)

    @staticmethod
    def notify(title, body):
        if not DEMO and shutil.which("notify-send"):
            subprocess.Popen(["notify-send", "Torrent Guard", title + " — " + body],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def loop(self):
        while not self.stopping.is_set():
            try:
                self.poll()
            except RPCError:
                pass  # Normal while the client restarts.
            except Exception:  # noqa: BLE001 - keep polling, but leave a trace
                log.exception("Status update failed")
            self.stopping.wait(3)


CSP = ("default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'")


class Handler(BaseHTTPRequestHandler):
    guard = None
    token = ""

    def log_message(self, fmt, *args):
        # Never log request bodies (VPN private keys and magnet tracker details).
        pass

    def send(self, status, data, content_type="application/json"):
        body = json.dumps(data).encode() if content_type == "application/json" else data
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def trusted(self):
        return self.headers.get("Host", "") in {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}

    def do_GET(self):
        if not self.trusted():
            return self.send(403, {"error": "Local access only."})
        if self.path == "/api/status":
            return self.send(200, self.guard.public())
        if self.path == "/theme.css":
            return self.send(200, theme_css().encode(), "text/css; charset=utf-8")
        static = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
                  "/app.css": ("app.css", "text/css"), "/icon.svg": ("icon.svg", "image/svg+xml")}
        if self.path in static:
            name, mime = static[self.path]
            data = (PROJECT / "web" / name).read_bytes()
            if self.path == "/":
                data = data.replace(b"__CSRF_TOKEN__", self.token.encode())
            return self.send(200, data, mime + "; charset=utf-8")
        self.send(404, {"error": "Not found."})

    def do_POST(self):
        origin = self.headers.get("Origin", "")
        if not self.trusted() or origin not in {f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"} \
                or not secrets.compare_digest(self.headers.get("X-Guard-Token", ""), self.token):
            return self.send(403, {"error": "Request not authorized."})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 36 * 1024 * 1024:
                raise ValueError("Request is too large or empty.")
            params = json.loads(self.rfile.read(size))
            if self.path == "/api/import":
                blob = base64.b64decode(params["data"], validate=True)
                replace = params.get("replace", False)
                if not isinstance(replace, bool):
                    raise ValueError("Invalid import option.")
                added, duplicates = self.guard.import_vpn(params["filename"], blob, replace=replace)
                result = {"imported": added, "duplicates": duplicates, "shared_key": len(self.guard.shared),
                          "kept": int(replace and len(self.guard.state["profiles"]) > added)}
            elif self.path == "/api/apply":
                self.guard.apply_profile(params["id"], confirm_active=params.get("confirm_active") is True)
                result = {"ok": True}
            elif self.path == "/api/profile/rename":
                self.guard.rename_profile(params["id"], params["name"])
                result = {"ok": True}
            elif self.path == "/api/profile/delete":
                self.guard.delete_profile(params["id"])
                result = {"ok": True}
            elif self.path == "/api/profile/delete_all":
                deleted, kept = self.guard.delete_all_profiles()
                result = {"deleted": deleted, "kept": kept}
            elif self.path == "/api/open":
                result = {"path": self.guard.open_folder(params["hash"])}
            elif self.path == "/api/settings":
                if not isinstance(params.get("home_ip"), bool):
                    raise ValueError("Invalid setting.")
                self.guard.set_home_ip(params["home_ip"])
                result = {"ok": True}
            elif self.path == "/api/clear_released":
                result = {"removed": self.guard.clear_released()}
            elif self.path == "/api/resume_all":
                resumed, failed = self.guard.resume_all()
                result = {"resumed": resumed, "failed": failed}
            elif self.path == "/api/add":
                blob = base64.b64decode(params["data"], validate=True) if params.get("data") else None
                result = {"hash": self.guard.add_torrent(magnet=params.get("magnet"), blob=blob)}
            elif self.path == "/api/release":
                result = {"destination": self.guard.release_torrent(params["hash"])}
            elif self.path == "/api/retry":
                self.guard.retry_scan(params["hash"])
                result = {"ok": True}
            elif self.path == "/api/remove":
                self.guard.remove_torrent(params["hash"])
                result = {"ok": True}
            elif self.path == "/api/pause":
                self.guard.pause_torrent(params["hash"])
                result = {"ok": True}
            elif self.path == "/api/resume":
                self.guard.resume_torrent(params["hash"])
                result = {"ok": True}
            elif self.path in {"/api/disconnect", "/api/shutdown"}:
                paused = self.guard.disconnect(confirm_active=params.get("confirm_active") is True,
                                               shutdown=self.path == "/api/shutdown")
                result = {"ok": True, "paused": paused}
            else:
                return self.send(404, {"error": "Not found."})
            self.send(200, result)
            if self.path == "/api/shutdown":
                threading.Timer(1, self.server.shutdown).start()
        except (KeyError, ValueError, TypeError, InvalidProfile, UnsafeFile, RPCError, binascii.Error) as exc:
            self.send(400, {"error": str(exc)[:700]})
        except Exception:  # noqa: BLE001 - answer instead of dropping the connection
            log.exception("Request %s failed", self.path)
            self.send(500, {"error": "Unexpected error. Details are in the Torrent Guard log."})


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    guard = Guard()
    Handler.guard = guard
    Handler.token = secrets.token_urlsafe(32)
    threading.Thread(target=guard.loop, daemon=True).start()
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"Torrent Guard {__version__}: http://127.0.0.1:{PORT}" + (" (demo mode)" if DEMO else ""), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
