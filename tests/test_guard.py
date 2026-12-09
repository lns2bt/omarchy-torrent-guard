import base64
import io
import json
from pathlib import Path
import shutil
import tempfile
import threading
import unittest
import zipfile
from unittest.mock import patch

from guard.app import Guard, connection_report, valid_magnet
from guard.resources import Usage
from guard.profiles import InvalidProfile, import_profiles
import socket
from guard.scanner import TooLarge, UnsafeFile, check_sizes, clamd_ready, explain, release, safe_parts, scan, snapshot


def setUpModule():
    # Never contact ipinfo.io from tests: the lookup goes to a closed local port instead.
    # Host interfaces are only read in the tests that patch them explicitly.
    for patcher in (patch("guard.app.HOME_IP_URL", "http://127.0.0.1:9/"),
                    patch("guard.app.host_tunnels", return_value={})):
        patcher.start()
        unittest.addModuleCleanup(patcher.stop)


PRIVATE = base64.b64encode(bytes(range(32))).decode()
PUBLIC = base64.b64encode(bytes(range(32, 64))).decode()
PROFILE = (f"[Interface]\nPrivateKey = {PRIVATE}\nAddress = 10.64.0.2/32, fd00::1/128\n"
           f"DNS = 10.64.0.1\n[Peer]\nPublicKey = {PUBLIC}\n"
           "AllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 185.1.2.3:51820\n").encode()


class ProfileTests(unittest.TestCase):
    def test_zip_import_and_reject_hooks(self):
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr("relays/../server.conf", PROFILE)
        profiles = import_profiles(archive.getvalue(), "mullvad.zip")
        self.assertEqual(len(profiles), 1)
        self.assertNotIn("DNS", profiles[0]["config"])
        with self.assertRaises(InvalidProfile):
            import_profiles(PROFILE + b"PostUp = curl example.com\n", "server.conf")

    def test_reject_non_full_tunnel(self):
        with self.assertRaises(InvalidProfile):
            import_profiles(PROFILE.replace(b"0.0.0.0/0", b"192.0.0.0/8"), "server.conf")


class ConnectionStatusTests(unittest.TestCase):
    def test_tracker_failure_and_no_seeders_are_distinct(self):
        stalled = {"errorString": "Connection failed", "peersConnected": 0,
                   "trackerStats": [{"hasAnnounced": True, "lastAnnounceSucceeded": False}]}
        self.assertIn("Tracker unreachable", connection_report(stalled, "running"))
        stalled["trackerStats"].append({"hasAnnounced": True, "lastAnnounceSucceeded": True,
                                        "seederCount": 0})
        self.assertIn("reports no seeders", connection_report(stalled, "running"))
        self.assertIn("VPN unavailable", connection_report(stalled, "stopped"))


class SnapshotTests(unittest.TestCase):
    def test_bad_paths_and_links(self):
        for path in ("../secret", "/etc/passwd", "a/../../secret", "a\\secret"):
            with self.assertRaises(UnsafeFile):
                safe_parts(path)
        with tempfile.TemporaryDirectory() as base:
            root = Path(base)
            source = root / "quarantine"
            source.mkdir()
            (source / "safe.txt").symlink_to("/etc/passwd")
            with self.assertRaises(UnsafeFile):
                snapshot(source, root / "snapshot", [{"name": "safe.txt", "length": 0, "bytesCompleted": 0}])

    def test_snapshot_and_release_recheck_hash(self):
        with tempfile.TemporaryDirectory() as base:
            root = Path(base)
            source = root / "quarantine"; source.mkdir()
            (source / "file.txt").write_text("safe data")
            files = [{"name": "file.txt", "length": 9, "bytesCompleted": 9}]
            snap = root / "snapshot"
            hashes = snapshot(source, snap, files)
            (source / "file.txt").write_text("changed after scan")
            downloads = root / "Downloads"
            destination = Path(release(snap, downloads, hashes, "Demo"))
            self.assertEqual((destination / "file.txt").read_text(), "safe data")
            (snap / "file.txt").write_text("changed snapshot")
            with self.assertRaises(UnsafeFile):
                release(snap, downloads, hashes, "Demo")
            self.assertEqual(list(downloads.iterdir()), [destination])


class FakeRPC:
    def list(self):
        return [{"hashString": "abc", "status": 0}]

    def stop(self, key):
        pass

    def remove(self, key):
        pass


class TrackingRPC:
    def __init__(self):
        self.row = {"hashString": "abc", "status": 4, "isFinished": False,
                    "leftUntilDone": 80, "downloadDir": "/downloads/123", "name": "Test",
                    "percentDone": .2, "rateDownload": 1000, "rateUpload": 50,
                    "sizeWhenDone": 100, "totalSize": 100, "peersConnected": 4,
                    "peersSendingToUs": 2, "eta": 60, "errorString": "", "trackerStats": [], "files": []}
        self.calls = []

    def list(self):
        return [dict(self.row)]

    def set_safety(self):
        self.calls.append("safe")

    def stop(self, key):
        self.calls.append("stop")
        self.row["status"] = 0

    def start(self, key):
        self.calls.append("start")
        self.row["status"] = 4


class ReleaseTests(unittest.TestCase):
    def test_cannot_release_unscanned_download(self):
        with tempfile.TemporaryDirectory() as base:
            root = Path(base)
            app = Guard(root / "state", root / "Downloads", FakeRPC())
            app.state["torrents"]["abc"] = {"state": "downloading", "name": "Demo", "folder": "123"}
            with self.assertRaises(ValueError):
                app.release_torrent("abc")
            self.assertFalse((root / "Downloads").exists())

    def test_vpn_must_be_running_before_adding_torrent(self):
        with tempfile.TemporaryDirectory() as base:
            app = Guard(Path(base) / "state", Path(base) / "Downloads", FakeRPC())
            with patch.object(app, "vpn_status", return_value="stopped"):
                with self.assertRaisesRegex(ValueError, "VPN unavailable"):
                    app.add_torrent(magnet="magnet:?xt=urn:btih:" + "a" * 40)
            self.assertFalse(list((app.root / "quarantine").iterdir()))

    def test_scan_fails_closed_without_current_signatures(self):
        with tempfile.TemporaryDirectory() as base:
            path = Path(base)
            with self.assertRaisesRegex(UnsafeFile, "signatures"):
                scan(path, path / "missing")

    def test_remove_cleans_quarantine_but_keeps_released_files(self):
        with tempfile.TemporaryDirectory() as base:
            root = Path(base)
            app = Guard(root / "state", root / "Downloads", FakeRPC())
            folder = app.root / "quarantine" / "123"
            folder.mkdir()
            (folder / "junk").write_text("untrusted")
            downloads = app.downloads / "Already released"
            downloads.mkdir(parents=True)
            (downloads / "file").write_text("trusted")
            app.state["torrents"]["abc"] = {"state": "released", "name": "Demo", "folder": "123"}
            app.remove_torrent("abc")
            self.assertFalse(folder.exists())
            self.assertEqual((downloads / "file").read_text(), "trusted")


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.rpc = TrackingRPC()
        self.app = Guard(Path(self.temp.name) / "state", Path(self.temp.name) / "Downloads", self.rpc)
        self.app.state["torrents"]["abc"] = {"state": "downloading", "name": "Test", "folder": "123"}

    def test_progress_peers_and_manual_resume_only(self):
        with patch.object(self.app, "vpn_status", return_value="running"):
            self.app.poll()
            item = self.app.public()["torrents"][0]
            self.assertEqual((item["downloaded"], item["size"], item["peers"], item["active_peers"]), (20, 100, 4, 2))
            self.app.pause_torrent("abc")
            self.assertEqual(self.rpc.calls[-1], "stop")
            self.app.poll()
            self.assertEqual(self.app.state["torrents"]["abc"]["state"], "paused")
            self.assertEqual(self.rpc.calls[-1], "safe")
            self.app.resume_torrent("abc")
            self.assertEqual(self.rpc.calls[-1], "start")

    def test_disconnect_requires_confirmation_then_keeps_manual_pause(self):
        with patch.object(self.app, "vpn_status", return_value="running"), \
                patch("guard.app.subprocess.run") as command:
            command.return_value.returncode = 0
            with self.assertRaisesRegex(ValueError, "Confirm"):
                self.app.disconnect()
            command.assert_not_called()
            self.app.disconnect(confirm_active=True)
            self.assertEqual(self.app.state["torrents"]["abc"]["state"], "paused")
            self.assertEqual(self.rpc.calls, ["stop"])
            self.assertEqual(command.call_args.args[0][-3:], ["down", "--timeout", "20"])

    def test_safe_shutdown_waits_for_scans(self):
        self.app.state["torrents"]["abc"]["state"] = "scanning"
        with patch("guard.app.subprocess.run") as command:
            with self.assertRaisesRegex(ValueError, "scan to finish"):
                self.app.disconnect(confirm_active=True, shutdown=True)
            command.assert_not_called()

    def test_shutdown_pauses_active_download_and_stops_controller(self):
        with patch.object(self.app, "vpn_status", return_value="running"), \
                patch("guard.app.subprocess.run") as command:
            command.return_value.returncode = 0
            self.assertEqual(self.app.disconnect(confirm_active=True, shutdown=True), 1)
        self.assertTrue(self.app.stopping.is_set())
        self.assertEqual(self.app.state["torrents"]["abc"]["state"], "paused")
        self.assertEqual(self.rpc.row["status"], 0)

    def test_failed_privilege_prompt_does_not_resume_torrent(self):
        with patch.object(self.app, "vpn_status", return_value="running"), \
                patch("guard.app.subprocess.run") as command:
            command.return_value.returncode = 1
            command.return_value.stderr = "Authorization denied."
            with self.assertRaisesRegex(ValueError, "remain paused"):
                self.app.disconnect(confirm_active=True)
        self.assertEqual(self.app.state["torrents"]["abc"]["state"], "paused")
        self.assertEqual(self.rpc.row["status"], 0)

    def test_interrupted_scan_is_rescheduled_only_after_stopped_completion(self):
        self.app.state["torrents"]["abc"]["state"] = "scanning"
        self.app.persist()
        other = Guard(self.app.root, self.app.downloads, self.rpc)
        item = other.state["torrents"]["abc"]
        self.assertEqual(item["state"], "blocked")
        self.assertTrue(item["rescan_pending"])
        self.rpc.row.update(status=0, isFinished=True, leftUntilDone=0, files=[{"name": "test", "length": 100, "bytesCompleted": 100}])
        completed = threading.Event()
        with patch.object(other, "_scan_job", side_effect=lambda *_: completed.set()):
            other.poll()
            self.assertTrue(completed.wait(2))
        self.assertEqual(item["state"], "scanning")

    def test_resources_are_readable_without_docker(self):
        value = Usage(self.app.root).sample()
        self.assertIsNotNone(value["app"])
        self.assertEqual((value["quarantine"], value["snapshots"]), (0, 0))

    def test_existing_released_download_displays_full_size(self):
        item = self.app.state["torrents"]["abc"]
        item.update(state="released", size=987654, progress=1)
        self.assertEqual(self.app.public()["torrents"][0]["downloaded"], 987654)


class OfflineRPC:
    def list(self):
        from guard.transmission import RPCError
        raise RPCError("Torrent client unavailable.")


class RegressionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_magnet_parameter_order_and_hybrid_links(self):
        h = "a" * 40
        self.assertTrue(valid_magnet("magnet:?xt=urn:btih:" + h))
        self.assertTrue(valid_magnet("magnet:?dn=Ubuntu&tr=udp%3A%2F%2Fx&xt=urn:btih:" + h))
        self.assertTrue(valid_magnet("magnet:?xt=urn:btmh:1220" + "b" * 64 + "&xt=urn:btih:" + h))
        self.assertFalse(valid_magnet("magnet:?dn=x&xt=urn:btih:short"))
        self.assertFalse(valid_magnet("https://example.com/?xt=urn:btih:" + h))

    def test_finished_items_report_no_ghost_traffic(self):
        app = Guard(self.root / "state", self.root / "Downloads", FakeRPC())
        app.state["torrents"]["abc"] = {"state": "released", "name": "Old", "folder": "123",
                                        "speed": 57000, "upload_speed": 10, "peers": 3}
        item = app.public()["torrents"][0]
        self.assertEqual((item["speed"], item["upload_speed"], item["peers"]), (0, 0, 0))

    def test_release_and_remove_work_while_disconnected(self):
        app = Guard(self.root / "state", self.root / "Downloads", OfflineRPC())
        folder = "0" * 32
        source = app.root / "quarantine" / folder
        source.mkdir()
        (source / "file.txt").write_text("safe data")
        hashes = snapshot(source, app.root / "snapshots" / folder,
                          [{"name": "file.txt", "length": 9, "bytesCompleted": 9}])
        app.state["torrents"]["abc"] = {"state": "ready", "name": "Demo", "folder": folder, "hashes": hashes}
        with patch.object(app, "notify"):
            destination = Path(app.release_torrent("abc"))
        self.assertEqual((destination / "file.txt").read_text(), "safe data")
        self.assertEqual(app.state["pending_removal"], {"abc": folder})
        app.remove_torrent("abc")
        self.assertNotIn("abc", app.state["torrents"])
        # The next successful poll removes the torrent from Transmission and its quarantine copy.
        rpc = TrackingRPC(); rpc.row["hashString"] = "abc"; rpc.remove = lambda key: rpc.calls.append("remove")
        app.rpc = rpc
        with patch.object(app, "vpn_status", return_value="running"):
            app.poll()
        self.assertIn("remove", rpc.calls)
        self.assertFalse(source.exists())
        self.assertEqual(app.state["pending_removal"], {})

    def test_unexpected_scan_error_fails_closed(self):
        app = Guard(self.root / "state", self.root / "Downloads", FakeRPC())
        app.state["torrents"]["abc"] = {"state": "scanning", "name": "Demo", "folder": "123"}
        (app.root / "quarantine" / "123").mkdir()
        with patch("guard.app.snapshot", side_effect=RuntimeError("boom")), patch.object(app, "notify"), \
                self.assertLogs("torrent-guard", "ERROR"):
            app._scan_job("abc", [])
        self.assertEqual(app.state["torrents"]["abc"]["state"], "blocked")

    def test_status_stays_responsive_during_docker_prompt(self):
        app = Guard(self.root / "state", self.root / "Downloads", FakeRPC())
        app.state["profiles"].append({"id": "p1", "name": "at-vie"})
        (app.root / "profiles" / "p1.conf").write_text("x")
        started, release = threading.Event(), threading.Event()
        def slow(*_args, **_kwargs):
            started.set(); release.wait(5)
            class Result: returncode = 0; stderr = ""
            return Result()
        with patch("guard.app.subprocess.run", side_effect=slow), patch.object(app, "vpn_status", return_value="unavailable"):
            worker = threading.Thread(target=app.apply_profile, args=("p1",)); worker.start()
            self.assertTrue(started.wait(2))
            result = {}
            reader = threading.Thread(target=lambda: result.update(app.public())); reader.start(); reader.join(2)
            self.assertEqual(result.get("busy"), "connecting")
            with self.assertRaisesRegex(ValueError, "Please wait"):
                app.disconnect(confirm_active=True)
            release.set(); worker.join(5)
        self.assertEqual(app.state["active"], "p1")
        self.assertIsNone(app.busy)


class FeatureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_files_over_two_gib_are_explained_and_not_retried(self):
        files = [{"name": "Movie/movie.mkv", "length": 3 * 1024**3, "bytesCompleted": 3 * 1024**3},
                 {"name": "Movie/info.nfo", "length": 10, "bytesCompleted": 10}]
        with self.assertRaisesRegex(TooLarge, r'"movie.mkv" \(3.0 GiB\).*up to 2 GiB'):
            check_sizes(files)
        app = Guard(self.root / "state", self.root / "Downloads", FakeRPC())
        app.state["torrents"]["abc"] = {"state": "scanning", "name": "Movie", "folder": "123"}
        (app.root / "quarantine" / "123").mkdir()
        with patch.object(app, "notify"):
            app._scan_job("abc", files)
        item = app.public()["torrents"][0]
        self.assertTrue(item["too_large"])
        self.assertEqual(item["state"], "blocked")
        with self.assertRaisesRegex(ValueError, "Retrying cannot help"):
            app.retry_scan("abc")

    def test_clamav_findings_become_readable(self):
        report = ("/s/a/big.iso: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n"
                  "/s/a/x.zip: Heuristics.Encrypted.Zip FOUND\n/s/a/bad.exe: Win.Trojan.Agent-1 FOUND\n")
        text = explain(report)
        self.assertIn('"big.iso" is larger than ClamAV can scan', text)
        self.assertIn('"x.zip" is encrypted', text)
        self.assertIn('Malware detected in "bad.exe": Win.Trojan.Agent-1', text)

    def test_clamd_only_used_with_strict_limits(self):
        sock_path = self.root / "clamd.ctl"
        server = socket.socket(socket.AF_UNIX); server.bind(str(sock_path)); self.addCleanup(server.close)
        conf = self.root / "clamd.conf"
        conf.write_text(f"LocalSocket {sock_path}\n")
        with patch("guard.scanner.shutil.which", return_value="/usr/bin/clamdscan"):
            self.assertFalse(clamd_ready(conf)[0])  # defaults: 100 MB, no alerts
            conf.write_text(f"LocalSocket {sock_path}\nMaxFileSize 2000M\nMaxScanSize 4000M\n"
                            "AlertExceedsMax yes\nAlertEncrypted yes\n")
            self.assertEqual(clamd_ready(conf), (True, "clamd"))
            sock_path.unlink()
            self.assertFalse(clamd_ready(conf)[0])

    def test_profiles_dedupe_rename_delete(self):
        app = Guard(self.root / "state", self.root / "Downloads", FakeRPC())
        self.assertEqual(app.import_vpn("at-vie-wg-010.conf", PROFILE), (1, 0))
        self.assertEqual(app.import_vpn("copy.conf", PROFILE), (0, 1))
        other = PROFILE.replace(b"185.1.2.3", b"185.1.2.4")
        app.import_vpn("at-vie-wg-002.conf", other)
        self.assertEqual([p["name"] for p in app.state["profiles"]], ["at-vie-wg-002", "at-vie-wg-010"])
        first = app.state["profiles"][0]["id"]
        app.rename_profile(first, "Vienna <fast>")
        self.assertEqual(app._profile(first)["name"], "Vienna _fast_")
        app.state["active"] = first
        with patch.object(app, "vpn_status", return_value="running"):
            with self.assertRaisesRegex(ValueError, "in use"):
                app.delete_profile(first)
        with patch.object(app, "vpn_status", return_value="unavailable"), \
                patch("guard.app.stack_running", return_value=False):
            app.delete_profile(first)
        self.assertIsNone(app.state["active"])
        self.assertFalse((app.root / "profiles" / (first + ".conf")).exists())

    def _three_profiles(self):
        app = Guard(self.root / "state", self.root / "Downloads", FakeRPC())
        for number in (2, 3, 4):
            app.import_vpn(f"at-vie-wg-00{number}.conf", PROFILE.replace(b"185.1.2.3", f"185.1.2.{number}".encode()))
        return app

    def test_delete_all_profiles_keeps_only_the_connected_one(self):
        app = self._three_profiles()
        app.state["active"] = app.state["profiles"][1]["id"]
        with patch.object(app, "vpn_status", return_value="running"):
            self.assertEqual(app.delete_all_profiles(), (2, 1))
        self.assertEqual([p["id"] for p in app.state["profiles"]], [app.state["active"]])
        self.assertEqual(len(list((app.root / "profiles").iterdir())), 1)
        with patch.object(app, "vpn_status", return_value="unavailable"), \
                patch("guard.app.stack_running", return_value=False):
            self.assertEqual(app.delete_all_profiles(), (1, 0))
        self.assertEqual(app.state["profiles"], [])
        self.assertIsNone(app.state["active"])

    def test_import_with_replace_swaps_profiles(self):
        app = self._three_profiles()
        new = PROFILE.replace(b"185.1.2.3", b"185.9.9.9")
        with patch.object(app, "vpn_status", return_value="unavailable"), \
                patch("guard.app.stack_running", return_value=False):
            self.assertEqual(app.import_vpn("gb-mnc-wg-001.conf", new, replace=True), (1, 0))
        self.assertEqual([p["name"] for p in app.state["profiles"]], ["gb-mnc-wg-001"])
        self.assertEqual(len(list((app.root / "profiles").iterdir())), 1)

    def test_invalid_file_with_replace_deletes_nothing(self):
        app = self._three_profiles()
        with self.assertRaises(InvalidProfile):
            app.import_vpn("broken.conf", b"not a profile", replace=True)
        self.assertEqual(len(app.state["profiles"]), 3)

    def test_switch_pauses_then_resumes_automatically(self):
        rpc = TrackingRPC()
        app = Guard(self.root / "state", self.root / "Downloads", rpc)
        app.state["profiles"].append({"id": "p1", "name": "at-vie"})
        (app.root / "profiles" / "p1.conf").write_text("x")
        app.state["torrents"]["abc"] = {"state": "downloading", "name": "Test", "folder": "123"}
        with patch("guard.app.subprocess.run") as command, patch.object(app, "vpn_status", return_value="running"):
            command.return_value.returncode = 0
            with self.assertRaisesRegex(ValueError, "Confirm"):
                app.apply_profile("p1")
            app.apply_profile("p1", confirm_active=True)
            self.assertEqual(app.state["torrents"]["abc"]["state"], "paused")
            app.poll()
        self.assertEqual(app.state["torrents"]["abc"]["state"], "downloading")
        self.assertEqual(rpc.calls[-1], "start")

    def test_failed_switch_keeps_downloads_paused(self):
        rpc = TrackingRPC()
        app = Guard(self.root / "state", self.root / "Downloads", rpc)
        app.state["profiles"].append({"id": "p1", "name": "at-vie"})
        (app.root / "profiles" / "p1.conf").write_text("x")
        app.state["torrents"]["abc"] = {"state": "downloading", "name": "Test", "folder": "123"}
        with patch("guard.app.subprocess.run") as command, patch.object(app, "vpn_status", return_value="running"):
            command.return_value.returncode, command.return_value.stderr = 1, "denied"
            with self.assertRaises(ValueError):
                app.apply_profile("p1", confirm_active=True)
            app.poll()
        item = app.state["torrents"]["abc"]
        self.assertEqual(item["state"], "paused")
        self.assertNotIn("resume_after_connect", item)

    def test_shutdown_skips_password_prompt_when_nothing_runs(self):
        app = Guard(self.root / "state", self.root / "Downloads", OfflineRPC())
        with patch.object(app, "vpn_status", return_value="unavailable"), \
                patch("guard.app.stack_running", return_value=False), patch("guard.app.subprocess.run") as command:
            app.disconnect(shutdown=True)
        command.assert_not_called()
        self.assertTrue(app.stopping.is_set())
        with patch.object(app, "vpn_status", return_value="unavailable"), \
                patch("guard.app.stack_running", return_value=True), patch("guard.app.subprocess.run") as command:
            command.return_value.returncode = 0
            app.disconnect()
        command.assert_called_once()

    def test_resume_all(self):
        rpc = TrackingRPC(); rpc.row["status"] = 0
        app = Guard(self.root / "state", self.root / "Downloads", rpc)
        app.state["torrents"]["abc"] = {"state": "paused", "name": "Test", "folder": "123"}
        app.state["torrents"]["gone"] = {"state": "paused", "name": "Gone", "folder": "456"}
        with patch.object(app, "vpn_status", return_value="running"):
            self.assertEqual(app.resume_all(), (1, 1))
        self.assertEqual(app.state["torrents"]["abc"]["state"], "downloading")


class HomeAddressTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = Guard(Path(self.temp.name) / "state", Path(self.temp.name) / "Downloads", OfflineRPC())

    def lookup(self, payload):
        response = io.BytesIO(json.dumps(payload).encode())
        with patch("guard.app.urllib.request.urlopen", return_value=response) as opened:
            self.app._fetch_home_ip()
        return opened

    def test_lookup_parses_and_strips_asn(self):
        opened = self.lookup({"ip": "198.51.100.23", "city": "Innsbruck", "country": "AT", "org": "AS8447 A1 Telekom"})
        self.assertEqual(self.app.home_ip, {"ip": "198.51.100.23", "city": "Innsbruck", "country": "AT",
                                            "organization": "A1 Telekom"})
        self.assertEqual(opened.call_args.args[0].get_header("User-agent"), "torrent-guard")
        self.assertFalse(self.app.home_pending)

    def test_failed_lookup_keeps_previous_address(self):
        self.lookup({"ip": "198.51.100.23"})
        with patch("guard.app.urllib.request.urlopen", side_effect=OSError("offline")):
            self.app._fetch_home_ip()
        self.assertEqual(self.app.home_ip["ip"], "198.51.100.23")

    def test_leak_only_when_tunnel_runs_with_real_address(self):
        self.lookup({"ip": "198.51.100.23"})
        self.app.exit_ip = {"ip": "198.51.100.23"}
        self.app.vpn = "stopped"
        self.assertFalse(self.app._leak())
        self.app.vpn = "running"
        self.assertTrue(self.app._leak())
        self.app.exit_ip = {"ip": "203.0.113.42"}
        self.assertFalse(self.app._leak())

    def test_turning_off_forgets_address_and_stops_lookups(self):
        self.lookup({"ip": "198.51.100.23"})
        self.app.set_home_ip(False)
        self.assertEqual(self.app.home_status(), {"enabled": False, "pending": False, "ip": None})
        self.assertFalse(Guard(self.app.root, self.app.downloads, OfflineRPC()).state["settings"]["home_ip"])
        with patch("guard.app.threading.Thread") as thread:
            self.app.refresh_home_ip()
        thread.assert_not_called()

    def test_disconnect_refreshes_but_shutdown_does_not(self):
        with patch.object(self.app, "vpn_status", return_value="unavailable"), \
                patch("guard.app.stack_running", return_value=False), \
                patch.object(self.app, "refresh_home_ip") as refresh:
            self.app.disconnect()
            refresh.assert_called_once()
            refresh.reset_mock()
            self.app.disconnect(shutdown=True)
            refresh.assert_not_called()


class StuckStartTests(unittest.TestCase):
    def test_stop_works_when_vpn_runs_but_transmission_never_started(self):
        with tempfile.TemporaryDirectory() as temp:
            app = Guard(Path(temp) / "state", Path(temp) / "Downloads", OfflineRPC())
            with patch.object(app, "vpn_status", return_value="running"), \
                    patch("guard.app.transmission_running", return_value=True):
                with self.assertRaises(ValueError):
                    app.disconnect(shutdown=True)
            with patch.object(app, "vpn_status", return_value="running"), \
                    patch("guard.app.transmission_running", return_value=False), \
                    patch("guard.app.subprocess.run") as command:
                command.return_value.returncode = 0
                app.disconnect(shutdown=True)
            command.assert_called_once()
            self.assertTrue(app.stopping.is_set())

    def test_connection_reset_counts_as_client_unavailable(self):
        from guard.transmission import RPCError, Transmission
        with patch("guard.transmission.urllib.request.urlopen", side_effect=ConnectionResetError(104, "reset")):
            with self.assertRaises(RPCError):
                Transmission("secret").list()


class SharedKeyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = Guard(Path(self.temp.name) / "state", Path(self.temp.name) / "Downloads", OfflineRPC())
        self.app.import_vpn("at-vie-wg-001.conf", PROFILE)
        self.profile = self.app.state["profiles"][0]["id"]

    def test_profile_with_host_address_is_flagged(self):
        with patch("guard.app.host_tunnels", return_value={"10.64.0.2": "Omarchy WG · ie-dub"}):
            self.assertEqual(self.app.shared_key(fresh=True), {self.profile: "Omarchy WG · ie-dub"})
        with patch("guard.app.host_tunnels", return_value={"192.0.2.10": "wlan"}):
            self.assertEqual(self.app.shared_key(fresh=True), {})

    def test_result_is_cached_between_status_requests(self):
        with patch("guard.app.host_tunnels", return_value={}) as host:
            self.app.shared_key(fresh=True)
            self.app.shared_key()
        host.assert_called_once()

    def test_host_tunnels_skips_loopback_and_docker(self):
        from guard import resources
        addresses = json.dumps([
            {"ifname": "lo", "addr_info": [{"local": "127.0.0.1"}]},
            {"ifname": "owg1", "addr_info": [{"local": "10.64.0.2"}]},
            {"ifname": "docker0", "addr_info": [{"local": "172.17.0.1"}]},
            {"ifname": "br-abc", "addr_info": [{"local": "172.18.0.1"}]}])
        connections = "Omarchy WG \\: Vienna:owg1\nWi-Fi:wlan0\n"

        def run(command, **kwargs):
            return resources.subprocess.CompletedProcess(command, 0, addresses if command[0] == "ip" else connections, "")
        with patch("guard.resources.shutil.which", return_value="/usr/bin/x"), \
                patch("guard.resources.subprocess.run", side_effect=run):
            self.assertEqual(resources.host_tunnels(), {"10.64.0.2": "Omarchy WG : Vienna"})


class LiveScannerTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("clamscan"), "ClamAV is not installed")
    def test_real_signatures_clear_clean_and_block_eicar(self):
        with tempfile.TemporaryDirectory() as base:
            path = Path(base)
            (path / "clean.txt").write_text("Harmless test content")
            self.assertIn("no findings", scan(path))
            # EICAR is an inert industry-standard test signature, not malware.
            eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}" + "$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
            (path / "eicar.com").write_text(eicar)
            with self.assertRaisesRegex(UnsafeFile, "Malware detected in \"eicar.com\""):
                scan(path)


if __name__ == "__main__":
    unittest.main()
