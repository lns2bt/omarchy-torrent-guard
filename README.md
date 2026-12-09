<p align="center">
  <img src="docs/assets/banner.svg" alt="Torrent Guard — VPN-only torrents for Omarchy, scanned in quarantine" width="100%">
</p>

<p align="center">
  <a href="https://github.com/lns2bt/omarchy-torrent-guard/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/lns2bt/omarchy-torrent-guard/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-7aa2f7"></a>
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-9ece6a">
  <img alt="No dependencies" src="https://img.shields.io/badge/dependencies-stdlib%20only-e0af68">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Omarchy%20%7C%20Arch-bb9af7">
</p>

**Torrent Guard** is a small desktop app for [Omarchy](https://omarchy.org) that downloads torrents **only through a Mullvad WireGuard tunnel**, keeps every download in a **quarantine**, scans it with **ClamAV** and copies it to `~/Downloads` **only after you approve it**.

Your system never connects to the VPN, the torrent client never sees your home folder, and nothing is executed or unpacked automatically.

<p align="center">
  <img src="docs/assets/screenshot-dashboard.png" alt="Torrent Guard dashboard with downloads in every state" width="100%">
</p>

## Features

- **VPN-only by design.** Transmission runs inside the network namespace of a [Gluetun](https://github.com/qdm12/gluetun) container. If the tunnel drops, the client has no network at all. Your host keeps its normal connection.
- **Quarantine → scan → you decide.** Finished downloads are copied to a private snapshot, checked by ClamAV with signatures no older than 48 hours, and wait for your click. The release re-checks every SHA-256 hash and appears in `~/Downloads` all at once.
- **Clear answers instead of log output.** “Too large to scan: movie.mkv (3.4 GiB)”, “x.zip is encrypted”, “Malware detected in setup.exe” — every block explains what happened and whether a retry can help.
- **Feels native on Omarchy.** Follows your current theme, opens as an app window from the launcher, sends desktop notifications, and has a `torrent-guard` command.
- **Fast and frugal.** Scan copies and releases use reflinks on btrfs/XFS (no extra disk space). The optional ClamAV daemon saves ~15 s per scan.
- **Comfortable.** Press <kbd>Ctrl</kbd>+<kbd>V</kbd> anywhere to add a magnet link, drop `.torrent` or WireGuard files onto the window, switch VPN servers while downloads automatically pause and resume, filter downloads, and compare your own address with the VPN exit at a glance.
- **No seeding after completion**, no Docker group, no background daemon of its own when you are done: **Safe shutdown** stops everything.

## Quick start

```sh
git clone https://github.com/lns2bt/omarchy-torrent-guard.git
cd omarchy-torrent-guard
./install.sh
```

The installer asks before each `sudo` step. It installs `docker`, `docker-compose` and `clamav` if needed, enables Docker on demand and the virus-signature updater, pre-downloads the two container images, and adds **Torrent Guard** to the app launcher.

Then:

1. Create a WireGuard configuration at **mullvad.net → Account → WireGuard configuration** (a single `.conf` or a ZIP of several).
2. Open **Torrent Guard** (<kbd>Super</kbd>+<kbd>Space</kbd>), drop the file onto the window and click **Connect**. A password prompt authorizes Docker once per connect.
3. Paste a magnet link. When the card says **Ready to release**, click **Release to Downloads**.

> [!TIP]
> Want to look around first? `python3 scripts/demo.py` runs the full interface against simulated VPN and torrent services. It needs no Docker, VPN or password and touches none of your files.

## How it works

<p align="center">
  <img src="docs/assets/architecture.svg" alt="Architecture: app window and Python service on the desktop, Gluetun and Transmission in Docker, Mullvad on the internet, and the release path from quarantine to Downloads" width="100%">
</p>

| Component | Runs as | Can reach |
| --- | --- | --- |
| App window | your user (Chromium app) | only `127.0.0.1:18765` |
| Torrent Guard service | your user, Python standard library | Transmission RPC and Gluetun status on `127.0.0.1`, its data folder, `~/Downloads` |
| Gluetun | container started via Polkit | Mullvad WireGuard endpoint only (firewall kill switch) |
| Transmission 4 | container, `no-new-privileges`, your UID | Gluetun's network; writes only to `quarantine/` |
| ClamAV | your user (`clamscan`) or `clamd` via passed file descriptors | the private scan copy |

<p align="center">
  <img src="docs/assets/screenshot-review.png" alt="Needs review view with one clean download and two blocked ones" width="100%">
</p>

## Everyday use

| You want to… | Do this |
| --- | --- |
| Add a download | Paste a magnet link (<kbd>Ctrl</kbd>+<kbd>V</kbd> works anywhere), use **.torrent file**, or drop the file onto the window |
| Release a clean download | **Release to Downloads** → files appear in `~/Downloads/<name>/` |
| Change VPN server | Pick another profile → **Switch** (running downloads pause and resume by themselves) |
| Stop for today | **Safe shutdown**, the launcher's *Safe shutdown* action, or `torrent-guard --stop` |
| Check from a terminal | `torrent-guard --status` |

Closing just the window keeps downloads and scans running. **Disconnect** stops the VPN and torrent containers but keeps the window. Neither action deletes quarantine. Downloads paused by a disconnect resume only when you click **Resume** (or **Resume all**).

## Security model and limits

Torrent Guard reduces risk; it does not make untrusted files safe. Please read these points:

- **A clean scan is not a guarantee.** ClamAV misses new or targeted malware. Treat released programs and scripts with care and run high-risk software in a VM.
- **Files of 2 GiB or more cannot be released.** ClamAV 1.x cannot scan single files that large. Such downloads are blocked with a clear explanation instead of being waved through. Archives that unpack to more than 4 GiB, contain too many files, nest too deeply or are encrypted are blocked as well.
- **Fail closed.** Missing or outdated signatures, links or special files in a torrent, unexpected paths, or any change to the files after the scan block the release.
- **Local only.** The web service binds to `127.0.0.1`, rejects foreign `Host` headers, and requires a per-session token plus an exact `Origin` for every change. Request bodies (private keys, magnet links) are never logged.
- **Least privilege.** The app never gets the Docker socket and you do not need the `docker` group (which is root-equivalent). Docker runs only through an explicit Polkit prompt when you click **Connect** or **Disconnect**.
- **Validated VPN profiles.** Imports accept only the WireGuard keys, address, endpoint and keepalive, require a full IPv4 tunnel, reject `PostUp`-style hooks, and never extract ZIP files to disk.
- **Address check.** The VPN card shows your own public address (masked until you click the eye) next to the VPN exit, and warns if both are the same. To find your own address, the app asks `ipinfo.io` directly, deliberately outside the tunnel, once on start and after each disconnect. Click **Turn off** in the card to stop this lookup.
- **Port forwarding.** Mullvad does not offer it, so incoming peer connections are limited. Well-seeded torrents work fine.

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## Configuration

Everything works without configuration. Optional tweaks:

<details>
<summary><b>Faster scans with the ClamAV daemon</b></summary>

By default every scan starts `clamscan`, which first loads the signatures (~15 s, ~1 GB RAM while scanning). The daemon keeps them in memory permanently (~1 GB RAM). Torrent Guard uses `clamd` **only** if `/etc/clamav/clamd.conf` is at least as strict as its own settings. With clamd's defaults, large files would otherwise be skipped silently. Add:

```
MaxFileSize 2000M
MaxScanSize 4000M
MaxScanTime 1200000
AlertExceedsMax yes
AlertEncrypted yes
```

then run `sudo systemctl enable --now clamav-daemon.service`. The **System** card shows which scanner is active.
</details>

<details>
<summary><b>Files and folders</b></summary>

| Path | Content |
| --- | --- |
| `~/.local/share/omarchy-torrent-guard/` | profiles (private keys), quarantine, scan copies, state. Private (`0700`); never share it |
| `~/.local/state/omarchy-torrent-guard/guard.log` | service log (one rotated copy at 1 MB) |
| `~/.local/share/applications/omarchy-torrent-guard.desktop` | launcher entry |
| `~/.local/bin/torrent-guard` | command-line shortcut |

Environment variables for development: `TORRENT_GUARD_DATA`, `TORRENT_GUARD_DOWNLOADS`, `TORRENT_GUARD_THEME=default`.
</details>

## Troubleshooting

<details>
<summary><b>The setup card shows open items</b></summary>

Each item comes with the exact command to fix it (click to copy). Running `./install.sh` again is always safe.
</details>

<details>
<summary><b>Connect fails or takes long</b></summary>

The first connect downloads the containers unless the installer already did. Make sure `docker.socket` is enabled, `/dev/net/tun` exists (`sudo modprobe tun`), and ports `18000`, `19091` and `18765` on localhost are free. Inspect the containers with:

```sh
sudo docker compose --project-directory . --env-file ~/.local/share/omarchy-torrent-guard/compose.env -f compose.yaml ps
```
</details>

<details>
<summary><b>“Key already in use” / the VPN never becomes ready while this computer also uses Mullvad</b></summary>

A Mullvad WireGuard key belongs to one device. If this computer already runs a Mullvad tunnel (for example via NetworkManager) with the same key, the second tunnel inside Torrent Guard does not come up reliably. The VPN card warns about this. Fix: on [mullvad.net](https://mullvad.net/account/wireguard-config) generate a **new key** for Torrent Guard, download its configuration, import it, and delete the old profiles. Running both VPNs at the same time is fine with separate keys.
</details>

<details>
<summary><b>“Tracker unreachable” or “no seeders”</b></summary>

The VPN works; that tracker cannot supply a complete copy. The client keeps searching via DHT. Try a well-seeded torrent or wait.
</details>

<details>
<summary><b>The window shows “Service offline”</b></summary>

Start Torrent Guard again from the launcher. If it does not come up, the launcher shows a notification; details are in `~/.local/state/omarchy-torrent-guard/guard.log`.
</details>

## Development

```sh
make test         # unit tests (python3 -m unittest)
make lint         # ruff, shellcheck, node --check
make demo         # UI with simulated VPN and torrent services
make screenshots  # regenerate docs/assets/*.png (needs Chromium)
```

The project has no runtime dependencies beyond the Python standard library, Docker and ClamAV. See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## Uninstall

```sh
./uninstall.sh          # stops everything, removes launcher and containers, keeps your data
./uninstall.sh --purge  # also deletes profiles, quarantine and logs (asks first)
```

Files you released to `~/Downloads` are never touched.

## Legal

Use Torrent Guard only for content you are allowed to download and share, such as Linux distributions or freely licensed media. The project is not affiliated with Mullvad, Omarchy, ClamAV, Gluetun or Transmission. Names are used only to describe compatibility.

## License

[MIT](LICENSE)
