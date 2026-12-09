# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.1] — 2026-12-09

### Added
- Connection route in the VPN card: your own public address (masked by default) → WireGuard → VPN exit, with a notice when both addresses are the same. The own address is looked up at `ipinfo.io` on start and after each disconnect and can be turned off in the card.
- *Delete all* for VPN profiles, and a choice to replace the old profiles when importing a new `.conf` or `.zip` (a connected profile is kept until you disconnect; an invalid file deletes nothing).
- Warning when a VPN profile uses the same Mullvad key as a VPN already active on this computer (on import, in the VPN card and before connecting).

### Changed
- Stronger colour accents: glowing logo tile, tinted cards, state colours for the VPN card, pipeline stages and downloads, and brighter secondary text.
- The VPN exit provider is shown without its AS number.

### Fixed
- Safe shutdown and Disconnect refused when the VPN container reported “running” but Transmission had never started.
- Connection resets from a starting Transmission container filled the log with tracebacks; they are now treated as “client unavailable”.

## [0.2.0] — 2026-12-09

Usability, security and packaging overhaul of the initial version (0.1.0).

### Added
- One-command setup with `./install.sh` (packages, services, container images, launcher) and `./uninstall.sh`.
- `torrent-guard` command with `--status`, `--stop` (safe shutdown) and `--version`; *Safe shutdown* action in the launcher.
- Redesigned interface: setup checklist with copyable fixes, filter tabs, cards that put downloads needing review first, themed dialogs instead of browser pop-ups, <kbd>Ctrl</kbd>+<kbd>V</kbd> anywhere for magnet links, drag and drop of `.torrent`, `.conf` and `.zip` files onto the window, *Open folder* and *Clear released*.
- VPN profile management: rename, delete, duplicate detection on import, natural sorting, filter field, exit IP and location.
- Switching VPN profiles pauses running downloads and resumes them automatically; *Resume all*.
- Readable scan results (too large, encrypted, limits, malware name) and live scan phases.
- Optional `clamd` backend, used only when its configuration is at least as strict as the built-in limits.
- Reflink-based scan copies and releases on btrfs/XFS.
- Service log at `~/.local/state/omarchy-torrent-guard/guard.log`; notification if the service cannot start.
- Demo mode with simulated services (`scripts/demo.py`) and screenshot generator.
- CI with tests, ruff, shellcheck and JavaScript syntax checks.

### Changed
- Files of 2 GiB or more are blocked before scanning with a clear explanation. ClamAV cannot scan them, and a retry is not offered.
- Release and removal work while the VPN is disconnected; Transmission clean-up happens on the next connect.
- Safe shutdown and Disconnect skip the password prompt when no container is running.

### Fixed
- Network speed of finished downloads was still counted, showing traffic while nothing ran.
- Magnet links were rejected unless `xt=` was the first parameter, and hybrid v1/v2 links were rejected.
- The interface froze during the Polkit prompt and while large releases were copied.
- An unexpected scan error could leave a download in “Scanning” forever.
- Server errors dropped the connection instead of returning a message.
- Torrents unknown to the app (for example after a container restart) are stopped instead of downloading unattended.

## [0.1.0]

Initial version: VPN-only Transmission in Docker with ClamAV review before release.

[Unreleased]: https://github.com/lns2bt/omarchy-torrent-guard/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/lns2bt/omarchy-torrent-guard/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/lns2bt/omarchy-torrent-guard/releases/tag/v0.2.0
[0.1.0]: https://github.com/lns2bt/omarchy-torrent-guard/tree/f332040
