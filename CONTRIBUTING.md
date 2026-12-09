# Contributing

Thanks for helping improve Torrent Guard! Bug reports, ideas and pull requests are welcome.

## Getting started

```sh
git clone https://github.com/lns2bt/omarchy-torrent-guard.git
cd omarchy-torrent-guard
make demo      # interface with simulated VPN and torrent services, no Docker needed
make test      # unit tests
make lint      # ruff, shellcheck, JavaScript syntax
```

The demo is the fastest way to work on the interface: open <http://127.0.0.1:18765/> and reload after editing `web/`.

## Project layout

| Path | Purpose |
| --- | --- |
| `guard/app.py` | HTTP service, state machine, Docker control via Polkit |
| `guard/scanner.py` | snapshot, ClamAV scan, release (security-critical) |
| `guard/profiles.py` | WireGuard profile validation (security-critical) |
| `guard/transmission.py` | minimal Transmission RPC client |
| `guard/resources.py` | read-only CPU, memory and disk usage |
| `web/` | interface (plain HTML, CSS and JavaScript, no build step) |
| `compose.yaml` | Gluetun + Transmission stack |
| `scripts/` | demo mode and screenshot generator |

## Principles

- **Fail closed.** When in doubt, block the release and explain why. Never weaken a check to make something work.
- **No new runtime dependencies.** The service uses only the Python standard library; the interface has no framework or build step.
- **Least privilege.** No Docker socket for the app, no `docker` group, no automatic extraction or execution.
- **Plain language.** Messages tell the user what happened and what they can do.

## Pull requests

1. Open an issue first for larger changes so we can agree on the approach.
2. Add or update tests in `tests/test_guard.py`; changes to `scanner.py` or `profiles.py` need tests for the failure cases too.
3. Run `make test lint` and, for interface changes, `make screenshots` if the README images are affected.
4. Add a line to the *Unreleased* section of `CHANGELOG.md`.

Please report security issues privately as described in [SECURITY.md](SECURITY.md), not in public issues.
