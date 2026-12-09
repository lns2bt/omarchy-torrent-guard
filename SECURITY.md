# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's
[private vulnerability reporting](https://github.com/lns2bt/omarchy-torrent-guard/security/advisories/new)
instead. Include the steps to reproduce, the affected version (`torrent-guard --version`) and the impact you expect.

You can expect a first answer within a week. Fixes are released as soon as possible and credited in the changelog unless you prefer otherwise.

## Supported versions

Only the latest release receives security fixes.

## Scope

Issues that are in scope include, for example:

- traffic of the torrent client leaving the VPN tunnel;
- files reaching `~/Downloads` without a completed scan and explicit approval, or differing from what was scanned;
- path traversal, link or special-file tricks via torrent metadata, ZIP archives or WireGuard profiles;
- other websites or local users controlling the service at `127.0.0.1:18765`;
- leaking private keys, the RPC password or magnet links (for example in logs).

Out of scope: malware that ClamAV does not detect (a known limit, documented in the README), and attacks that require the
user's own account to be compromised already.
