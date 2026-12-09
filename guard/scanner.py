"""Snapshot, scan, and release; fail closed on any missing or changed content."""
import errno
import fcntl
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import time
import uuid


class UnsafeFile(ValueError):
    pass


class TooLarge(UnsafeFile):
    """A file exceeds what ClamAV can scan; retrying cannot help."""


# ClamAV 1.x cannot scan single files of 2 GiB or more, whatever --max-filesize says
# ("scanning files greater than 2147483647 bytes (2 GiB - 1) is not supported").
MAX_FILE = 2**31 - 1
FICLONE = 0x40049409  # Linux ioctl: share extents (btrfs/XFS reflink) instead of copying data.
CLAMD_CONF = Path("/etc/clamav/clamd.conf")


def human(size):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


def check_sizes(files):
    """Fail early and clearly when ClamAV could never clear a file."""
    large = sorted((file for file in files if file.get("length", 0) > MAX_FILE),
                   key=lambda file: -file["length"])
    if large:
        names = ", ".join(f"\"{f['name'].rsplit('/', 1)[-1]}\" ({human(f['length'])})" for f in large[:3])
        more = f" and {len(large) - 3} more" if len(large) > 3 else ""
        raise TooLarge(f"Too large to scan: {names}{more}. ClamAV can only check files up to 2 GiB, "
                       "so this download cannot be released. Remove it, or choose a release that "
                       "splits the content into smaller files.")


def _clone(src_fd, dest):
    """Copy an open file to a new path: reflink first, then in-kernel copy, then plain copy."""
    with dest.open("xb") as output:
        out = output.fileno()
        try:
            fcntl.ioctl(out, FICLONE, src_fd)
            return
        except OSError:
            pass
        os.lseek(src_fd, 0, os.SEEK_SET)
        try:
            while os.copy_file_range(src_fd, out, 1 << 30):
                pass
            return
        except OSError as exc:
            if exc.errno not in (errno.EXDEV, errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP):
                raise
        os.lseek(src_fd, 0, os.SEEK_SET)
        os.ftruncate(out, 0)
        os.lseek(out, 0, os.SEEK_SET)
        while chunk := os.read(src_fd, 1024 * 1024):
            output.write(chunk)


def _sha256(path):
    digest = hashlib.sha256()
    fd = _regular(path)
    try:
        while chunk := os.read(fd, 1024 * 1024):
            digest.update(chunk)
    finally:
        os.close(fd)
    return digest.hexdigest()


def safe_parts(path):
    if not isinstance(path, str) or not path or "\\" in path or "\x00" in path:
        raise UnsafeFile("Invalid torrent file path.")
    parts = PurePosixPath(path).parts
    if any(part in {"", ".", ".."} or any(ord(c) < 32 for c in part) for part in path.split("/")) \
            or PurePosixPath(path).is_absolute() or len(parts) > 20:
        raise UnsafeFile("Unsafe torrent file path.")
    return parts


def _regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode) or os.fstat(fd).st_nlink != 1:
        os.close(fd)
        raise UnsafeFile("Only regular, non-linked files can be scanned.")
    return fd


def _verify_tree(root, expected):
    actual = set()
    for folder, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            entry = Path(folder) / name
            kind = entry.lstat().st_mode
            if not (stat.S_ISDIR(kind) or stat.S_ISREG(kind)) or (stat.S_ISREG(kind) and entry.stat().st_nlink != 1):
                raise UnsafeFile("Quarantine contains a link or special file.")
        for name in files:
            actual.add(str((Path(folder) / name).relative_to(root)))
    if actual != set(expected):
        raise UnsafeFile("Torrent contents do not match the file list.")


def snapshot(source, target, files):
    """Copy completed files to an app-owned directory that the torrent client cannot mount."""
    expected = {}
    for file in files:
        parts = safe_parts(file["name"])
        name = str(Path(*parts))
        if name in expected or file["length"] < 0 or file["bytesCompleted"] != file["length"]:
            raise UnsafeFile("Torrent contains incomplete or duplicate files.")
        expected[name] = file["length"]
    if not expected:
        raise UnsafeFile("There are no completed files to scan.")
    _verify_tree(source, expected)
    target.mkdir(mode=0o700)
    hashes = {}
    try:
        for name, size in expected.items():
            parts = safe_parts(name)
            # Reject symlinked parent directories at every level, including the torrent root.
            parent = source
            for segment in parts[:-1]:
                parent = parent / segment
                if not stat.S_ISDIR(parent.lstat().st_mode):
                    raise UnsafeFile("Torrent contains a linked directory.")
            dest = target.joinpath(*parts)
            dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd = _regular(source.joinpath(*parts))
            try:
                before = os.fstat(fd)
                _clone(fd, dest)
                after = os.fstat(fd)
                if (before.st_size != size or after.st_size != size or before.st_mtime_ns != after.st_mtime_ns
                        or before.st_ctime_ns != after.st_ctime_ns):
                    raise UnsafeFile("A downloaded file changed during the scan snapshot.")
            finally:
                os.close(fd)
            # Hash the app-owned copy: exactly what is scanned and later released.
            if dest.stat().st_size != size:
                raise UnsafeFile("The scan snapshot is incomplete.")
            hashes[name] = _sha256(dest)
        _verify_tree(source, expected)
        return hashes
    except Exception:
        shutil.rmtree(target)
        raise


def _size(value):
    match = re.fullmatch(r"(\d+)([kKmMgG]?)", value.strip())
    if not match:
        return None
    return int(match[1]) * {"": 1, "k": 1024, "m": 1024**2, "g": 1024**3}[match[2].lower()]


def clamd_ready(conf=CLAMD_CONF):
    """Use the faster clamd only when its limits are at least as strict as our clamscan call.

    clamd ignores command-line limits, and its defaults (100 MB, no alerts) would silently
    skip large files. Returns (usable, reason).
    """
    if shutil.which("clamdscan") is None:
        return False, "clamdscan is not installed"
    try:
        settings = {}
        for line in conf.read_text().splitlines():
            parts = line.strip().split(None, 1)
            if parts and not parts[0].startswith("#"):
                settings[parts[0].lower()] = parts[1].strip() if len(parts) > 1 else ""
    except OSError:
        return False, "clamd.conf is not readable"
    socket = Path(settings.get("localsocket", "/run/clamav/clamd.ctl"))
    if not socket.is_socket():
        return False, "clamd is not running"

    def yes(key, default="no"):
        return settings.get(key, default).lower() in {"yes", "true", "1"}

    sizes = {key: _size(settings.get(key, "0")) for key in ("maxfilesize", "maxscansize")}
    if not (sizes["maxfilesize"] or 0) >= 2000 * 1024**2 or not (sizes["maxscansize"] or 0) >= 4000 * 1024**2:
        return False, "clamd.conf limits are lower than required"
    if not (yes("alertexceedsmax") and yes("scanarchive", "yes")
            and (yes("alertencrypted") or (yes("alertencryptedarchive") and yes("alertencrypteddoc")))):
        return False, "clamd.conf alerts are not enabled"
    return True, "clamd"


def explain(report):
    """Turn raw ClamAV output into a sentence a person can act on."""
    findings = re.findall(r"^(.*?): (\S+) FOUND$", report, re.MULTILINE)
    reasons = []
    for path, signature in findings[:5]:
        name = "\"" + path.rsplit("/", 1)[-1] + "\""
        if "Limits.Exceeded.MaxFileSize" in signature:
            reasons.append(f"{name} is larger than ClamAV can scan (2 GiB maximum)")
        elif "Limits.Exceeded" in signature:
            kind = signature.rsplit(".", 1)[-1]
            text = {"MaxScanSize": "unpacks to more data than can be checked (4 GiB)",
                    "MaxFiles": "contains too many files to check",
                    "MaxRecursion": "is nested too deeply to check",
                    "MaxScanTime": "took longer than the 20-minute scan limit"}.get(kind, "exceeds a scan limit")
            reasons.append(f"{name} {text}")
        elif "Encrypted" in signature:
            reasons.append(f"{name} is encrypted or password-protected and cannot be checked")
        else:
            reasons.append(f"Malware detected in {name}: {signature}")
    if len(findings) > 5:
        reasons.append(f"{len(findings) - 5} more finding(s)")
    if reasons:
        return "Blocked — " + "; ".join(reasons) + "."
    return "ClamAV could not complete the scan. " + report[-600:]


def signature_age(database=Path("/var/lib/clamav")):
    """Hours since the newest ClamAV signature file changed, or None when there are none."""
    try:
        signatures = list(database.glob("*.cvd")) + list(database.glob("*.cld"))
        if signatures:
            return max(0.0, (time.time() - max(file.stat().st_mtime for file in signatures)) / 3600)
    except OSError:
        pass
    return None


def scan(target, database=Path("/var/lib/clamav"), scanner="clamscan", backend=None):
    age = signature_age(database)
    if age is None or age > 48:
        raise UnsafeFile("Virus signatures are missing or older than 48 hours. "
                         "Run: sudo systemctl enable --now clamav-freshclam.service")
    if backend is None:
        backend = "clamd" if scanner == "clamscan" and clamd_ready()[0] else "clamscan"
    if backend == "clamd":
        # --fdpass: clamd runs as the clamav user and cannot open this private directory itself.
        command = ["clamdscan", "--fdpass", "--multiscan", str(target)]
    else:
        if shutil.which(scanner) is None:
            raise UnsafeFile("ClamAV is not installed.")
        command = [scanner, "--recursive=yes", "--scan-archive=yes", "--alert-encrypted=yes",
                   "--alert-exceeds-max=yes", f"--max-filesize={MAX_FILE}", "--max-scansize=4000M",
                   "--max-files=100000", "--max-recursion=100", "--max-scantime=1200000", str(target)]
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=3600)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UnsafeFile("Virus scan could not complete within one hour.") from exc
    report = (result.stdout + "\n" + result.stderr)[-6000:]
    if result.returncode != 0 or not re.search(r"Infected files:\s*0\b", report):
        raise UnsafeFile(explain(report))
    return "ClamAV completed with no findings. This is not a guarantee of safety."


def release(snapshot_dir, downloads, hashes, name):
    """Only publish an entirely copied, hash-verified directory via a final rename."""
    _verify_tree(snapshot_dir, hashes)
    downloads.mkdir(exist_ok=True)
    if not downloads.is_dir() or downloads.is_symlink():
        raise UnsafeFile("Downloads is not a normal directory.")
    clean = re.sub(r"[^\w .()-]", "_", name).strip(" .")[:100] or "Torrent"
    temp = downloads / (".torrent-guard-" + uuid.uuid4().hex)
    temp.mkdir(mode=0o700)
    try:
        for rel, expected_hash in hashes.items():
            dest = temp.joinpath(*safe_parts(rel))
            dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd = _regular(snapshot_dir / rel)
            try:
                _clone(fd, dest)
            finally:
                os.close(fd)
            # Verify the released copy itself, not only its source.
            if _sha256(dest) != expected_hash:
                raise UnsafeFile("A scanned file changed before release.")
        for suffix in range(1000):
            target = downloads / (clean if suffix == 0 else f"{clean} ({suffix})")
            if not target.exists() and not target.is_symlink():
                # Rename within ~/Downloads: all files become visible at once.
                temp.rename(target)
                return str(target)
        raise UnsafeFile("No free destination name in Downloads.")
    finally:
        if temp.exists():
            shutil.rmtree(temp)
