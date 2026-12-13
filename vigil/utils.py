from __future__ import annotations

import hashlib
import ipaddress
import os
import platform
import socket
import stat
from datetime import datetime, timezone
from pathlib import Path

from vigil.core import run_cmd


def sha256_file(filepath: str | Path) -> str:
    filepath = Path(filepath)
    if not filepath.exists():
        return "FILE_NOT_FOUND"
    try:
        h = hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except PermissionError:
        return "PERMISSION_DENIED"


def stat_owner(filepath: str | Path) -> str:
    try:
        import pwd
        st = os.stat(filepath)
        return pwd.getpwuid(st.st_uid).pw_name
    except (OSError, KeyError):
        return "unknown"


def stat_permissions(filepath: str | Path) -> str:
    try:
        return oct(os.stat(filepath).st_mode & 0o7777)[2:]
    except OSError:
        return "unknown"


def stat_mtime(filepath: str | Path) -> int:
    try:
        return int(os.stat(filepath).st_mtime)
    except OSError:
        return 0


def is_setuid(filepath: str | Path) -> bool:
    try:
        mode = os.stat(filepath).st_mode
        return bool(mode & (stat.S_ISUID | stat.S_ISGID))
    except OSError:
        return False


def get_hostname() -> str:
    return socket.gethostname().split(".")[0]


def get_os_version() -> str:
    system = platform.system()
    if system == "Linux":
        try:
            with open("/etc/os-release") as f:
                for line in f:
                    if line.startswith("PRETTY_NAME="):
                        return line.split("=", 1)[1].strip().strip('"')
        except FileNotFoundError:
            pass
        return platform.release()
    elif system == "Darwin":
        r = run_cmd(["sw_vers", "-productVersion"])
        return f"macOS {r.stdout.strip()}" if r.returncode == 0 else "macOS"
    return platform.platform()


def timestamp_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_rfc1918(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_loopback
    except ValueError:
        return False


KNOWN_PUBLIC_DNS = {
    "8.8.8.8", "8.8.4.4",
    "1.1.1.1", "1.0.0.1",
    "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
}


def is_known_dns(ip_str: str) -> bool:
    return ip_str in KNOWN_PUBLIC_DNS
