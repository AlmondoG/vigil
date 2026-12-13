from __future__ import annotations

import os
import re
from pathlib import Path

from vigil.core import Severity, run_cmd
from vigil.modules import register_module
from vigil.modules.base import BaseModule
from vigil.utils import sha256_file, stat_mtime, stat_owner, stat_permissions

CRITICAL_BINARIES_LINUX = [
    "/usr/bin/sudo", "/usr/bin/su", "/usr/bin/passwd", "/usr/bin/login",
    "/usr/bin/ssh", "/usr/bin/scp", "/usr/sbin/sshd",
    "/usr/bin/crontab", "/usr/bin/at",
    "/usr/bin/curl", "/usr/bin/wget", "/usr/bin/nc", "/usr/bin/ncat",
    "/bin/bash", "/bin/sh", "/bin/zsh", "/usr/bin/bash", "/usr/bin/zsh",
    "/usr/bin/python3", "/usr/bin/perl",
    "/usr/bin/pkexec", "/usr/bin/newgrp",
    "/usr/bin/chsh", "/usr/bin/chfn", "/usr/bin/gpasswd",
]

CRITICAL_BINARIES_MACOS = [
    "/usr/bin/sudo", "/usr/bin/su", "/usr/bin/passwd", "/usr/bin/login",
    "/usr/bin/ssh", "/usr/bin/scp", "/usr/sbin/sshd",
    "/usr/bin/crontab", "/usr/bin/curl",
    "/bin/bash", "/bin/sh", "/bin/zsh",
    "/usr/bin/python3", "/usr/bin/perl",
    "/usr/bin/dscl", "/usr/bin/security", "/usr/sbin/spctl",
]

SYSTEM_DIRS = ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/etc"]

SUSPICIOUS_PATH_RE = re.compile(r"^/tmp/|^/var/tmp/|^/dev/shm/|/\.[a-zA-Z]|^/home/.*/\.")


@register_module
class FilesystemModule(BaseModule):
    name = "filesystem"

    def run(self):
        self.run_check("binary_hashes", self._check_binary_hashes)
        self.run_check("setuid_binaries", self._check_setuid)
        self.run_check("hidden_files", self._check_hidden_files)
        self.run_check("recent_system_mods", self._check_recent_mods)
        self.run_check("world_writable_system", self._check_world_writable)

        if self.ctx.platform == "linux":
            self.run_check("package_verify", self._check_linux_package_verify)
        elif self.ctx.platform == "macos":
            self.run_check("codesign_verify", self._check_macos_codesign)

        return self.result

    def _check_binary_hashes(self):
        binaries = CRITICAL_BINARIES_LINUX if self.ctx.platform == "linux" else CRITICAL_BINARIES_MACOS
        hashes = []

        for bin_path in binaries:
            p = Path(bin_path)
            if not p.exists():
                continue
            h = sha256_file(p)
            hashes.append({
                "path": str(p),
                "hash": h,
                "owner": stat_owner(p),
                "permissions": stat_permissions(p),
            })

        self.add_state("binary_hashes", hashes)
        self.add_finding(
            id="FS-INFO-001", severity=Severity.INFO,
            title=f"Hashed {len(hashes)} critical system binaries",
            detail="SHA-256 hashes recorded for baseline comparison",
            remediation="Compare against future runs to detect modifications",
        )

    def _check_setuid(self):
        exclude = ["/proc", "/sys", "/snap", "/run"]
        exclude_args = []
        for d in exclude:
            exclude_args.extend(["-path", d, "-prune", "-o"])

        result = run_cmd(
            ["find", "/"] + exclude_args +
            ["-type", "f", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")", "-print"],
            timeout=60,
        )

        setuid_list = []
        for line in result.stdout.strip().splitlines():
            line = line.strip()
            if not line:
                continue
            setuid_list.append({
                "path": line,
                "owner": stat_owner(line),
                "permissions": stat_permissions(line),
                "hash": sha256_file(line),
            })

        self.add_state("setuid_binaries", setuid_list)
        self.add_finding(
            id="FS-INFO-002", severity=Severity.INFO,
            title=f"Found {len(setuid_list)} setuid/setgid binaries",
            detail="Enumerated all setuid/setgid binaries on the system",
            remediation="Compare against baseline to detect new setuid binaries",
        )

        suspicious = [e for e in setuid_list if SUSPICIOUS_PATH_RE.search(e["path"])]
        if suspicious:
            evidence = "; ".join(
                f"{e['path']} [{e['owner']}:{e['permissions']}]"
                for e in suspicious[:5]
            )
            self.add_finding(
                id="FS-ALERT-001", severity=Severity.ALERT,
                title="Setuid/setgid binary in suspicious location",
                detail=f"{len(suspicious)} setuid/setgid binary(ies) found in /tmp, /var/tmp, /dev/shm, or hidden directories",
                evidence=evidence,
                remediation="Investigate immediately — legitimate software does not place setuid binaries in these locations",
            )

    def _check_hidden_files(self):
        scan_dirs = ["/tmp", "/var/tmp"]
        if self.ctx.platform == "linux" and os.path.isdir("/dev/shm"):
            scan_dirs.append("/dev/shm")
        elif self.ctx.platform == "macos" and os.path.isdir("/private/tmp"):
            scan_dirs.append("/private/tmp")

        hidden = []
        for scan_dir in scan_dirs:
            if not os.path.isdir(scan_dir):
                continue
            result = run_cmd(
                ["find", scan_dir, "-maxdepth", "3", "-name", ".*",
                 "-not", "-name", ".", "-not", "-name", "..",
                 "-not", "-name", ".gitkeep", "-not", "-name", ".DS_Store"],
                timeout=30,
            )
            for line in result.stdout.strip().splitlines():
                line = line.strip()
                if not line:
                    continue
                ftype = "directory" if os.path.isdir(line) else "file"
                hidden.append({
                    "path": line,
                    "type": ftype,
                    "owner": stat_owner(line),
                    "permissions": stat_permissions(line),
                })

        self.add_state("hidden_files", hidden)
        if hidden:
            evidence = "; ".join(
                f"{e['type']}: {e['path']} [{e['owner']}]"
                for e in hidden[:10]
            )
            self.add_finding(
                id="FS-WARN-001", severity=Severity.WARNING,
                title="Hidden files/directories in world-writable locations",
                detail=f"{len(hidden)} hidden item(s) found in /tmp, /var/tmp, /dev/shm",
                evidence=evidence,
                remediation="Review each item — attackers commonly use hidden files in world-writable directories",
            )

    def _check_recent_mods(self):
        recent = []
        for sys_dir in SYSTEM_DIRS:
            if not os.path.isdir(sys_dir):
                continue
            result = run_cmd(
                ["find", sys_dir, "-maxdepth", "2", "-type", "f", "-mtime", "-7",
                 "-not", "-name", "*.pyc", "-not", "-name", "__pycache__"],
                timeout=30,
            )
            for line in result.stdout.strip().splitlines():
                line = line.strip()
                if not line:
                    continue
                recent.append({
                    "path": line,
                    "owner": stat_owner(line),
                    "permissions": stat_permissions(line),
                    "mtime": stat_mtime(line),
                    "hash": sha256_file(line),
                })

        self.add_state("recent_system_mods", recent)
        if recent:
            evidence = "; ".join(e["path"] for e in recent[:10])
            self.add_finding(
                id="FS-NOTICE-001", severity=Severity.NOTICE,
                title=f"{len(recent)} recently modified files in system directories",
                detail="Files modified in the last 7 days under /usr/bin, /usr/sbin, /usr/local/bin, /etc",
                evidence=evidence,
                remediation="Review if modifications align with known package updates or administrative changes",
            )

    def _check_world_writable(self):
        ww = []
        check_dirs = ["/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/etc"]
        for d in check_dirs:
            if not os.path.isdir(d):
                continue
            result = run_cmd(
                ["find", d, "-maxdepth", "2", "-type", "f", "-perm", "-o+w"],
                timeout=30,
            )
            for line in result.stdout.strip().splitlines():
                line = line.strip()
                if not line:
                    continue
                ww.append({
                    "path": line,
                    "owner": stat_owner(line),
                    "permissions": stat_permissions(line),
                })

        self.add_state("world_writable_system", ww)
        if ww:
            evidence = "; ".join(f"{e['path']} [{e['permissions']}]" for e in ww[:10])
            self.add_finding(
                id="FS-WARN-002", severity=Severity.WARNING,
                title="World-writable files in system directories",
                detail=f"{len(ww)} world-writable file(s) found in system directories",
                evidence=evidence,
                remediation="World-writable files in system directories can be replaced by any user — fix permissions",
            )

    def _check_linux_package_verify(self):
        if os.path.exists("/usr/bin/dpkg"):
            result = run_cmd(["dpkg", "--verify"], timeout=60)
            if not result.stdout.strip():
                self.add_finding(
                    id="FS-INFO-004", severity=Severity.INFO,
                    title="Package verification clean",
                    detail="dpkg --verify reported no modified files",
                )
                return

            modified = []
            for line in result.stdout.strip().splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    modified.append({"path": parts[-1], "flags": parts[0]})

            self.add_state("package_verify", modified)

            binary_mods = [
                e for e in modified
                if any(e["path"].startswith(p) for p in ("/usr/bin", "/usr/sbin", "/bin", "/sbin"))
            ]

            if binary_mods:
                evidence = "; ".join(
                    f"{e['path']} [flags: {e['flags']}]" for e in binary_mods[:10]
                )
                self.add_finding(
                    id="FS-ALERT-002", severity=Severity.ALERT,
                    title="Package-managed binaries modified",
                    detail=f"{len(binary_mods)} binary(ies) differ from their installed package versions",
                    evidence=evidence,
                    remediation="Reinstall affected packages: dpkg -S <file> to find the package, then apt install --reinstall <pkg>",
                )

            config_count = len(modified) - len(binary_mods)
            if config_count > 0:
                self.add_finding(
                    id="FS-INFO-003", severity=Severity.INFO,
                    title=f"{config_count} package-managed config files modified",
                    detail="Config file modifications are often expected (manual edits, package upgrades)",
                )

        elif os.path.exists("/usr/bin/rpm"):
            result = run_cmd(["rpm", "-Va"], timeout=60)
            if result.stdout.strip():
                modified = []
                for line in result.stdout.strip().splitlines():
                    parts = line.split()
                    if len(parts) >= 2:
                        modified.append({"path": parts[-1], "flags": parts[0]})
                self.add_state("package_verify", modified)

    def _check_macos_codesign(self):
        results = []
        for bin_path in CRITICAL_BINARIES_MACOS:
            if not os.path.exists(bin_path):
                continue
            r = run_cmd(["codesign", "--verify", "--deep", "--strict", bin_path])
            status = "valid" if r.returncode == 0 else "invalid"
            results.append({"path": bin_path, "codesign_status": status})

            if status == "invalid":
                self.add_finding(
                    id="FS-ALERT-003", severity=Severity.ALERT,
                    title=f"Invalid code signature: {bin_path}",
                    detail="Code signature verification failed for a critical system binary",
                    evidence=f"Path: {bin_path}",
                    remediation="This binary may have been tampered with — reinstall from a trusted source",
                )

        self.add_state("codesign_verify", results)
