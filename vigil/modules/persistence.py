from __future__ import annotations

import os
import re
import shutil

from vigil.core import Severity, run_cmd
from vigil.modules import register_module
from vigil.modules.base import BaseModule
from vigil.utils import sha256_file, stat_mtime

SHELL_PROFILES = [
    ".bashrc", ".bash_profile", ".bash_login", ".profile",
    ".zshrc", ".zprofile", ".zshenv", ".zlogin",
    ".config/fish/config.fish",
]

SUSPICIOUS_PATTERNS = re.compile(
    r"curl.*\|.*bash|curl.*\|.*sh\b|wget.*\|.*bash|wget.*\|.*sh\b"
    r"|base64.*-d.*\|.*bash|/dev/tcp/"
    r"|nc\s+-[el]|ncat\s+-[el]"
    r"|python[23]?\s+-c\s+.*import\s+socket"
    r"|perl\s+-e\s+.*socket"
    r"|exec\s+[0-9]+<>/dev/tcp"
    r"|bash\s+-i\s+>&",
    re.IGNORECASE,
)


@register_module
class PersistenceModule(BaseModule):
    name = "persistence"

    def run(self):
        self.run_check("crontabs", self._crontabs)
        self.run_check("shell_profiles", self._shell_profiles)
        self.run_check("at_jobs", self._at_jobs)

        if self.ctx.platform == "linux":
            self.run_check("systemd_units", self._linux_systemd)
            self.run_check("initd_scripts", self._linux_initd)
            self.run_check("rc_local", self._linux_rc_local)
            self.run_check("xdg_autostart", self._linux_xdg_autostart)
        elif self.ctx.platform == "macos":
            self.run_check("launch_agents", self._macos_launch_agents)
            self.run_check("login_items", self._macos_login_items)

        return self.result

    def _crontabs(self):
        crontabs = []

        r = run_cmd(["crontab", "-l"])
        current_user = os.environ.get("USER", "unknown")
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) >= 6:
                    crontabs.append({
                        "user": current_user,
                        "schedule": " ".join(parts[:5]),
                        "command": " ".join(parts[5:]),
                        "source": "user_crontab",
                    })

        if self.ctx.is_root:
            spool = "/var/spool/cron/crontabs" if self.ctx.platform == "linux" else "/usr/lib/cron/tabs"
            if os.path.isdir(spool):
                for user_file in os.listdir(spool):
                    if user_file == current_user:
                        continue
                    path = os.path.join(spool, user_file)
                    try:
                        with open(path) as f:
                            for line in f:
                                line = line.strip()
                                if not line or line.startswith("#"):
                                    continue
                                parts = line.split()
                                if len(parts) >= 6:
                                    crontabs.append({
                                        "user": user_file,
                                        "schedule": " ".join(parts[:5]),
                                        "command": " ".join(parts[5:]),
                                        "source": "spool",
                                    })
                    except PermissionError:
                        pass

        for cron_path in ["/etc/crontab"] + self._glob_dir("/etc/cron.d"):
            try:
                with open(cron_path) as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#") or line.startswith("SHELL") or line.startswith("PATH") or line.startswith("MAILTO"):
                            continue
                        crontabs.append({
                            "user": "system",
                            "schedule": "system",
                            "command": line,
                            "source": cron_path,
                        })
            except (PermissionError, FileNotFoundError):
                pass

        self.add_state("crontabs", crontabs)
        self.add_finding(
            id="PERSIST-INFO-001", severity=Severity.INFO,
            title=f"Found {len(crontabs)} cron entries",
            detail="Cron jobs recorded for baseline comparison",
        )

        suspicious = [
            c for c in crontabs
            if any(p in c["command"] for p in ("/tmp/", "/dev/shm/", "/var/tmp/"))
            or SUSPICIOUS_PATTERNS.search(c["command"])
        ]
        if suspicious:
            evidence = "; ".join(
                f"[{c['user']}] {c['command'][:120]}" for c in suspicious[:5]
            )
            self.add_finding(
                id="PERSIST-ALERT-001", severity=Severity.ALERT,
                title="Suspicious cron job(s) detected",
                detail=f"{len(suspicious)} cron entry(ies) reference suspicious paths or contain suspicious patterns",
                evidence=evidence,
                remediation="Investigate immediately — remove unauthorized cron entries with 'crontab -e'",
            )

    def _shell_profiles(self):
        profiles = []
        home_dirs = [os.path.expanduser("~")]

        if self.ctx.is_root:
            try:
                with open("/etc/passwd") as f:
                    for line in f:
                        parts = line.strip().split(":")
                        if len(parts) >= 6:
                            home = parts[5]
                            if os.path.isdir(home) and home not in home_dirs:
                                home_dirs.append(home)
            except FileNotFoundError:
                pass

        for home_dir in home_dirs:
            username = os.path.basename(home_dir)
            for profile_name in SHELL_PROFILES:
                filepath = os.path.join(home_dir, profile_name)
                if not os.path.isfile(filepath):
                    continue

                h = sha256_file(filepath)
                mtime = stat_mtime(filepath)
                profiles.append({
                    "path": filepath, "user": username,
                    "hash": h, "mtime": mtime,
                })

                try:
                    with open(filepath) as f:
                        content = f.read()
                    if SUSPICIOUS_PATTERNS.search(content):
                        matches = []
                        for i, line in enumerate(content.splitlines(), 1):
                            if SUSPICIOUS_PATTERNS.search(line):
                                matches.append(f"L{i}: {line.strip()}")
                        evidence = "; ".join(matches[:3])
                        self.add_finding(
                            id="PERSIST-ALERT-002", severity=Severity.ALERT,
                            title=f"Suspicious content in shell profile: {filepath}",
                            detail="Shell profile contains patterns commonly used for persistence or reverse shells",
                            evidence=evidence,
                            remediation="Review the file content — legitimate profiles rarely contain these patterns",
                        )
                except PermissionError:
                    pass

        self.add_state("shell_profiles", profiles)
        self.add_finding(
            id="PERSIST-INFO-002", severity=Severity.INFO,
            title=f"Hashed {len(profiles)} shell profile files",
            detail="Shell profile hashes recorded for baseline comparison",
        )

    def _at_jobs(self):
        at_jobs = []
        if shutil.which("atq"):
            r = run_cmd(["atq"])
            for line in r.stdout.strip().splitlines():
                if line.strip():
                    job_id = line.split()[0] if line.split() else ""
                    at_jobs.append({"job_id": job_id, "detail": line.strip()})

        self.add_state("at_jobs", at_jobs)
        if at_jobs:
            self.add_finding(
                id="PERSIST-NOTICE-001", severity=Severity.NOTICE,
                title=f"{len(at_jobs)} scheduled at job(s) found",
                detail="At jobs run once at a scheduled time — verify these are expected",
                remediation="Use 'at -c <job_id>' to view job contents",
            )

    def _linux_systemd(self):
        units = []
        user_dir = os.path.expanduser("~/.config/systemd/user")
        if os.path.isdir(user_dir):
            for f in os.listdir(user_dir):
                if f.endswith((".service", ".timer")):
                    path = os.path.join(user_dir, f)
                    r = run_cmd(["systemctl", "--user", "is-enabled", f])
                    units.append({
                        "unit_name": f, "path": path, "type": "user",
                        "enabled": r.stdout.strip() if r.returncode == 0 else "unknown",
                    })

        if self.ctx.is_root:
            for sys_dir in ("/etc/systemd/system", "/usr/local/lib/systemd/system"):
                if not os.path.isdir(sys_dir):
                    continue
                for f in os.listdir(sys_dir):
                    if not f.endswith((".service", ".timer")):
                        continue
                    path = os.path.join(sys_dir, f)
                    if not os.path.isfile(path):
                        continue
                    if shutil.which("dpkg"):
                        r = run_cmd(["dpkg", "-S", path])
                        if r.returncode == 0:
                            continue
                    enabled_r = run_cmd(["systemctl", "is-enabled", f])
                    units.append({
                        "unit_name": f, "path": path, "type": "system",
                        "enabled": enabled_r.stdout.strip() if enabled_r.returncode == 0 else "unknown",
                    })

        self.add_state("systemd_units", units)
        if units:
            self.add_finding(
                id="PERSIST-NOTICE-002", severity=Severity.NOTICE,
                title=f"{len(units)} non-package-managed systemd unit(s)",
                detail="Custom systemd units found — these are not managed by a package manager",
                remediation="Review each unit to ensure they are legitimate",
            )

    def _linux_initd(self):
        if not os.path.isdir("/etc/init.d"):
            return
        custom = []
        for f in os.listdir("/etc/init.d"):
            path = os.path.join("/etc/init.d", f)
            if not os.path.isfile(path) or not os.access(path, os.X_OK):
                continue
            if shutil.which("dpkg"):
                r = run_cmd(["dpkg", "-S", path])
                if r.returncode == 0:
                    continue
            custom.append({"name": f, "path": path})

        if custom:
            evidence = "; ".join(c["path"] for c in custom[:5])
            self.add_finding(
                id="PERSIST-NOTICE-003", severity=Severity.NOTICE,
                title=f"{len(custom)} custom init.d script(s)",
                detail="Init.d scripts not managed by package manager",
                evidence=evidence,
                remediation="Review for legitimacy",
            )

    def _linux_rc_local(self):
        if os.path.isfile("/etc/rc.local") and os.access("/etc/rc.local", os.X_OK):
            try:
                with open("/etc/rc.local") as f:
                    content = f.read(2000)
            except PermissionError:
                content = "PERMISSION_DENIED"
            self.add_finding(
                id="PERSIST-WARN-001", severity=Severity.WARNING,
                title="Executable /etc/rc.local exists",
                detail="rc.local runs as root at boot — a common persistence mechanism",
                evidence=content[:500],
                remediation="Review contents — disable with: chmod -x /etc/rc.local",
            )

    def _linux_xdg_autostart(self):
        autostart = []
        dirs = [os.path.expanduser("~/.config/autostart"), "/etc/xdg/autostart"]
        for d in dirs:
            if not os.path.isdir(d):
                continue
            for f in os.listdir(d):
                if not f.endswith(".desktop"):
                    continue
                path = os.path.join(d, f)
                name, exec_line = f, ""
                try:
                    with open(path) as fh:
                        for line in fh:
                            if line.startswith("Name="):
                                name = line.split("=", 1)[1].strip()
                            elif line.startswith("Exec="):
                                exec_line = line.split("=", 1)[1].strip()
                except PermissionError:
                    pass
                autostart.append({"path": path, "name": name, "exec": exec_line})
        self.add_state("xdg_autostart", autostart)

    def _macos_launch_agents(self):
        agents = []
        la_dirs = [
            os.path.expanduser("~/Library/LaunchAgents"),
            "/Library/LaunchAgents",
            "/Library/LaunchDaemons",
        ]
        for d in la_dirs:
            if not os.path.isdir(d):
                continue
            for f in os.listdir(d):
                if not f.endswith(".plist"):
                    continue
                path = os.path.join(d, f)
                label, program = "unknown", "unknown"
                r = run_cmd(["plutil", "-convert", "json", "-o", "-", path])
                if r.returncode == 0:
                    try:
                        import json
                        data = json.loads(r.stdout)
                        label = data.get("Label", "unknown")
                        if "Program" in data:
                            program = data["Program"]
                        elif "ProgramArguments" in data:
                            program = " ".join(data["ProgramArguments"])
                    except (json.JSONDecodeError, TypeError):
                        pass

                agents.append({
                    "path": path, "label": label,
                    "program": program, "location": d,
                })

                if re.search(r"^/tmp/|^/var/tmp/|/\.[a-zA-Z]", program):
                    self.add_finding(
                        id="PERSIST-ALERT-003", severity=Severity.ALERT,
                        title="LaunchAgent/Daemon points to suspicious path",
                        detail=f"Launch plist {path} runs a binary from a suspicious location",
                        evidence=f"Label: {label}, Program: {program}",
                        remediation=f"Investigate immediately and remove if unauthorized: launchctl unload {path}",
                    )

        self.add_state("launch_agents", agents)
        self.add_finding(
            id="PERSIST-INFO-003", severity=Severity.INFO,
            title=f"Found {len(agents)} LaunchAgent/Daemon plist(s)",
            detail="Launch plists recorded for baseline comparison",
        )

    def _macos_login_items(self):
        items = []
        r = run_cmd(["osascript", "-e",
                      'tell application "System Events" to get the name of every login item'])
        if r.returncode == 0 and r.stdout.strip():
            for name in r.stdout.strip().split(", "):
                name = name.strip()
                if name:
                    items.append({"name": name})
        self.add_state("login_items", items)
        if items:
            self.add_finding(
                id="PERSIST-INFO-004", severity=Severity.INFO,
                title=f"Found {len(items)} login item(s)",
                detail="Login items recorded for baseline comparison",
            )

    @staticmethod
    def _glob_dir(d: str) -> list[str]:
        if not os.path.isdir(d):
            return []
        return [os.path.join(d, f) for f in os.listdir(d) if os.path.isfile(os.path.join(d, f))]
