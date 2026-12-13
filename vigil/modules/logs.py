from __future__ import annotations

import os
import shutil

from vigil.core import Severity, run_cmd
from vigil.modules import register_module
from vigil.modules.base import BaseModule


@register_module
class LogsModule(BaseModule):
    name = "logs"

    def run(self):
        self.run_check("auth_failures", self._auth_failures)
        self.run_check("log_anomalies", self._log_gaps)

        if self.ctx.platform == "linux":
            self.run_check("journal_analysis", self._linux_journal)
            self.run_check("auth_log", self._linux_auth_log)
        elif self.ctx.platform == "macos":
            self.run_check("unified_log", self._macos_unified)
            self.run_check("install_log", self._macos_install_log)

        return self.result

    def _auth_failures(self):
        failures = []

        if self.ctx.platform == "linux":
            if shutil.which("journalctl"):
                r = run_cmd(
                    ["journalctl", "-u", "sshd", "--since", "24 hours ago", "--no-pager"],
                    timeout=15,
                )
                if r.returncode == 0:
                    failed_lines = [
                        l for l in r.stdout.splitlines()
                        if any(kw in l.lower() for kw in ("failed", "invalid user", "authentication failure"))
                    ]
                    if failed_lines:
                        import re
                        sources: dict[str, int] = {}
                        for line in failed_lines:
                            m = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)
                            if m:
                                ip = m.group(1)
                                sources[ip] = sources.get(ip, 0) + 1
                        for ip, count in sorted(sources.items(), key=lambda x: -x[1]):
                            failures.append({"source": ip, "count": count, "type": "ssh"})

                r = run_cmd(
                    ["journalctl", "--since", "24 hours ago", "--no-pager"],
                    timeout=15,
                )
                if r.returncode == 0:
                    sudo_lines = [
                        l for l in r.stdout.splitlines()
                        if any(kw in l.lower() for kw in ("sudo" and "authentication failure", "incorrect password"))
                    ]
                    if sudo_lines:
                        failures.append({"source": "local", "count": len(sudo_lines), "type": "sudo"})

            if not failures:
                for log_file in ("/var/log/auth.log", "/var/log/secure"):
                    if not os.path.isfile(log_file):
                        continue
                    try:
                        with open(log_file) as f:
                            lines = f.readlines()
                        failed = [
                            l for l in lines[-500:]
                            if any(kw in l.lower() for kw in ("failed", "invalid user", "authentication failure"))
                        ]
                        if failed:
                            failures.append({"source": log_file, "count": len(failed), "type": "auth_log"})
                    except PermissionError:
                        pass
                    break

        elif self.ctx.platform == "macos":
            r = run_cmd(
                ["log", "show",
                 "--predicate", 'eventMessage contains "authentication failure" OR eventMessage contains "Failed"',
                 "--last", "24h", "--style", "ndjson"],
                timeout=30,
            )
            if r.returncode == 0 and r.stdout.strip():
                count = len(r.stdout.strip().splitlines())
                failures.append({"source": "unified_log", "count": count, "type": "auth"})

        self.add_state("auth_failures", failures)
        total = sum(f["count"] for f in failures)

        if total > 20:
            evidence = "; ".join(f"{f['type']} from {f['source']}: {f['count']} failures" for f in failures)
            self.add_finding(
                id="LOG-WARN-001", severity=Severity.WARNING,
                title=f"High number of authentication failures ({total})",
                detail="More than 20 authentication failures in the last 24 hours",
                evidence=evidence,
                remediation="Review for brute-force attempts — consider rate-limiting or blocking repeat offenders",
            )
        elif total > 0:
            self.add_finding(
                id="LOG-INFO-001", severity=Severity.INFO,
                title=f"{total} authentication failure(s) in last 24 hours",
                detail="Authentication failures recorded for baseline comparison",
            )

    def _log_gaps(self):
        if self.ctx.platform == "linux":
            log_files = ["/var/log/auth.log", "/var/log/syslog", "/var/log/kern.log", "/var/log/messages"]
        else:
            log_files = ["/var/log/system.log", "/var/log/install.log"]

        for lf in log_files:
            if os.path.exists(lf) and os.path.getsize(lf) == 0:
                self.add_finding(
                    id="LOG-ALERT-001", severity=Severity.ALERT,
                    title=f"Empty log file: {lf}",
                    detail="Log file exists but is empty — may have been cleared to cover tracks",
                    evidence=f"File: {lf}",
                    remediation="Investigate when and how the log was cleared — check log rotation vs. manual truncation",
                )

    def _linux_journal(self):
        if not shutil.which("journalctl"):
            return

        r = run_cmd(
            ["journalctl", "--since", "24 hours ago", "-p", "err", "--no-pager", "--output=short"],
            timeout=15,
        )
        if r.returncode == 0 and r.stdout.strip():
            count = len(r.stdout.strip().splitlines())
            self.add_finding(
                id="LOG-INFO-002", severity=Severity.INFO,
                title=f"{count} error/critical journal entries in last 24h",
                detail="High-priority system log entries recorded",
            )

        r = run_cmd(
            ["journalctl", "--since", "24 hours ago", "--no-pager"],
            timeout=15,
        )
        if r.returncode == 0:
            import re
            pattern = re.compile(
                r"useradd|usermod|groupadd|passwd.*changed|account.*created|new user|systemctl.*enable",
                re.IGNORECASE,
            )
            matches = [l for l in r.stdout.splitlines() if pattern.search(l)]
            if matches:
                evidence = "; ".join(matches[:5])
                self.add_finding(
                    id="LOG-NOTICE-001", severity=Severity.NOTICE,
                    title="Account/service modifications in last 24 hours",
                    detail="Journal contains entries for user or service modifications",
                    evidence=evidence,
                    remediation="Review if these changes were authorized",
                )

    def _linux_auth_log(self):
        log_file = None
        for f in ("/var/log/auth.log", "/var/log/secure"):
            if os.path.isfile(f) and os.access(f, os.R_OK):
                log_file = f
                break
        if not log_file:
            return

        try:
            with open(log_file) as f:
                lines = f.readlines()
        except PermissionError:
            return

        recent = lines[-500:]

        ssh_logins = [l for l in recent if "Accepted" in l]
        if ssh_logins:
            import re
            sources = set()
            for line in ssh_logins:
                m = re.search(r"from (\d+\.\d+\.\d+\.\d+)", line)
                if m:
                    sources.add(m.group(1))
            if sources:
                self.add_finding(
                    id="LOG-INFO-003", severity=Severity.INFO,
                    title=f"Successful SSH logins from {len(sources)} source(s)",
                    detail="SSH login sources recorded for baseline comparison",
                    evidence=f"Sources: {', '.join(sources)}",
                )

        sudo_cmds = [l for l in recent if "sudo:" in l.lower() and "COMMAND=" in l]
        if sudo_cmds:
            self.add_finding(
                id="LOG-INFO-004", severity=Severity.INFO,
                title=f"{len(sudo_cmds)} sudo command(s) logged",
                detail="Recent sudo activity recorded",
            )

    def _macos_unified(self):
        r = run_cmd(
            ["log", "show",
             "--predicate", 'subsystem == "com.apple.Authorization"',
             "--last", "24h", "--style", "ndjson"],
            timeout=30,
        )
        if r.returncode == 0 and r.stdout.strip():
            count = min(len(r.stdout.strip().splitlines()), 100)
            self.add_finding(
                id="LOG-INFO-005", severity=Severity.INFO,
                title=f"{count} authorization events in last 24 hours",
                detail="Authorization events recorded from unified log",
            )

        r = run_cmd(
            ["log", "show",
             "--predicate", 'eventMessage contains "/tmp/" OR eventMessage contains "/var/tmp/"',
             "--last", "24h", "--style", "ndjson"],
            timeout=30,
        )
        if r.returncode == 0 and r.stdout.strip():
            count = len(r.stdout.strip().splitlines()[:20])
            if count > 0:
                self.add_finding(
                    id="LOG-WARN-002", severity=Severity.WARNING,
                    title="Log entries referencing /tmp or /var/tmp",
                    detail=f"{count} unified log entries reference temporary directory paths",
                    remediation="Review for suspicious process launches from temporary directories",
                )

    def _macos_install_log(self):
        if not os.path.isfile("/var/log/install.log") or not os.access("/var/log/install.log", os.R_OK):
            return
        try:
            with open("/var/log/install.log") as f:
                lines = f.readlines()
            recent = lines[-100:]
            pkg_installs = [l for l in recent if "install" in l.lower()]
            if pkg_installs:
                self.add_finding(
                    id="LOG-INFO-006", severity=Severity.INFO,
                    title=f"{len(pkg_installs)} recent package installation(s)",
                    detail="Recent package installations from install.log",
                    remediation="Review for unexpected software installations",
                )
        except PermissionError:
            pass
