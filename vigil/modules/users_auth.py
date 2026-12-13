from __future__ import annotations

import os
import shutil

from vigil.core import Severity, run_cmd
from vigil.modules import register_module
from vigil.modules.base import BaseModule
from vigil.utils import sha256_file, stat_permissions


@register_module
class UsersAuthModule(BaseModule):
    name = "users_auth"

    def run(self):
        self.run_check("user_accounts", self._enumerate)
        self.run_check("ssh_authorized_keys", self._ssh_keys)
        self.run_check("sudoers_config", self._sudoers)
        self.run_check("login_history", self._login_history)

        if self.ctx.platform == "linux":
            self.run_check("shadow_permissions", self._linux_shadow)
            self.run_check("privileged_groups", self._linux_groups)
        elif self.ctx.platform == "macos":
            self.run_check("admin_group", self._macos_admin_group)

        return self.result

    def _enumerate(self):
        accounts = []
        if self.ctx.platform == "linux":
            try:
                with open("/etc/passwd") as f:
                    for line in f:
                        parts = line.strip().split(":")
                        if len(parts) >= 7:
                            accounts.append({
                                "username": parts[0], "uid": int(parts[2]),
                                "gid": int(parts[3]), "home": parts[5],
                                "shell": parts[6],
                            })
            except FileNotFoundError:
                pass
        elif self.ctx.platform == "macos":
            r = run_cmd(["dscl", ".", "-list", "/Users"])
            for user in r.stdout.strip().splitlines():
                user = user.strip()
                if not user or user.startswith("_"):
                    continue
                uid_r = run_cmd(["dscl", ".", "-read", f"/Users/{user}", "UniqueID"])
                uid = -1
                if uid_r.returncode == 0:
                    parts = uid_r.stdout.split()
                    if len(parts) >= 2:
                        try:
                            uid = int(parts[-1])
                        except ValueError:
                            pass
                home_r = run_cmd(["dscl", ".", "-read", f"/Users/{user}", "NFSHomeDirectory"])
                home = home_r.stdout.split()[-1] if home_r.returncode == 0 and home_r.stdout.split() else ""
                shell_r = run_cmd(["dscl", ".", "-read", f"/Users/{user}", "UserShell"])
                shell = shell_r.stdout.split()[-1] if shell_r.returncode == 0 and shell_r.stdout.split() else ""
                accounts.append({"username": user, "uid": uid, "home": home, "shell": shell})

        self.add_state("accounts", accounts)
        self.add_finding(
            id="AUTH-INFO-001", severity=Severity.INFO,
            title=f"Found {len(accounts)} user accounts",
            detail="User accounts recorded for baseline comparison",
        )

        uid0 = [a for a in accounts if a.get("uid") == 0 and a["username"] != "root"]
        if uid0:
            evidence = ", ".join(a["username"] for a in uid0)
            self.add_finding(
                id="AUTH-ALERT-001", severity=Severity.ALERT,
                title="Non-root account(s) with UID 0",
                detail="Account(s) other than root have UID 0, granting full superuser access",
                evidence=f"Accounts: {evidence}",
                remediation="Investigate immediately — this is a common backdoor technique",
            )

        if self.ctx.platform == "linux":
            service_with_shell = [
                a for a in accounts
                if 1 <= a.get("uid", 0) < 1000
                and a["username"] != "root"
                and not a.get("shell", "").endswith(("/nologin", "/false"))
            ]
            if service_with_shell:
                evidence = "; ".join(
                    f"{a['username']} (UID {a['uid']}): {a['shell']}"
                    for a in service_with_shell[:5]
                )
                self.add_finding(
                    id="AUTH-WARN-001", severity=Severity.WARNING,
                    title="Service account(s) with login shells",
                    detail=f"{len(service_with_shell)} service account(s) (UID 1-999) have interactive login shells",
                    evidence=evidence,
                    remediation="Service accounts should use /usr/sbin/nologin — an interactive shell allows login as that user",
                )

    def _ssh_keys(self):
        keys = []
        home_dirs = []

        if self.ctx.is_root:
            if self.ctx.platform == "linux":
                try:
                    with open("/etc/passwd") as f:
                        for line in f:
                            parts = line.strip().split(":")
                            if len(parts) >= 6:
                                home = parts[5]
                                user = parts[0]
                                if os.path.isdir(os.path.join(home, ".ssh")):
                                    home_dirs.append((user, home))
                except FileNotFoundError:
                    pass
            elif self.ctx.platform == "macos":
                r = run_cmd(["dscl", ".", "-list", "/Users"])
                for user in r.stdout.strip().splitlines():
                    user = user.strip()
                    if not user or user.startswith("_"):
                        continue
                    hr = run_cmd(["dscl", ".", "-read", f"/Users/{user}", "NFSHomeDirectory"])
                    home = hr.stdout.split()[-1] if hr.returncode == 0 and hr.stdout.split() else ""
                    if home and os.path.isdir(os.path.join(home, ".ssh")):
                        home_dirs.append((user, home))
        else:
            home = os.path.expanduser("~")
            user = os.environ.get("USER", "unknown")
            if os.path.isdir(os.path.join(home, ".ssh")):
                home_dirs.append((user, home))

        for username, home in home_dirs:
            auth_keys = os.path.join(home, ".ssh", "authorized_keys")
            if not os.path.isfile(auth_keys):
                continue
            try:
                with open(auth_keys) as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        parts = line.split()
                        key_type = parts[0] if parts else ""
                        comment = " ".join(parts[2:]) if len(parts) > 2 else ""
                        fingerprint = ""
                        if shutil.which("ssh-keygen"):
                            r = run_cmd(["ssh-keygen", "-lf", "-"], input_data=line)
                            if r.returncode == 0:
                                fp_parts = r.stdout.split()
                                fingerprint = fp_parts[1] if len(fp_parts) > 1 else ""
                        keys.append({
                            "user": username, "key_type": key_type,
                            "comment": comment, "fingerprint": fingerprint,
                            "file": auth_keys,
                        })
            except PermissionError:
                pass

        self.add_state("ssh_authorized_keys", keys)
        if keys:
            evidence = "; ".join(
                f"{k['user']}: {k['key_type']} {k['comment']} [{k['fingerprint']}]"
                for k in keys
            )
            self.add_finding(
                id="AUTH-INFO-002", severity=Severity.INFO,
                title=f"Found {len(keys)} SSH authorized key(s)",
                detail="SSH keys recorded for baseline comparison — new keys are a strong IoC",
                evidence=evidence,
            )

    def _sudoers(self):
        sudoers_files = ["/etc/sudoers"]
        if os.path.isdir("/etc/sudoers.d"):
            for f in os.listdir("/etc/sudoers.d"):
                path = os.path.join("/etc/sudoers.d", f)
                if os.path.isfile(path):
                    sudoers_files.append(path)

        sudoers = []
        for sfile in sudoers_files:
            h = sha256_file(sfile)
            sudoers.append({"file": sfile, "hash": h})

            try:
                with open(sfile) as f:
                    for line in f:
                        if "NOPASSWD" in line.upper() and not line.strip().startswith("#"):
                            self.add_finding(
                                id="AUTH-WARN-002", severity=Severity.WARNING,
                                title=f"NOPASSWD sudo entries in {sfile}",
                                detail="Passwordless sudo is configured — allows privilege escalation without authentication",
                                evidence=line.strip(),
                                remediation="Review whether NOPASSWD is necessary for each entry",
                            )
                            break
            except PermissionError:
                pass

        self.add_state("sudoers", sudoers)

    def _login_history(self):
        history = []
        if shutil.which("last"):
            r = run_cmd(["last", "-n", "50"])
            for line in r.stdout.strip().splitlines():
                if not line.strip() or "begins" in line or "wtmp" in line:
                    continue
                parts = line.split()
                if not parts:
                    continue
                user = parts[0]
                if user in ("reboot", "shutdown"):
                    continue
                source = parts[2] if len(parts) > 2 else ""
                history.append({"user": user, "source": source, "detail": line.strip()})
        elif self.ctx.platform == "linux":
            r = run_cmd(["who", "-a"])
            for line in r.stdout.strip().splitlines():
                if line.strip():
                    history.append({"user": "unknown", "source": "who", "detail": line.strip()})

        self.add_state("login_history", history)
        self.add_finding(
            id="AUTH-INFO-003", severity=Severity.INFO,
            title=f"Recorded {len(history)} recent login entries",
            detail="Login history recorded for baseline comparison",
        )

    def _linux_shadow(self):
        if not self.ctx.is_root:
            self.track_coverage("shadow_permissions", "none", "requires root")
            return

        perms = stat_permissions("/etc/shadow")
        if perms not in ("640", "600", "000"):
            self.add_finding(
                id="AUTH-ALERT-002", severity=Severity.ALERT,
                title=f"/etc/shadow has unexpected permissions: {perms}",
                detail="Shadow file should be 640, 600, or 000 — current permissions may allow unauthorized access",
                evidence=f"Permissions: {perms}",
                remediation="Fix immediately: chmod 640 /etc/shadow",
            )

        try:
            with open("/etc/shadow") as f:
                empty_pass = []
                for line in f:
                    parts = line.strip().split(":")
                    if len(parts) >= 2 and parts[1] in ("", "!") and parts[0] != "root":
                        empty_pass.append(parts[0])
            if empty_pass:
                self.add_finding(
                    id="AUTH-ALERT-003", severity=Severity.ALERT,
                    title="Account(s) with empty or no password",
                    detail="Some accounts have empty password fields, allowing passwordless login",
                    evidence=f"Accounts: {', '.join(empty_pass)}",
                    remediation="Lock these accounts: passwd -l <username>",
                )
        except PermissionError:
            pass

    def _linux_groups(self):
        groups = []
        priv_groups = ["sudo", "wheel", "adm", "root", "shadow", "docker", "lxd"]
        for grp in priv_groups:
            r = run_cmd(["getent", "group", grp])
            if r.returncode == 0:
                parts = r.stdout.strip().split(":")
                members = parts[3] if len(parts) > 3 else ""
                if members:
                    groups.append({"group": grp, "members": members})

        self.add_state("privileged_groups", groups)
        self.add_finding(
            id="AUTH-INFO-004", severity=Severity.INFO,
            title=f"Enumerated {len(groups)} privileged group(s)",
            detail="Privileged group membership recorded for baseline comparison",
        )

    def _macos_admin_group(self):
        r = run_cmd(["dscl", ".", "-read", "/Groups/admin", "GroupMembership"])
        if r.returncode == 0:
            members = r.stdout.replace("GroupMembership:", "").strip()
            self.add_finding(
                id="AUTH-INFO-005", severity=Severity.INFO,
                title=f"macOS admin group members: {members}",
                detail="Admin group membership recorded for baseline comparison",
            )
