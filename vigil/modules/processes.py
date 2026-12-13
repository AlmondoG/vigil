from __future__ import annotations

import os
import re

from vigil.core import Severity, run_cmd
from vigil.modules import register_module
from vigil.modules.base import BaseModule

WEBSERVERS_RE = re.compile(r"apache2|httpd|nginx|lighttpd|caddy|tomcat")
DBSERVERS_RE = re.compile(r"mysql|mariadbd|postgres|mongod|redis-server")
SHELLS_RE = re.compile(r"^(?:bash|sh|zsh|fish|dash|csh|tcsh|ksh)$")
SCRIPTING_RE = re.compile(r"^(?:python|python3|perl|ruby|node|php)$")
SUSPICIOUS_PATH_RE = re.compile(r"^/tmp/|^/var/tmp/|^/dev/shm/|/\.[a-zA-Z]")


@register_module
class ProcessesModule(BaseModule):
    name = "processes"

    def run(self):
        self.run_check("process_enumeration", self._enumerate)
        self.run_check("suspicious_process_paths", self._suspicious_paths)
        self.run_check("suspicious_parent_chains", self._parent_chains)

        if self.ctx.platform == "linux":
            self.run_check("deleted_executables", self._linux_deleted_exe)
            self.run_check("kernel_modules", self._linux_kernel_modules)
        elif self.ctx.platform == "macos":
            self.run_check("process_codesign", self._macos_codesign)

        return self.result

    def _enumerate(self):
        output = self.run_cmd(["ps", "-eo", "pid,ppid,uid,user,comm,args", "--no-headers"])
        procs = []
        for line in output.strip().splitlines():
            parts = line.split()
            if len(parts) < 6:
                continue
            try:
                pid = int(parts[0])
                ppid = int(parts[1])
                uid = int(parts[2])
            except ValueError:
                continue
            user = parts[3]
            comm = parts[4]
            args = " ".join(parts[5:])

            exe_path = ""
            if self.ctx.platform == "linux":
                try:
                    exe_path = os.readlink(f"/proc/{pid}/exe")
                except OSError:
                    pass

            procs.append({
                "pid": pid, "ppid": ppid, "uid": uid,
                "user": user, "comm": comm, "args": args,
                "exe_path": exe_path,
            })

        self.add_state("running", procs)
        self.add_finding(
            id="PROC-INFO-001", severity=Severity.INFO,
            title=f"Enumerated {len(procs)} running processes",
            detail="Full process listing recorded for baseline comparison",
        )

    def _suspicious_paths(self):
        procs = self.result.state.get("running", [])
        suspicious = [
            p for p in procs
            if SUSPICIOUS_PATH_RE.search(p["args"]) or SUSPICIOUS_PATH_RE.search(p.get("exe_path", ""))
        ]
        if suspicious:
            evidence = "; ".join(
                f"PID {p['pid']} [{p['user']}]: {p['args'][:120]}"
                for p in suspicious[:10]
            )
            self.add_finding(
                id="PROC-WARN-001", severity=Severity.WARNING,
                title="Process(es) running from suspicious paths",
                detail=f"{len(suspicious)} process(es) running from /tmp, /var/tmp, /dev/shm, or hidden directories",
                evidence=evidence,
                remediation="Investigate each process — legitimate software rarely runs from temporary or hidden directories",
            )

    def _parent_chains(self):
        procs = self.result.state.get("running", [])
        proc_map = {p["pid"]: p for p in procs}

        suspicious = []
        for p in procs:
            if not (SHELLS_RE.match(p["comm"]) or SCRIPTING_RE.match(p["comm"])):
                continue
            parent = proc_map.get(p["ppid"])
            if not parent:
                continue
            if WEBSERVERS_RE.search(parent["comm"]) or DBSERVERS_RE.search(parent["comm"]):
                suspicious.append({
                    "child_pid": p["pid"], "child_comm": p["comm"],
                    "child_user": p["user"], "child_args": p["args"],
                    "parent_pid": parent["pid"], "parent_comm": parent["comm"],
                })

        if suspicious:
            evidence = "; ".join(
                f"{s['parent_comm']} (PID {s['parent_pid']}) -> {s['child_comm']} (PID {s['child_pid']}) [{s['child_user']}]: {s['child_args'][:80]}"
                for s in suspicious[:5]
            )
            self.add_finding(
                id="PROC-ALERT-001", severity=Severity.ALERT,
                title="Shell/interpreter spawned by server process",
                detail=f"{len(suspicious)} shell(s) or scripting interpreter(s) spawned by web/database servers",
                evidence=evidence,
                remediation="This pattern is a strong indicator of exploitation — investigate immediately",
            )

    def _linux_deleted_exe(self):
        deleted = []
        try:
            pids = [d for d in os.listdir("/proc") if d.isdigit()]
        except OSError:
            return

        for pid in pids:
            try:
                exe = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                continue

            if " (deleted)" in exe:
                comm = "unknown"
                user = "unknown"
                cmdline = "unknown"
                try:
                    with open(f"/proc/{pid}/comm") as f:
                        comm = f.read().strip()
                except OSError:
                    pass
                r = run_cmd(["ps", "-o", "user=", "-p", pid])
                if r.returncode == 0:
                    user = r.stdout.strip()
                try:
                    with open(f"/proc/{pid}/cmdline") as f:
                        cmdline = f.read().replace("\x00", " ").strip()
                except OSError:
                    pass

                deleted.append({
                    "pid": int(pid), "comm": comm, "user": user,
                    "exe": exe, "cmdline": cmdline,
                })

        self.add_state("deleted_executables", deleted)
        if deleted:
            evidence = "; ".join(
                f"PID {d['pid']} [{d['user']}] {d['comm']}: {d['exe']}"
                for d in deleted[:5]
            )
            self.add_finding(
                id="PROC-ALERT-002", severity=Severity.ALERT,
                title="Process running from deleted executable",
                detail=f"{len(deleted)} process(es) with deleted on-disk binaries — the binary was removed after launch",
                evidence=evidence,
                remediation="This is a classic indicator of compromise — the attacker deleted the binary to cover tracks",
            )

    def _linux_kernel_modules(self):
        output = self.run_cmd(["lsmod"])
        modules = []
        for line in output.strip().splitlines()[1:]:
            parts = line.split()
            if parts:
                modules.append(parts[0])

        self.add_state("kernel_modules", modules)
        self.add_finding(
            id="PROC-INFO-002", severity=Severity.INFO,
            title=f"Enumerated {len(modules)} loaded kernel modules",
            detail="Module list recorded for baseline comparison",
        )

    def _macos_codesign(self):
        procs = self.result.state.get("running", [])
        seen = set()
        unsigned = []
        for p in procs:
            bin_path = p["args"].split()[0] if p["args"] else ""
            if not bin_path or not os.path.isfile(bin_path):
                continue
            if bin_path in seen or bin_path.startswith("/System/") or bin_path.startswith("/usr/lib/"):
                continue
            seen.add(bin_path)
            r = run_cmd(["codesign", "-v", bin_path])
            if r.returncode != 0:
                unsigned.append({"path": bin_path, "status": "unsigned_or_invalid"})

        self.add_state("unsigned_processes", unsigned)
        if unsigned:
            evidence = "; ".join(u["path"] for u in unsigned[:10])
            self.add_finding(
                id="PROC-WARN-002", severity=Severity.WARNING,
                title="Unsigned or invalidly signed running processes",
                detail=f"{len(unsigned)} running process(es) without valid code signatures",
                evidence=evidence,
                remediation="Review each binary — unsigned processes in system locations are unusual on macOS",
            )
