from __future__ import annotations

import os
import re

from vigil.core import Severity, run_cmd
from vigil.modules import register_module
from vigil.modules.base import BaseModule
from vigil.utils import is_known_dns, is_rfc1918

STANDARD_PORTS = {"22", "53", "80", "443", "8080", "8443", "123", "993", "995", "587", "465", "143", "110", "25"}


@register_module
class NetworkModule(BaseModule):
    name = "network"

    def run(self):
        self.run_check("established_connections", self._established)
        self.run_check("listening_ports", self._listening)
        self.run_check("suspicious_connections", self._suspicious_connections)
        self.run_check("dns_config", self._dns_config)
        self.run_check("hosts_file", self._hosts_file)

        if self.ctx.active_recon:
            self.run_check("active_recon", self._active_recon)

        if self.ctx.platform == "linux":
            self.run_check("firewall_rules", self._linux_firewall)
        elif self.ctx.platform == "macos":
            self.run_check("proxy_settings", self._macos_proxy)

        return self.result

    def _established(self):
        conns = []
        if self.ctx.platform == "linux":
            output = self.run_cmd(["ss", "-tnp"])
            for line in output.strip().splitlines():
                if "ESTAB" not in line:
                    continue
                parts = line.split()
                if len(parts) < 5:
                    continue
                local = parts[3].rsplit(":", 1)
                remote = parts[4].rsplit(":", 1)
                proc_name, pid = "", ""
                proc_match = re.search(r'"([^"]*)",pid=(\d+)', line)
                if proc_match:
                    proc_name, pid = proc_match.group(1), proc_match.group(2)
                conns.append({
                    "local_addr": local[0] if len(local) > 1 else "",
                    "local_port": local[-1],
                    "remote_addr": remote[0] if len(remote) > 1 else "",
                    "remote_port": remote[-1],
                    "process": proc_name, "pid": pid,
                })
        elif self.ctx.platform == "macos":
            output = self.run_cmd(["lsof", "-i", "-n", "-P"])
            for line in output.strip().splitlines():
                if "ESTABLISHED" not in line:
                    continue
                parts = line.split()
                if len(parts) < 9:
                    continue
                proc_name, pid = parts[0], parts[1]
                conn = parts[8]
                if "->" in conn:
                    local_part, remote_part = conn.split("->")
                    l = local_part.rsplit(":", 1)
                    r = remote_part.rsplit(":", 1)
                    conns.append({
                        "local_addr": l[0] if len(l) > 1 else "",
                        "local_port": l[-1],
                        "remote_addr": r[0] if len(r) > 1 else "",
                        "remote_port": r[-1],
                        "process": proc_name, "pid": pid,
                    })

        self.add_state("established", conns)
        self.add_finding(
            id="NET-INFO-001", severity=Severity.INFO,
            title=f"Found {len(conns)} established connections",
            detail="Active network connections recorded for baseline comparison",
        )

    def _listening(self):
        listen = []
        if self.ctx.platform == "linux":
            output = self.run_cmd(["ss", "-tlnp"])
            for line in output.strip().splitlines()[1:]:
                parts = line.split()
                if len(parts) < 4:
                    continue
                local = parts[3].rsplit(":", 1)
                proc_name, pid = "", ""
                proc_match = re.search(r'"([^"]*)",pid=(\d+)', line)
                if proc_match:
                    proc_name, pid = proc_match.group(1), proc_match.group(2)
                listen.append({
                    "local_addr": local[0] if len(local) > 1 else "",
                    "local_port": local[-1],
                    "protocol": "tcp",
                    "process": proc_name, "pid": pid,
                })
        elif self.ctx.platform == "macos":
            output = self.run_cmd(["lsof", "-iTCP", "-sTCP:LISTEN", "-n", "-P"])
            for line in output.strip().splitlines():
                if line.startswith("COMMAND"):
                    continue
                parts = line.split()
                if len(parts) < 9:
                    continue
                proc_name, pid = parts[0], parts[1]
                conn = parts[8]
                local = conn.rsplit(":", 1)
                listen.append({
                    "local_addr": local[0] if len(local) > 1 else "",
                    "local_port": local[-1],
                    "protocol": "tcp",
                    "process": proc_name, "pid": pid,
                })

        self.add_state("listening", listen)
        self.add_finding(
            id="NET-INFO-002", severity=Severity.INFO,
            title=f"Found {len(listen)} listening ports",
            detail="Listening services recorded for baseline comparison",
        )

    def _suspicious_connections(self):
        conns = self.result.state.get("established", [])
        suspicious = [
            c for c in conns
            if c["remote_addr"] not in ("127.0.0.1", "::1", "")
            and c["remote_port"] not in STANDARD_PORTS
        ]
        if suspicious:
            evidence = "; ".join(
                f"{c['process']} (PID {c['pid']}): {c['local_addr']}:{c['local_port']} -> {c['remote_addr']}:{c['remote_port']}"
                for c in suspicious[:10]
            )
            self.add_finding(
                id="NET-WARN-001", severity=Severity.WARNING,
                title="Outbound connections on non-standard ports",
                detail=f"{len(suspicious)} connection(s) to external hosts on unusual ports",
                evidence=evidence,
                remediation="Review each connection — C2 channels often use non-standard ports",
            )

    def _dns_config(self):
        dns_entries = []
        if os.path.isfile("/etc/resolv.conf"):
            try:
                with open("/etc/resolv.conf") as f:
                    for line in f:
                        if line.startswith("nameserver"):
                            ns = line.split()[1] if len(line.split()) > 1 else ""
                            if ns:
                                dns_entries.append({"nameserver": ns})
            except PermissionError:
                pass

        if self.ctx.platform == "macos":
            output = self.run_cmd(["scutil", "--dns"])
            seen = {e["nameserver"] for e in dns_entries}
            for line in output.splitlines():
                if "nameserver[" in line:
                    ns = line.split()[-1] if line.split() else ""
                    if ns and ns not in seen:
                        dns_entries.append({"nameserver": ns, "source": "scutil"})
                        seen.add(ns)

        self.add_state("dns_config", dns_entries)

        unusual = [
            e["nameserver"] for e in dns_entries
            if not is_rfc1918(e["nameserver"]) and not is_known_dns(e["nameserver"])
        ]
        if unusual:
            self.add_finding(
                id="NET-WARN-002", severity=Severity.WARNING,
                title="Unusual DNS nameservers configured",
                detail="DNS nameserver(s) are neither private (RFC1918) nor well-known public resolvers",
                evidence=f"Nameservers: {', '.join(unusual)}",
                remediation="Verify these DNS servers are intentional — DNS hijacking routes traffic through attacker infrastructure",
            )

    def _hosts_file(self):
        entries = []
        if os.path.isfile("/etc/hosts"):
            try:
                with open("/etc/hosts") as f:
                    for line in f:
                        line = line.strip()
                        if not line or line.startswith("#"):
                            continue
                        parts = line.split()
                        if len(parts) < 2:
                            continue
                        ip = parts[0]
                        hostnames = " ".join(parts[1:])
                        if ip in ("127.0.0.1", "::1") and "localhost" in hostnames:
                            continue
                        entries.append({"ip": ip, "hostname": hostnames})
            except PermissionError:
                pass

        self.add_state("hosts_entries", entries)
        if entries:
            evidence = "; ".join(f"{e['ip']} {e['hostname']}" for e in entries[:10])
            self.add_finding(
                id="NET-NOTICE-001", severity=Severity.NOTICE,
                title=f"{len(entries)} non-default entries in /etc/hosts",
                detail="Entries beyond standard localhost found in /etc/hosts",
                evidence=evidence,
                remediation="Review for unexpected redirections — attackers modify /etc/hosts to hijack domain resolution",
            )

    def _active_recon(self):
        conns = self.result.state.get("established", [])
        unique_ips = set()
        for c in conns:
            ip = c["remote_addr"]
            if ip and ip not in ("127.0.0.1", "::1"):
                unique_ips.add(ip)

        recon = []
        for ip in unique_ips:
            rdns = ""
            r = run_cmd(["dig", "+short", "-x", ip], timeout=5)
            if r.returncode == 0 and r.stdout.strip():
                rdns = r.stdout.strip().splitlines()[0]
            elif run_cmd(["which", "host"]).returncode == 0:
                r = run_cmd(["host", ip], timeout=5)
                for line in r.stdout.splitlines():
                    if "domain name pointer" in line:
                        rdns = line.split()[-1]
                        break

            recon.append({
                "ip": ip,
                "reverse_dns": rdns,
                "is_private": is_rfc1918(ip),
            })

        self.add_state("active_recon", recon)

        no_rdns = [r for r in recon if not r["is_private"] and not r["reverse_dns"]]
        if no_rdns:
            evidence = ", ".join(r["ip"] for r in no_rdns[:10])
            self.add_finding(
                id="NET-WARN-003", severity=Severity.WARNING,
                title="Public IPs with no reverse DNS",
                detail=f"{len(no_rdns)} connected public IP(s) have no reverse DNS record",
                evidence=f"IPs: {evidence}",
                remediation="Legitimate services typically have rDNS — investigate connections to these IPs",
            )

    def _linux_firewall(self):
        fw = {}
        r = run_cmd(["iptables", "-L", "-n", "--line-numbers"])
        fw["iptables"] = r.stdout if r.returncode == 0 else "PERMISSION_DENIED"

        nat = run_cmd(["iptables", "-t", "nat", "-L", "-n", "--line-numbers"])
        fw["iptables_nat"] = nat.stdout if nat.returncode == 0 else ""

        if any(kw in fw.get("iptables_nat", "") for kw in ("DNAT", "REDIRECT", "SNAT")):
            self.add_finding(
                id="NET-WARN-004", severity=Severity.WARNING,
                title="NAT/redirect rules detected in iptables",
                detail="iptables NAT table contains DNAT, SNAT, or REDIRECT rules",
                evidence=fw["iptables_nat"][:500],
                remediation="Verify these rules are intentional — attackers use NAT rules to redirect traffic",
            )

        r = run_cmd(["nft", "list", "ruleset"])
        if r.returncode == 0:
            fw["nftables"] = r.stdout

        self.add_state("firewall_rules", fw)

    def _macos_proxy(self):
        output = self.run_cmd(["networksetup", "-listallnetworkservices"])
        services = [l.strip() for l in output.splitlines()[1:] if l.strip()]

        proxied = []
        for svc in services:
            web = self.run_cmd(["networksetup", "-getwebproxy", svc])
            secure = self.run_cmd(["networksetup", "-getsecurewebproxy", svc])
            socks = self.run_cmd(["networksetup", "-getsocksfirewallproxy", svc])

            web_on = "Enabled: Yes" in web
            secure_on = "Enabled: Yes" in secure
            socks_on = "Enabled: Yes" in socks

            if web_on or secure_on or socks_on:
                proxied.append({
                    "service": svc,
                    "web_proxy": str(web_on),
                    "secure_proxy": str(secure_on),
                    "socks_proxy": str(socks_on),
                })

        self.add_state("proxy_settings", proxied)
        if proxied:
            evidence = "; ".join(
                f"{p['service']}: web={p['web_proxy']} secure={p['secure_proxy']} socks={p['socks_proxy']}"
                for p in proxied
            )
            self.add_finding(
                id="NET-WARN-005", severity=Severity.WARNING,
                title="Proxy settings enabled on network interface(s)",
                detail=f"{len(proxied)} network service(s) have proxy settings enabled",
                evidence=evidence,
                remediation="Verify these proxies are intentional — attackers enable proxies to intercept traffic",
            )
