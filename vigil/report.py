from __future__ import annotations

import json
import logging
import os
import platform
from typing import Optional

from vigil import VERSION
from vigil.core import Context, CoverageEntry, Finding, ModuleResult, Severity
from vigil.utils import get_hostname, get_os_version, timestamp_iso

log = logging.getLogger("vigil")


def generate_snapshot(ctx: Context, module_results: dict[str, ModuleResult]) -> dict:
    modules_data = {}
    total_findings = 0
    counts = {s: 0 for s in Severity}

    all_coverage: list[CoverageEntry] = []

    for mod_name, result in module_results.items():
        modules_data[mod_name] = {
            "state": result.state,
            "findings": [f.to_dict() for f in result.findings],
        }
        for f in result.findings:
            total_findings += 1
            counts[f.severity] += 1
        all_coverage.extend(result.coverage)

    full = sum(1 for c in all_coverage if c.status == "full")
    partial = sum(1 for c in all_coverage if c.status == "partial")
    none_ = sum(1 for c in all_coverage if c.status == "none")
    total_checks = len(all_coverage)

    highest = Severity.INFO
    for s in reversed(Severity):
        if counts[s] > 0:
            highest = s
            break

    return {
        "meta": {
            "version": VERSION,
            "timestamp": timestamp_iso(),
            "hostname": get_hostname(),
            "os": ctx.platform,
            "os_version": get_os_version(),
            "arch": platform.machine(),
            "run_mode": ctx.run_mode,
            "run_as_root": ctx.is_root,
            "active_recon": ctx.active_recon,
            "python_version": platform.python_version(),
        },
        "coverage": {
            "total_checks": total_checks,
            "full_access": full,
            "partial_access": partial,
            "no_access": none_,
            "score": f"{full}/{total_checks} full, {partial}/{total_checks} partial",
            "skipped": [c.to_dict() for c in all_coverage if c.status != "full"],
        },
        "modules": modules_data,
        "summary": {
            "total_findings": total_findings,
            "by_severity": {s.name: counts[s] for s in Severity},
            "highest_severity": highest.name,
        },
    }


def generate_text_report(snapshot: dict) -> str:
    meta = snapshot["meta"]
    cov = snapshot["coverage"]
    summary = snapshot["summary"]

    lines = [
        "",
        "===============================================================",
        f"  SYSTEM DIAGNOSTIC REPORT — vigil v{meta['version']}",
        "===============================================================",
        f"  Host:      {meta['hostname']} | {meta['os']} ({meta['os_version']}) | {meta['arch']}",
        f"  Date:      {meta['timestamp']}",
        f"  Mode:      {meta['run_mode']} | Root: {meta['run_as_root']}",
        f"  Coverage:  {cov['score']}",
        "---------------------------------------------------------------",
        f"  Findings:  {summary['total_findings']} total",
        f"             ALERT: {summary['by_severity']['ALERT']}  WARNING: {summary['by_severity']['WARNING']}  NOTICE: {summary['by_severity']['NOTICE']}  INFO: {summary['by_severity']['INFO']}",
        f"  Highest:   {summary['highest_severity']}",
        "===============================================================",
    ]

    for severity in ["ALERT", "WARNING", "NOTICE", "INFO"]:
        findings = _collect_findings_by_severity(snapshot, severity)
        if not findings:
            continue
        lines.append("")
        lines.append(f"--- {severity}S ({len(findings)}) ---")
        for f in findings:
            lines.append("")
            lines.append(f"[{f['id']}] {f['title']}")
            lines.append(f"  {f['detail']}")
            if f.get("evidence"):
                lines.append(f"  Evidence: {f['evidence']}")
            if f.get("remediation"):
                lines.append(f"  Remediation: {f['remediation']}")

    skipped = cov.get("skipped", [])
    if skipped:
        lines.append("")
        lines.append("--- COVERAGE GAPS ---")
        lines.append("")
        for entry in skipped:
            lines.append(f"  [{entry['status']}] {entry['check']}: {entry['reason']}")

    lines.append("")
    lines.append("===============================================================")
    lines.append("  End of report")
    lines.append("===============================================================")

    return "\n".join(lines)


def _collect_findings_by_severity(snapshot: dict, severity: str) -> list[dict]:
    findings = []
    for mod_data in snapshot["modules"].values():
        for f in mod_data.get("findings", []):
            if f["severity"] == severity:
                findings.append(f)
    return findings


def save_reports(snapshot: dict, ctx: Context, diff_report: Optional[dict] = None):
    os.makedirs(ctx.output_dir, exist_ok=True)
    hostname = get_hostname()
    ts = snapshot["meta"]["timestamp"].replace(":", "").replace("-", "").replace("T", "_").replace("Z", "")

    json_path = os.path.join(ctx.output_dir, f"report_{hostname}_{ts}.json")
    text_path = os.path.join(ctx.output_dir, f"report_{hostname}_{ts}.txt")

    with open(json_path, "w") as f:
        json.dump(snapshot, f, indent=2)
    os.chmod(json_path, 0o600)

    with open(text_path, "w") as f:
        f.write(generate_text_report(snapshot))
    os.chmod(text_path, 0o600)

    if diff_report:
        diff_path = os.path.join(ctx.output_dir, f"diff_{hostname}_{ts}.json")
        with open(diff_path, "w") as f:
            json.dump(diff_report, f, indent=2)
        os.chmod(diff_path, 0o600)

    log.info("Reports saved to: %s", ctx.output_dir)
