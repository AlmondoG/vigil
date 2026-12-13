from __future__ import annotations

import logging
from abc import ABC, abstractmethod

from vigil.core import Context, CoverageEntry, Finding, ModuleResult, Severity, run_cmd

log = logging.getLogger("vigil")


class BaseModule(ABC):
    name: str = "unnamed"

    def __init__(self, ctx: Context):
        self.ctx = ctx
        self.result = ModuleResult()

    @abstractmethod
    def run(self) -> ModuleResult:
        ...

    def add_finding(
        self,
        id: str,
        severity: Severity,
        title: str,
        detail: str,
        evidence: str = "",
        remediation: str = "",
    ):
        self.result.findings.append(
            Finding(
                id=id,
                severity=severity,
                title=title,
                detail=detail,
                evidence=evidence,
                remediation=remediation,
            )
        )

    def add_state(self, key: str, value):
        self.result.state[key] = value

    def track_coverage(self, check: str, status: str, reason: str = ""):
        self.result.coverage.append(CoverageEntry(check, status, reason))

    def run_check(self, check_name: str, fn, *args, **kwargs):
        try:
            fn(*args, **kwargs)
            self.track_coverage(check_name, "full")
        except PermissionError:
            self.track_coverage(check_name, "none", "requires root")
        except FileNotFoundError as e:
            self.track_coverage(check_name, "none", f"command not found: {e}")
        except Exception as e:
            self.track_coverage(check_name, "partial", str(e))
            log.debug("Check '%s' partial failure: %s", check_name, e)

    def run_cmd(self, cmd: list[str], **kwargs) -> str:
        result = run_cmd(cmd, **kwargs)
        return result.stdout
