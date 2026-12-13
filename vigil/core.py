from __future__ import annotations

import logging
import os
import platform
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Optional

log = logging.getLogger("vigil")


class Severity(IntEnum):
    INFO = 0
    NOTICE = 1
    WARNING = 2
    ALERT = 3


@dataclass
class Finding:
    id: str
    severity: Severity
    title: str
    detail: str
    evidence: str = ""
    remediation: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.name
        return d


@dataclass
class CoverageEntry:
    check: str
    status: str
    reason: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ModuleResult:
    state: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    coverage: list[CoverageEntry] = field(default_factory=list)


@dataclass
class Context:
    platform: str = ""
    is_root: bool = False
    active_recon: bool = False
    verbose: int = 0
    run_mode: str = "on-demand"
    basedir: str = ""
    output_dir: str = ""
    baseline_dir: str = ""

    @classmethod
    def detect(cls, basedir: str, **overrides) -> Context:
        kernel = platform.system()
        if kernel == "Linux":
            plat = "linux"
        elif kernel == "Darwin":
            plat = "macos"
        else:
            log.error("Unsupported platform: %s", kernel)
            sys.exit(1)

        ctx = cls(
            platform=plat,
            is_root=(os.geteuid() == 0),
            basedir=basedir,
            output_dir=overrides.get("output_dir") or os.path.join(basedir, "reports"),
            baseline_dir=overrides.get("baseline_dir") or os.path.join(basedir, "baselines"),
        )
        for k, v in overrides.items():
            if hasattr(ctx, k) and v is not None:
                setattr(ctx, k, v)
        return ctx


def run_cmd(
    cmd: list[str],
    timeout: int = 30,
    check: bool = False,
    input_data: Optional[str] = None,
) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=check,
            input=input_data,
        )
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd, 127, "", f"command not found: {cmd[0]}")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", f"timeout after {timeout}s")
    except subprocess.CalledProcessError as e:
        return subprocess.CompletedProcess(cmd, e.returncode, e.stdout or "", e.stderr or "")
