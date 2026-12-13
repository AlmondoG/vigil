import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vigil.core import Context, CoverageEntry, Finding, ModuleResult, Severity
from vigil.report import generate_snapshot, generate_text_report


def _make_results():
    r = ModuleResult()
    r.findings.append(Finding(
        id="TEST-001", severity=Severity.WARNING,
        title="Test warning", detail="Something suspicious",
        evidence="file.txt", remediation="Check it",
    ))
    r.findings.append(Finding(
        id="TEST-002", severity=Severity.INFO,
        title="Test info", detail="Normal state",
    ))
    r.coverage.append(CoverageEntry("test_check", "full"))
    r.coverage.append(CoverageEntry("root_check", "none", "requires root"))
    r.state["test_data"] = [{"key": "value"}]
    return r


class TestGenerateSnapshot:
    def test_schema_structure(self):
        ctx = Context.detect(basedir="/tmp")
        result = _make_results()
        modules = {
            "filesystem": result,
            "persistence": ModuleResult(),
            "processes": ModuleResult(),
            "network": ModuleResult(),
            "users_auth": ModuleResult(),
            "logs": ModuleResult(),
        }
        snapshot = generate_snapshot(ctx, modules)

        assert "meta" in snapshot
        assert "coverage" in snapshot
        assert "modules" in snapshot
        assert "summary" in snapshot

        assert snapshot["meta"]["os"] in ("linux", "macos")
        assert isinstance(snapshot["meta"]["run_as_root"], bool)

        assert snapshot["summary"]["total_findings"] == 2
        assert snapshot["summary"]["by_severity"]["WARNING"] == 1
        assert snapshot["summary"]["by_severity"]["INFO"] == 1
        assert snapshot["summary"]["highest_severity"] == "WARNING"

        assert snapshot["coverage"]["full_access"] == 1
        assert snapshot["coverage"]["no_access"] == 1
        assert len(snapshot["coverage"]["skipped"]) == 1

    def test_module_data(self):
        ctx = Context.detect(basedir="/tmp")
        result = _make_results()
        modules = {"filesystem": result}
        snapshot = generate_snapshot(ctx, modules)

        fs = snapshot["modules"]["filesystem"]
        assert len(fs["findings"]) == 2
        assert fs["findings"][0]["severity"] == "WARNING"
        assert fs["state"]["test_data"] == [{"key": "value"}]


class TestGenerateTextReport:
    def test_contains_header(self):
        ctx = Context.detect(basedir="/tmp")
        result = _make_results()
        modules = {"filesystem": result}
        snapshot = generate_snapshot(ctx, modules)
        text = generate_text_report(snapshot)

        assert "SYSTEM DIAGNOSTIC REPORT" in text
        assert "vigil" in text
        assert "WARNINGS (1)" in text
        assert "[TEST-001]" in text
        assert "COVERAGE GAPS" in text
        assert "root_check" in text

    def test_empty_report(self):
        ctx = Context.detect(basedir="/tmp")
        modules = {"filesystem": ModuleResult()}
        snapshot = generate_snapshot(ctx, modules)
        text = generate_text_report(snapshot)

        assert "Findings:  0 total" in text
        assert "End of report" in text
