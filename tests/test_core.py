import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vigil.core import Context, Finding, Severity, CoverageEntry, ModuleResult


class TestSeverity:
    def test_ordering(self):
        assert Severity.INFO < Severity.NOTICE < Severity.WARNING < Severity.ALERT

    def test_comparison(self):
        assert Severity.ALERT >= Severity.WARNING
        assert Severity.INFO <= Severity.NOTICE


class TestFinding:
    def test_to_dict(self):
        f = Finding(
            id="TEST-001", severity=Severity.WARNING,
            title="Test", detail="Detail",
            evidence="ev", remediation="rem",
        )
        d = f.to_dict()
        assert d["id"] == "TEST-001"
        assert d["severity"] == "WARNING"
        assert d["title"] == "Test"
        assert d["evidence"] == "ev"

    def test_default_fields(self):
        f = Finding(id="X", severity=Severity.INFO, title="T", detail="D")
        d = f.to_dict()
        assert d["evidence"] == ""
        assert d["remediation"] == ""


class TestCoverageEntry:
    def test_to_dict(self):
        c = CoverageEntry(check="test_check", status="full")
        d = c.to_dict()
        assert d["check"] == "test_check"
        assert d["status"] == "full"
        assert d["reason"] == ""


class TestModuleResult:
    def test_defaults(self):
        r = ModuleResult()
        assert r.state == {}
        assert r.findings == []
        assert r.coverage == []


class TestContext:
    def test_detect(self):
        ctx = Context.detect(basedir="/tmp")
        assert ctx.platform in ("linux", "macos")
        assert isinstance(ctx.is_root, bool)
        assert ctx.basedir == "/tmp"
