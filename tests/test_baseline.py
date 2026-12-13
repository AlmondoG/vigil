import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vigil.baseline import _diff_arrays, diff


class TestDiffArrays:
    def test_no_changes(self):
        old = [{"path": "/usr/bin/sudo", "hash": "abc123"}]
        new = [{"path": "/usr/bin/sudo", "hash": "abc123"}]
        result = _diff_arrays(old, new, ["path"], "hash")
        assert result is None

    def test_added(self):
        old = [{"path": "/usr/bin/sudo", "hash": "abc"}]
        new = [{"path": "/usr/bin/sudo", "hash": "abc"}, {"path": "/usr/bin/ssh", "hash": "def"}]
        result = _diff_arrays(old, new, ["path"], "hash")
        assert result is not None
        assert len(result["added"]) == 1
        assert result["added"][0]["path"] == "/usr/bin/ssh"
        assert len(result["removed"]) == 0

    def test_removed(self):
        old = [{"path": "/usr/bin/sudo", "hash": "abc"}, {"path": "/usr/bin/ssh", "hash": "def"}]
        new = [{"path": "/usr/bin/sudo", "hash": "abc"}]
        result = _diff_arrays(old, new, ["path"], "hash")
        assert result is not None
        assert len(result["removed"]) == 1
        assert result["removed"][0]["path"] == "/usr/bin/ssh"

    def test_changed(self):
        old = [{"path": "/usr/bin/sudo", "hash": "abc"}]
        new = [{"path": "/usr/bin/sudo", "hash": "CHANGED"}]
        result = _diff_arrays(old, new, ["path"], "hash")
        assert result is not None
        assert len(result["changed"]) == 1
        assert result["changed"][0]["hash"] == "CHANGED"

    def test_exists_mode_ignores_changes(self):
        old = [{"user": "root", "fingerprint": "fp1", "extra": "old"}]
        new = [{"user": "root", "fingerprint": "fp1", "extra": "new"}]
        result = _diff_arrays(old, new, ["user", "fingerprint"], "exists")
        assert result is None

    def test_composite_key(self):
        old = [{"user": "root", "source": "192.168.1.1"}]
        new = [
            {"user": "root", "source": "192.168.1.1"},
            {"user": "root", "source": "10.0.0.1"},
        ]
        result = _diff_arrays(old, new, ["user", "source"], "exists")
        assert result is not None
        assert len(result["added"]) == 1

    def test_empty_arrays(self):
        result = _diff_arrays([], [], ["path"], "full")
        assert result is None


class TestDiffSnapshot:
    def _make_snapshot(self, binary_hashes):
        return {
            "meta": {"timestamp": "2026-01-01T00:00:00Z"},
            "modules": {
                "filesystem": {
                    "state": {"binary_hashes": binary_hashes},
                    "findings": [],
                },
                "persistence": {"state": {}, "findings": []},
                "processes": {"state": {}, "findings": []},
                "network": {"state": {}, "findings": []},
                "users_auth": {"state": {}, "findings": []},
                "logs": {"state": {}, "findings": []},
            },
        }

    def test_detects_changed_hash(self):
        old = self._make_snapshot([{"path": "/usr/bin/sudo", "hash": "aaa"}])
        new = self._make_snapshot([{"path": "/usr/bin/sudo", "hash": "bbb"}])
        result = diff(old, new)
        assert "filesystem" in result["changes"]
        assert "binary_hashes" in result["changes"]["filesystem"]
        assert len(result["changes"]["filesystem"]["binary_hashes"]["changed"]) == 1

    def test_no_changes(self):
        snap = self._make_snapshot([{"path": "/usr/bin/sudo", "hash": "aaa"}])
        result = diff(snap, snap)
        assert result["changes"] == {}
