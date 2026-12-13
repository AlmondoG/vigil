import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vigil.utils import (
    get_hostname,
    get_os_version,
    is_known_dns,
    is_rfc1918,
    sha256_file,
    stat_mtime,
    stat_owner,
    stat_permissions,
    timestamp_iso,
)


class TestSha256File:
    def test_known_hash(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("hello\n")
            path = f.name
        try:
            h = sha256_file(path)
            assert len(h) == 64
            assert all(c in "0123456789abcdef" for c in h)
        finally:
            os.unlink(path)

    def test_nonexistent(self):
        assert sha256_file("/nonexistent/path") == "FILE_NOT_FOUND"

    def test_consistent(self):
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("test content")
            path = f.name
        try:
            h1 = sha256_file(path)
            h2 = sha256_file(path)
            assert h1 == h2
        finally:
            os.unlink(path)


class TestIsRfc1918:
    def test_private(self):
        assert is_rfc1918("10.0.0.1")
        assert is_rfc1918("172.16.0.1")
        assert is_rfc1918("192.168.1.1")
        assert is_rfc1918("127.0.0.1")

    def test_public(self):
        assert not is_rfc1918("8.8.8.8")
        assert not is_rfc1918("1.1.1.1")

    def test_invalid(self):
        assert not is_rfc1918("not_an_ip")

    def test_ipv6_loopback(self):
        assert is_rfc1918("::1")


class TestIsKnownDns:
    def test_google(self):
        assert is_known_dns("8.8.8.8")
        assert is_known_dns("8.8.4.4")

    def test_cloudflare(self):
        assert is_known_dns("1.1.1.1")

    def test_unknown(self):
        assert not is_known_dns("6.6.6.6")


class TestStatFunctions:
    def test_stat_owner(self):
        owner = stat_owner("/etc/hosts")
        assert isinstance(owner, str)
        assert len(owner) > 0

    def test_stat_permissions(self):
        perms = stat_permissions("/etc/hosts")
        assert isinstance(perms, str)

    def test_stat_mtime(self):
        mtime = stat_mtime("/etc/hosts")
        assert isinstance(mtime, int)
        assert mtime > 0

    def test_stat_nonexistent(self):
        assert stat_owner("/nonexistent") == "unknown"
        assert stat_permissions("/nonexistent") == "unknown"
        assert stat_mtime("/nonexistent") == 0


class TestGetHostname:
    def test_returns_string(self):
        h = get_hostname()
        assert isinstance(h, str)
        assert len(h) > 0


class TestGetOsVersion:
    def test_returns_string(self):
        v = get_os_version()
        assert isinstance(v, str)
        assert len(v) > 0


class TestTimestampIso:
    def test_format(self):
        ts = timestamp_iso()
        assert ts.endswith("Z")
        assert "T" in ts
        assert len(ts) == 20
