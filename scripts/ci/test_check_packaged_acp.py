"""Archive verifier negative controls; fixtures are not release binaries."""

from pathlib import Path
import hashlib
import io
import subprocess
import sys
import tarfile
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("check_packaged_acp.py")
TARGET = "x86_64-unknown-linux-gnu"
ROOT = f"citrate-agent-runtime-{TARGET}"
SIDECAR = b"#!/bin/sh\necho 'CITRATE_ROUTE_BASE_URL is required for --acp' >&2\nexit 1\n"


def archive_fixture(directory: Path, *, sidecar=SIDECAR, symlink=False, extra=False):
    archive = directory / f"{ROOT}.tar.gz"
    files = {
        "citrate-agent-cli": b"cli",
        "citrate-agent-cron": b"cron",
        "LICENSE": b"license",
        "README.md": b"readme",
    }
    if sidecar is not None:
        files["citrate-agent-sidecar"] = sidecar
    if extra:
        files[".env"] = b"not-a-real-credential"
    with tarfile.open(archive, "w:gz") as tar:
        for name, data in files.items():
            entry = tarfile.TarInfo(f"{ROOT}/{name}")
            entry.mode = 0o755 if name.startswith("citrate-agent-") else 0o644
            if symlink and name == "citrate-agent-sidecar":
                entry.type = tarfile.SYMTYPE
                entry.linkname = "/outside"
                tar.addfile(entry)
            else:
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(data))
    sha = directory / f"{archive.name}.sha256"
    sha.write_text(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n", encoding="ascii")
    return archive, sha


def check(archive: Path, sha: Path):
    return subprocess.run([sys.executable, str(SCRIPT), str(archive), str(sha)],
                          text=True, capture_output=True, check=False)


class PackagedAcpTests(unittest.TestCase):
    def test_valid_archive_has_expected_static_members(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(check(*archive_fixture(Path(temp))).returncode, 0)

    def test_tampered_archive_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            archive, sha = archive_fixture(Path(temp))
            with archive.open("ab") as out:
                out.write(b"tamper")
            self.assertNotEqual(check(archive, sha).returncode, 0)

    def test_missing_sidecar_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertNotEqual(check(*archive_fixture(Path(temp), sidecar=None)).returncode, 0)

    def test_symlink_sidecar_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertNotEqual(check(*archive_fixture(Path(temp), symlink=True)).returncode, 0)

    def test_unexpected_env_file_is_refused(self):
        with tempfile.TemporaryDirectory() as temp:
            self.assertNotEqual(check(*archive_fixture(Path(temp), extra=True)).returncode, 0)

    def test_archive_payload_is_never_executed(self):
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "executed"
            payload = f"#!/bin/sh\ntouch '{marker}'\nexit 0\n".encode()
            archive, sha = archive_fixture(Path(temp), sidecar=payload)
            self.assertEqual(check(archive, sha).returncode, 0)
            self.assertFalse(marker.exists(), "archive payload must never execute")


if __name__ == "__main__":
    unittest.main()
