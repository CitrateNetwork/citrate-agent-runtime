#!/usr/bin/env python3
"""Check the exact Linux x86_64 archive and packaged ACP fail-closed launch."""

import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

TARGET = "x86_64-unknown-linux-gnu"
ROOT = f"citrate-agent-runtime-{TARGET}"
EXPECTED = {
    "citrate-agent-cli", "citrate-agent-cron", "citrate-agent-sidecar",
    "LICENSE", "README.md",
}
MAX_MEMBER_BYTES = 500 * 1024 * 1024


def check(archive: Path, checksum: Path) -> None:
    if archive.name != f"{ROOT}.tar.gz" or checksum.name != f"{archive.name}.sha256":
        raise ValueError("unexpected Linux archive/checksum name")
    line = checksum.read_text(encoding="ascii")
    match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)\n", line)
    if not match or match.group(2) != archive.name:
        raise ValueError("invalid archive checksum record")
    with archive.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    if digest != match.group(1):
        raise ValueError("archive checksum mismatch")

    members = {}
    with tarfile.open(archive, "r:gz") as package:
        for item in package:
            if item.name in (ROOT, f"{ROOT}/") and item.isdir():
                continue
            prefix = f"{ROOT}/"
            if not item.name.startswith(prefix):
                raise ValueError("archive member outside expected root")
            name = item.name[len(prefix):]
            if name not in EXPECTED or name in members or not item.isfile():
                raise ValueError("unexpected, repeated, or non-file archive member")
            if item.size <= 0 or item.size > MAX_MEMBER_BYTES:
                raise ValueError("archive member size is invalid")
            if name.startswith("citrate-agent-") and not item.mode & 0o111:
                raise ValueError("archive binary is not executable")
            members[name] = item
        if set(members) != EXPECTED:
            raise ValueError("required archive member is missing")
        source = package.extractfile(members["citrate-agent-sidecar"])
        if source is None:
            raise ValueError("sidecar cannot be read from archive")
        with tempfile.TemporaryDirectory(prefix="citrate-acp-archive-") as temp:
            executable = Path(temp) / "citrate-agent-sidecar"
            with source, executable.open("wb") as output:
                while chunk := source.read(1024 * 1024):
                    output.write(chunk)
            executable.chmod(0o700)
            env = os.environ.copy()
            for name in (
                "CITRATE_ROUTE_BASE_URL", "CITRATE_ROUTE_TOKEN", "CITRATE_ROUTE_MODEL",
                "CITRATE_HERMES_ACP_PROMPT_FILE",
            ):
                env.pop(name, None)
            try:
                result = subprocess.run(
                    [str(executable), "--acp"], stdin=subprocess.DEVNULL,
                    capture_output=True, env=env, timeout=10, check=False,
                )
            except (OSError, subprocess.TimeoutExpired) as error:
                raise ValueError("packaged sidecar could not fail closed promptly") from error
            if result.returncode == 0 or result.stdout:
                raise ValueError("packaged sidecar answered without route inputs")
            if b"CITRATE_ROUTE_BASE_URL is required for --acp" not in result.stderr:
                raise ValueError("packaged sidecar did not refuse the missing route input")


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: check_packaged_acp.py ARCHIVE SHA256_FILE", file=sys.stderr)
        return 2
    try:
        check(Path(sys.argv[1]), Path(sys.argv[2]))
    except (OSError, ValueError, tarfile.TarError, UnicodeError) as error:
        print(f"packaged ACP check refused: {error}", file=sys.stderr)
        return 1
    print("Linux x86_64 ACP archive integrity and missing-route refusal passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
