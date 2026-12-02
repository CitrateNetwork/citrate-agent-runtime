#!/usr/bin/env python3
"""Check Linux x86_64 archive structure and adjacent checksum, without executing it.

The checksum file is not an authenticated trust anchor. The release owner must
verify source/run provenance and an independently trusted digest before use.
"""

import hashlib
from pathlib import Path
import re
import sys
import tarfile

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


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: check_packaged_acp.py ARCHIVE SHA256_FILE", file=sys.stderr)
        return 2
    try:
        check(Path(sys.argv[1]), Path(sys.argv[2]))
    except (OSError, ValueError, tarfile.TarError, UnicodeError) as error:
        print(f"packaged ACP check refused: {error}", file=sys.stderr)
        return 1
    print("Linux x86_64 archive structure and adjacent checksum match; provenance and runtime behavior unverified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
