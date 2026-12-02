"""Release archive contract: required sidecar and truthful workflow inventory."""

from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/ci/package-agent-runtime.sh"
WORKFLOW = ROOT / ".github/workflows/release.yml"
TARGET = "x86_64-unknown-linux-gnu"


def fixture(*, sidecar: bool):
    temp = tempfile.TemporaryDirectory()
    root = Path(temp.name)
    binary_dir = root / "target" / TARGET / "release"
    binary_dir.mkdir(parents=True)
    names = ["citrate-agent-cli", "citrate-agent-cron"]
    if sidecar:
        names.append("citrate-agent-sidecar")
    for name in names:
        (binary_dir / name).write_bytes(name.encode())
    (root / "LICENSE").write_text("license", encoding="utf-8")
    (root / "README.md").write_text("readme", encoding="utf-8")
    return temp, root, binary_dir


class ReleaseArchiveTests(unittest.TestCase):
    def run_package(self, root: Path, binary_dir: Path):
        return subprocess.run(
            ["bash", str(SCRIPT), str(binary_dir), TARGET, "tar.gz"],
            cwd=root, text=True, capture_output=True, check=False,
        )

    def test_missing_sidecar_fails_without_archive(self):
        temp, root, binary_dir = fixture(sidecar=False)
        with temp:
            result = self.run_package(root, binary_dir)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(list((root / "dist").glob("*.tar.gz")))

    def test_complete_archive_contains_exact_required_binaries(self):
        temp, root, binary_dir = fixture(sidecar=True)
        with temp:
            result = self.run_package(root, binary_dir)
            self.assertEqual(result.returncode, 0, result.stderr)
            archive = root / "dist" / f"citrate-agent-runtime-{TARGET}.tar.gz"
            with tarfile.open(archive) as tar:
                names = {Path(item.name).name for item in tar.getmembers() if item.isfile()}
            self.assertEqual(names, {
                "citrate-agent-cli", "citrate-agent-cron", "citrate-agent-sidecar",
                "LICENSE", "README.md",
            })

    def test_workflow_builds_sidecar_and_does_not_claim_unbuilt_arm64(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("-p agent-sidecar", text)
        self.assertIn("bash scripts/ci/package-agent-runtime.sh", text)
        artifacts = text.split("### Artifacts", 1)[1].split("### Runbook", 1)[0]
        self.assertNotIn("citrate-agent-runtime-aarch64-unknown-linux-gnu.tar.gz", artifacts)


if __name__ == "__main__":
    unittest.main()
