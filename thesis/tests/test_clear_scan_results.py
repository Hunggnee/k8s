"""Exercise the cleanup CLI against disposable projects, never real scan data."""
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tools import clear_scan_results


ROOT = Path(__file__).resolve().parents[1]
SESSION = "20261114-120000-123456Z-abcdef12"


class ClearScanResults(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="thesis-clear-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "project"
        self.tool = self.root / "tools/clear_scan_results.py"
        self.tool.parent.mkdir(parents=True)
        shutil.copy2(ROOT / "tools/clear_scan_results.py", self.tool)

    def write(self, relative, text="evidence"):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def run_tool(self, *args, answer="XOA\n"):
        return subprocess.run(
            [sys.executable, "-B", str(self.tool), *args],
            input=answer, text=True, capture_output=True, timeout=10
        )

    def snapshot(self):
        return {
            str(path.relative_to(self.root)): (
                ("link", str(path.readlink())) if path.is_symlink()
                else ("dir", None) if path.is_dir()
                else ("file", hashlib.sha256(path.read_bytes()).hexdigest())
            )
            for path in self.root.rglob("*")
        }

    def test_removes_sessions_and_nested_directories_but_keeps_output_families(self):
        sessions = []
        for area in ("results", "reports"):
            for family in ("image", "manifest", "k8s", "kube-hunter"):
                session = self.root / area / family / SESSION
                self.write(str(session.relative_to(self.root) / "raw/nested/result.json"))
                self.write(str(session.relative_to(self.root) / "session.meta.json"))
                (session / "normalized").mkdir()
                sessions.append(session)
        self.write("results/index.html")
        self.write("reports/index.csv")
        untouched = [
            self.write("logs/pipeline.log"),
            self.write("history/old/session.meta.json"),
            self.write("manifests/example.yaml"),
            self.write("results/.gitkeep"),
            self.write("reports/image/.gitignore"),
        ]
        expected = {path: path.read_bytes() for path in untouched}
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(all(not session.exists() for session in sessions))
        self.assertTrue(all(session.parent.is_dir() for session in sessions))
        self.assertFalse((self.root / "results/index.html").exists())
        self.assertFalse((self.root / "reports/index.csv").exists())
        self.assertEqual(expected, {path: path.read_bytes() for path in untouched})

    def test_removes_empty_sessions_even_without_result_files(self):
        session = self.root / "results/image" / SESSION
        (session / "raw/trivy").mkdir(parents=True)
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(session.exists())
        self.assertTrue(session.parent.is_dir())

    def test_removes_session_in_legacy_timestamp_first_layout(self):
        session = self.root / "results" / SESSION
        self.write(str(session.relative_to(self.root) / "image/raw/result.json"))
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse(session.exists())
        self.assertTrue((self.root / "results").is_dir())

    def test_dry_run_lists_directories_and_preserves_all_data(self):
        self.write(f"results/image/{SESSION}/raw/result.json")
        (self.root / "reports/image" / SESSION).mkdir(parents=True)
        before = self.snapshot()
        result = self.run_tool("--dry-run")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"reports/image/{SESSION}/", result.stdout)
        self.assertEqual(before, self.snapshot())

    def test_cancel_and_missing_confirmation_preserve_all_data(self):
        self.write(f"results/image/{SESSION}/raw/result.json")
        before = self.snapshot()
        for answer, expected_code in (("khong\n", 0), ("", 1)):
            with self.subTest(answer=answer):
                result = self.run_tool(answer=answer)
                self.assertEqual(result.returncode, expected_code)
                self.assertEqual(before, self.snapshot())

    def test_keeps_protected_files_and_symlinks_without_following_them(self):
        outside = self.write("outside/keep.txt", "outside evidence")
        session = self.root / "results/image" / SESSION
        marker = self.write(f"results/image/{SESSION}/.gitkeep")
        self.write(f"results/image/{SESSION}/raw/result.json")
        link = session / "external"
        link.symlink_to(outside.parent, target_is_directory=True)
        file_link = session / "external-file"
        file_link.symlink_to(outside)
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(marker.is_file() and link.is_symlink() and file_link.is_symlink())
        self.assertEqual(outside.read_text(), "outside evidence")
        self.assertFalse((session / "raw").exists())
        self.assertIn("[SKIP]", result.stdout)

    def test_symlinked_output_root_aborts_before_deleting_any_files(self):
        result_file = self.write(f"results/image/{SESSION}/raw/result.json")
        outside = self.write("outside/keep.txt")
        (self.root / "reports").symlink_to(outside.parent, target_is_directory=True)
        result = self.run_tool()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertTrue(result_file.exists() and outside.exists())

    def test_missing_output_directories_are_not_created(self):
        before = self.snapshot()
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(before, self.snapshot())

    def test_rechecks_symlinked_ancestor_inside_project_before_deletion(self):
        outside = self.write("logs/keep.txt")
        family = self.root / "results/image"
        family.parent.mkdir()
        family.symlink_to(outside.parent, target_is_directory=True)
        original = clear_scan_results.PROJECT_ROOT
        clear_scan_results.PROJECT_ROOT = self.root
        try:
            with self.assertRaises(OSError):
                clear_scan_results.check_target(family / "keep.txt")
        finally:
            clear_scan_results.PROJECT_ROOT = original
        self.assertEqual(outside.read_text(), "evidence")


if __name__ == "__main__":
    unittest.main()
