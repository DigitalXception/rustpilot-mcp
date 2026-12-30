"""Stage 0 secret scanner integration tests using disposable Git repos."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCANNER = Path(__file__).resolve().parents[1] / "scripts" / "secret_scan.py"
CLEAN_TEXT = "Stage 0 notes for " + "task-" + "1.\n"
SYNTHETIC_API_MARKER = "sk" + "-" + "stage-zero-synthetic"
SYNTHETIC_TUNNEL_MARKER = "tunnel" + "_" + "stage-zero-synthetic"
SYNTHETIC_LOGIN = "scan-fixture-42"


class SecretScanTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory(prefix="secret-scan-test-")
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name)
        # Forward only runtime paths, not credentials or Git overrides.
        runtime = (
            "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "HOME",
            "USERPROFILE", "APPDATA", "LOCALAPPDATA", "TEMP", "TMP", "TMPDIR",
        )
        self.env = {key: os.environ[key] for key in runtime if key in os.environ}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.git("init", "--initial-branch=main", "--template=")
        self.notes = self.root / "notes.txt"
        self.notes.write_text(CLEAN_TEXT, encoding="utf-8")
        self.git("add", "--", self.notes.name)

    def run_in_fixture(self, *args):
        return subprocess.run(
            args,
            cwd=self.root,
            env=self.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )

    def git(self, *args):
        result = self.run_in_fixture("git", *args)
        self.assertEqual(result.returncode, 0, result.stdout)

    def scan(self):
        return self.run_in_fixture(sys.executable, str(SCANNER))

    def assert_scan_fails(self, reason):
        result = self.scan()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(f"FAIL: {reason}", result.stdout)
        self.assertNotIn(SYNTHETIC_API_MARKER, result.stdout)
        self.assertNotIn(SYNTHETIC_TUNNEL_MARKER, result.stdout)
        self.assertNotIn(SYNTHETIC_LOGIN, result.stdout)

    def test_accepts_clean_text_with_task_id(self):
        result = self.scan()
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("PASS:", result.stdout)

    def test_rejects_staged_marker_after_working_copy_is_cleaned(self):
        self.notes.write_text(f"Example: {SYNTHETIC_API_MARKER}\n", encoding="utf-8")
        self.git("add", "--", self.notes.name)
        self.notes.write_text(CLEAN_TEXT, encoding="utf-8")

        self.assert_scan_fails("marker in index")

    def test_rejects_unstaged_marker_in_tracked_file(self):
        self.notes.write_text(f"Example: {SYNTHETIC_TUNNEL_MARKER}\n", encoding="utf-8")

        self.assert_scan_fails("marker in working tree")

    def test_rejects_literal_profile_paths_without_echoing_login(self):
        for root in (
            "C:\\Users\\", "d:/USERS/", r"E:\\Users\\", "F:\\Users/",
            r"G:\/Users\/", r"H:\\\\Users\\\\", "I:\\Documents and Settings\\",
            "/Users/", "/home/", "/mnt/c/Users/", "/c/Users/", "/cygdrive/c/Users/",
        ):
            with self.subTest(root=root):
                self.notes.write_text(f'profile="{root}{SYNTHETIC_LOGIN}"\n', encoding="utf-8")
                self.assert_scan_fails("marker in working tree")

    def test_rejects_staged_utf16_profile_across_chunk_boundary(self):
        # Start the path just before the scanner's 128 KiB read boundary.
        prefix = " " * (64 * 1024 - 4)
        self.notes.write_text(prefix + "C:\\Users\\" + SYNTHETIC_LOGIN + "\\notes", encoding="utf-16")
        self.git("add", "--", self.notes.name)
        self.notes.write_text(CLEAN_TEXT, encoding="utf-8")

        self.assert_scan_fails("marker in index")

    def test_accepts_symbolic_profiles_and_non_root_paths(self):
        self.notes.write_text(
            r"%USERPROFILE%\repo $HOME/repo ~/repo C:\Users\<user>\repo "
            r"C:\Users\%USERNAME%\repo C:\Users\$env:USERNAME\repo "
            "/home/${USER}/repo /Users/[redacted]/repo /Users/{name}/repo "
            "docs/Users/guide https://example.invalid/home/guide\n",
            encoding="utf-8",
        )
        self.git("add", "--", self.notes.name)

        result = self.scan()
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_rejects_hardlinked_tracked_working_copy(self):
        with tempfile.TemporaryDirectory(prefix="secret-scan-link-source-") as other:
            source = Path(other) / "source.txt"
            source.write_text(CLEAN_TEXT, encoding="utf-8")
            self.notes.unlink()
            os.link(source, self.notes)

            self.assert_scan_fails("unsafe or unreadable working-tree path")

    def test_rejects_utf16_marker_in_ordinary_file(self):
        self.notes.write_text(f"Example: {SYNTHETIC_API_MARKER}\n", encoding="utf-16")
        self.git("add", "--", self.notes.name)

        self.assert_scan_fails("marker in index")

    def test_rejects_force_staged_forbidden_filename(self):
        (self.root / ".gitignore").write_text(".env\n", encoding="utf-8")
        (self.root / ".env").write_text("DEMO_SETTING=plain-text\n", encoding="utf-8")
        self.git("check-ignore", "--", ".env")
        self.git("add", "--force", "--", ".env")

        self.assert_scan_fails("prohibited path")


if __name__ == "__main__":
    unittest.main()
