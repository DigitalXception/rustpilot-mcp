"""Offline integration of the publisher guards and pre-push advertisement gate."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
ORIGIN = "https://github.com/DigitalXception/rustpilot-mcp"
BLOCKED = ("GIT_", "GCM_", "PYTHON", "RP_PUBLISH_", "SSL_CERT_", "CURL_")


@unittest.skipUnless(sys.platform == "win32" and shutil.which("powershell.exe"), "Windows PowerShell required")
class SafePushTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = {k: v for k, v in os.environ.items() if not k.upper().startswith(BLOCKED)}
        self.git("init", "-b", "main")
        for key, value in (("user.name", "Fixture"), ("user.email", "fixture@example.invalid"),
                           ("commit.gpgsign", "false"), ("core.autocrlf", "false")):
            self.git("config", "--local", key, value)
        self.git("remote", "add", "origin", ORIGIN)
        scripts = self.root / "scripts"
        scripts.mkdir()
        for name in ("safe_push.ps1", "secret_scan.py", "pre-push"):
            shutil.copyfile(ROOT / "scripts" / name, scripts / name)
        self.hook = self.root / ".git/hooks/pre-push"
        shutil.copyfile(scripts / "pre-push", self.hook)
        venv = self.root / ".venv"
        (venv / "Scripts").mkdir(parents=True)
        for relative in ("Scripts/python.exe", "pyvenv.cfg"):
            shutil.copyfile(ROOT / ".venv" / relative, venv / relative)
        (self.root / ".gitignore").write_text("/.venv/\n/ignored.txt\n/git.exe\n", encoding="ascii")
        self.commit()
        self.base = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/remotes/origin/main", self.base)
        (self.root / "sample.txt").write_text("offline\n", encoding="ascii")
        self.commit()

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.root, env=self.env, check=True,
                              capture_output=True, text=True, timeout=15).stdout.strip()

    def commit(self):
        self.git("add", "--all")
        self.git("commit", "--no-verify", "-m", "offline fixture")
        self.head = self.git("rev-parse", "HEAD")

    def run_script(self, *extra, dry=True, bindings=True):
        args = ["powershell.exe", "-NoProfile", "-NonInteractive", "-File", "scripts/safe_push.ps1"]
        if dry:
            args.append("-DryRun")
        if bindings:
            args.extend(("-ExpectedHead", self.head, "-ExpectedBase", self.base))
        return subprocess.run([*args, *extra], cwd=self.root, env=self.env,
                              capture_output=True, text=True, timeout=15)

    def refused(self, message, *extra, **kwargs):
        result = self.run_script(*extra, **kwargs)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(message, result.stderr)

    def test_clean_main_ignores_ignored_files_and_allows_dot_git_normalization(self):
        (self.root / "ignored.txt").touch()
        self.git("remote", "set-url", "--push", "origin", ORIGIN + ".git")
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("no network used", result.stdout)

    def test_dirty_tree_including_untracked_and_staged(self):
        (self.root / "new.txt").touch()
        self.refused("dirty")
        self.git("add", "new.txt")
        self.refused("dirty")
        self.git("reset", "--hard")
        (self.root / ".gitignore").write_text("change\n", encoding="ascii")
        self.refused("dirty")

    def test_wrong_branch(self):
        self.git("checkout", "-b", "other")
        self.refused("Expected branch main")

    def test_missing_short_and_wrong_review_ids(self):
        self.refused("full lowercase", bindings=False)
        self.refused("full lowercase", "-ExpectedHead", self.head, bindings=False)
        self.refused("full lowercase", "-ExpectedHead", self.head[:7], "-ExpectedBase", self.base, bindings=False)
        self.refused("ExpectedHead does not match", "-ExpectedHead", "a" * 40, "-ExpectedBase", self.base, bindings=False)
        self.refused("reviewed ExpectedBase", "-ExpectedHead", self.head, "-ExpectedBase", "b" * 40, bindings=False)
        self.refused("nonempty outgoing range", "-ExpectedHead", self.head, "-ExpectedBase", self.head, bindings=False)

    def test_wrong_and_multiple_fetch_and_push_urls(self):
        for key, command in (("fetch", ()), ("push", ("--push",))):
            with self.subTest(key=key):
                self.git("remote", "set-url", *command, "origin", ORIGIN + "/")
                self.refused(f"pinned origin {key}")
                self.git("remote", "set-url", *command, "origin", ORIGIN)
                self.git("remote", "set-url", "--add", *command, "origin", ORIGIN + ".git")
                self.refused(f"pinned origin {key}")
                self.git("config", "--unset-all", "remote.origin." + ("url" if key == "fetch" else "pushurl"))
                self.git("config", "remote.origin.url", ORIGIN)

    def test_redirected_environment(self):
        self.env["GIT_INDEX_FILE"] = "unused"
        self.refused("overrides refused")

    def test_redirected_config_and_hooks(self):
        for key, value, message in (("core.hooksPath", "elsewhere", "hooksPath"),
                                    (f"url.{ORIGIN}.insteadOf", "https://example.invalid", "URL rewrites"),
                                    ("include.path", "nonexistent", "Unexpected local Git configuration")):
            with self.subTest(key=key):
                self.git("config", key, value)
                self.refused(message)
                self.git("config", "--unset-all", key)

    def test_hook_and_runtime_paths(self):
        self.hook.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
        self.refused("does not match the approved shim")
        shutil.copyfile(ROOT / "scripts/pre-push", self.hook)
        other = self.hook.with_name("reference-transaction")
        other.touch()
        self.refused("Unexpected entries")
        other.unlink()
        # Directory junction creation needs no elevation; it is confined to the fixture.
        hooks = self.hook.parent
        moved = hooks.with_name("moved-hooks")
        hooks.rename(moved)
        subprocess.run(["cmd.exe", "/c", "mklink", "/J", str(hooks), str(moved)], cwd=self.root,
                       check=True, capture_output=True, timeout=15)
        try:
            self.refused("unsafe runtime path")
        finally:
            hooks.rmdir()
        moved.rename(hooks)
        cfg = self.root / ".venv/pyvenv.cfg"
        original_cfg = cfg.read_bytes()
        cfg.write_text("home = C:/not-the-trusted-runtime\n", encoding="ascii")
        self.refused("approved installed Python")
        cfg.write_bytes(original_cfg)
        (self.root / ".venv/Scripts/python.exe").unlink()
        self.refused("unsafe runtime path")

    def test_scan_fails_closed(self):
        (self.root / "sample.txt").write_text("sk" + "-dummy-fixture\n", encoding="ascii")
        self.commit()
        self.refused("Secret scan failed")

    def test_no_extra_arguments(self):
        self.refused("force", "-force")

    def test_base_is_not_ancestor(self):
        self.git("checkout", "--orphan", "different")
        self.commit()
        self.base = self.head
        self.git("checkout", "main")
        self.head = self.git("rev-parse", "HEAD")
        self.git("update-ref", "refs/remotes/origin/main", self.base)
        self.refused("fast-forward refused")

    def test_hook_compares_push_advertisement_and_rejects_additional_refs(self):
        sh = Path(os.environ["ProgramFiles"]) / "Git/bin/sh.exe"
        env = {**self.env, "RP_PUBLISH_HEAD": self.head, "RP_PUBLISH_BASE": self.base}
        valid = f"{self.head} {self.head} refs/heads/main {self.base}\n"
        for advertisement, code in ((valid, 0), (valid.replace(self.base, self.head), 1), (valid * 2, 1), ("", 1)):
            with self.subTest(code=code, length=len(advertisement)):
                p = subprocess.run([str(sh), "scripts/pre-push", ORIGIN + ".git", ORIGIN + ".git"], cwd=self.root,
                                   env=env, input=advertisement.encode("ascii"), capture_output=True, timeout=15)
                self.assertEqual(p.returncode, code, p.stderr)

    def test_ignored_checkout_git_executable_cannot_shadow_either_scan(self):
        # where.exe only searches for files; renamed here it is an inert failing Git stand-in.
        shadow = self.root / "git.exe"
        shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32/where.exe", shadow)
        # If invoked for rev-parse, it cannot supply a successful Git response.
        p = subprocess.run([str(shadow), "--no-replace-objects", "rev-parse", "--show-toplevel"],
                           cwd=self.root, env=self.env, capture_output=True, timeout=10)
        self.assertNotEqual(p.returncode, 0)
        result = self.run_script()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("no network used", result.stdout)
        sh = Path(os.environ["ProgramFiles"]) / "Git/bin/sh.exe"
        env = {**self.env, "RP_PUBLISH_HEAD": self.head, "RP_PUBLISH_BASE": self.base}
        advertisement = f"{self.head} {self.head} refs/heads/main {self.base}\n".encode("ascii")
        p = subprocess.run([str(sh), ".git/hooks/pre-push", ORIGIN + ".git", ORIGIN + ".git"],
                           cwd=self.root, env=env, input=advertisement, capture_output=True, timeout=15)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_network_sequence_with_offline_double(self):
        path = self.root / "scripts/safe_push.ps1"
        original = path.read_text(encoding="utf-8")
        start = original.index("function Invoke-PrivateGit")
        stop = original.index("function Read-Git", start)
        double = r'''function Invoke-PrivateGit([string]$Arguments, [int]$TimeoutMs) {
    $script:call++
    $scenario = $env:OFFLINE_SCENARIO
    if ($script:call -eq 2) {
        if ($Arguments -cnotmatch (" push --porcelain " + [regex]::Escape($origin) + " ${ExpectedHead}:refs/heads/main$") -or
            $Arguments -match 'force|--no-verify' -or $TimeoutMs -ne 120000) { throw 'Wrong push contract.' }
        if ($scenario -eq 'push-fails') { return 'failed' }
    } else {
        if ($Arguments -cnotmatch (' fetch .* ' + [regex]::Escape($origin) + ' refs/heads/main:refs/remotes/origin/main$') -or
            $Arguments -notmatch 'credential.interactive=never' -or $TimeoutMs -ne 15000 -or
            $env:GIT_TERMINAL_PROMPT -ne '0' -or $env:GCM_INTERACTIVE -ne 'Never') { throw 'Wrong fetch contract.' }
        if ($script:call -eq 1 -and $scenario -eq 'timeout') { return 'timeout' }
        if ($script:call -eq 1 -and $scenario -eq 'moved-base') {
            $null = Read-Git update-ref refs/remotes/origin/main $ExpectedHead
        }
        if ($script:call -eq 3) {
            if ($scenario -eq 'post-fetch-fails') { return 'failed' }
            if ($scenario -eq 'success') { $null = Read-Git update-ref refs/remotes/origin/main $ExpectedHead }
        }
    }
    return 'ok'
}

'''
        path.write_text(original[:start] + double + original[stop:], encoding="utf-8")
        self.commit()
        for scenario, expected in (("timeout", "Pre-push origin fetch: timeout"),
                                   ("moved-base", "reviewed ExpectedBase"),
                                   ("push-fails", "Push: failed"),
                                   ("post-fetch-fails", "verification fetch: failed"),
                                   ("divergence", "divergence is not 0 0"),
                                   ("success", None)):
            with self.subTest(scenario=scenario):
                self.env["OFFLINE_SCENARIO"] = scenario
                self.git("update-ref", "refs/remotes/origin/main", self.base)
                if expected:
                    self.refused(expected, dry=False)
                else:
                    result = self.run_script(dry=False)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("ahead/behind 0 0", result.stdout)
