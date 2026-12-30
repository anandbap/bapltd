"""An installed `bap review` needs its helper scripts next to the wrapper it runs."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HELPERS = ("review_session_impl.ps1", "session_calls.ps1")


class TestReviewSessionInstall(unittest.TestCase):
    def test_every_script_that_copies_the_wrapper_copies_its_helpers(self):
        for script in ("scripts/install_bap_global.ps1", "scripts/install_client.ps1", "build_all_platforms.ps1", "build_binaries.bat"):
            with self.subTest(script=script):
                text = (ROOT / script).read_text(encoding="utf-8", errors="replace")
                self.assertIn("review_session.ps1", text)
                for helper in HELPERS:
                    self.assertIn(helper, text)

    def test_every_claude_hook_writer_starts_the_program_without_a_shell(self):
        # Without args, Claude Code runs the command in Git Bash, which removes the backslashes.
        writers = ("scripts/install_bap_global.ps1", "run_claude_cli_bap.ps1", "bap/run_claude_cli_bap.ps1",
                   "bap/launchers/run_claude_cli_bap.ps1")
        for script in writers:
            with self.subTest(script=script):
                lines = [line for line in (ROOT / script).read_text(encoding="utf-8", errors="replace").splitlines()
                         if re.search(r"""type\s*=\s*["']command["'];\s*command\s*=.*(interceptor|claudeHook)""", line, re.I)
                         and "--event" not in line]
                self.assertTrue(lines, "no Claude hook entry found")
                for line in lines:
                    self.assertIn("args = @()", line)

        for script in ("scripts/bap_install.py", "bap/bap_install.py"):
            with self.subTest(script=script):
                text = (ROOT / script).read_text(encoding="utf-8")
                entry = text[text.index("interceptor_hook = {"):]
                self.assertIn('"args": []', entry[:entry.index("}")])

    def test_edited_installer_scripts_parse(self):
        shell = shutil.which("pwsh") or shutil.which("powershell")
        if not shell:
            self.skipTest("PowerShell is unavailable")
        for script in ("scripts/install_bap_global.ps1", "build_all_platforms.ps1"):
            with self.subTest(script=script):
                check = ("$errors = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("
                         f"'{ROOT / script}', [ref]$null, [ref]$errors); $errors | ForEach-Object {{ $_.ToString() }}; exit $errors.Count")
                result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", check], text=True, capture_output=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_global_install_repairs_a_wrapper_left_without_helpers(self):
        shell = shutil.which("pwsh") or shutil.which("powershell")
        if not shell:
            self.skipTest("PowerShell is unavailable")
        installer = (ROOT / "scripts/install_bap_global.ps1").read_text(encoding="utf-8")
        start = installer.index("function Find-BapScript")
        section = installer[start:installer.index("# Optional debugging utilities")]
        temp_root = ROOT / ".codex-test-tmp"
        temp_root.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temp_root) as temp:
            home = Path(temp)
            install = home / ".bap"
            binaries = install / "bin"
            stale = install / "launchers"
            for folder in (binaries, stale):
                folder.mkdir(parents=True)
            shutil.copy(ROOT / "review_session.ps1", stale / "review_session.ps1")
            # Only the deployment section runs, against temporary folders: the whole installer would
            # change this machine's PATH and agent hooks.
            driver = home / "deploy.ps1"
            driver.write_text(
                "$ErrorActionPreference = 'Stop'\n"
                f"$repoRoot = '{ROOT}'\n$installDir = '{install}'\n$binDir = '{binaries}'\n" + section,
                encoding="utf-8-sig",
            )
            env = dict(os.environ, USERPROFILE=temp, HOME=temp, BAP_STATE_DIR=temp,
                       LOCALAPPDATA=str(home / "local"), APPDATA=str(home / "roaming"))
            run = lambda *args: subprocess.run([shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", *args],
                                               cwd=temp, env=env, text=True, capture_output=True, timeout=60)
            deployed = run(str(driver))
            self.assertEqual(deployed.returncode, 0, deployed.stdout + deployed.stderr)
            self.assertTrue((binaries / "launchers" / "bap_launcher_engine.ps1").is_file())
            self.assertTrue(list((binaries / "launchers").glob("run_*bap.ps1")))

            ledger = home / "audit.jsonl"
            ledger.write_text(json.dumps({"timestamp": "2026-11-13T12:00:00Z", "session_id": "sess-install", "full_command": "git status",
                                          "decision": "allow", "reporting_layer": "broker", "source": "test"}), encoding="utf-8")
            for folder in (binaries, stale):
                with self.subTest(folder=folder.name):
                    review = run(str(folder / "review_session.ps1"), "sess-install", "-Path", str(ledger), "-Json")
                    self.assertEqual(review.returncode, 0, review.stdout + review.stderr)
                    self.assertEqual(json.loads(review.stdout.lstrip("﻿"))["summary"]["allowed_count"], 1)


if __name__ == "__main__":
    unittest.main()
