"""The installer chooses the enforcement mode of the config it writes.

A portable (sandbox) install keeps everything in its own directory, so it is the only install that may
be set to audit: that is how audit mode is tested without touching the global install. A global install
is always enforce.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, REPO_ROOT)

from scripts import bap_install  # noqa: E402


def read_mode(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)["enforcement_mode"]


class TestInstallerMode(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bap_install_mode_")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.target = os.path.join(self.tmp, "sandbox")
        self.workspace = os.path.join(self.tmp, "ws")
        os.makedirs(self.target)
        os.makedirs(self.workspace)
        old = os.environ.get("BAP_STATE_DIR")
        os.environ["BAP_STATE_DIR"] = os.path.join(self.target, ".bapstate")

        def restore():
            if old is None:
                os.environ.pop("BAP_STATE_DIR", None)
            else:
                os.environ["BAP_STATE_DIR"] = old
        self.addCleanup(restore)

    def configure(self, **kwargs):
        bap_install.configure_bap_config(self.target, self.workspace, "http://localhost:8080", is_offline=True,
                                         portable=True, **kwargs)

    def test_default_is_enforce(self):
        self.configure()
        self.assertEqual(read_mode(os.path.join(self.target, "bap-config.json")), "enforce")

    def test_portable_install_can_be_audit_in_its_own_directory_only(self):
        self.configure(mode="audit", write_workspace=True)
        self.assertEqual(read_mode(os.path.join(self.target, "bap-config.json")), "audit")
        self.assertEqual(read_mode(os.path.join(self.target, ".bapstate", "bap-config.json")), "audit")
        # A repository file must never carry audit: it would relax every checkout that finds it.
        self.assertFalse(os.path.exists(os.path.join(self.workspace, "bap-config.json")))
        self.assertFalse(os.path.exists(os.path.join(self.workspace, ".bap", "bap-config.json")))

    def test_cli_refuses_audit_outside_a_portable_install(self):
        proc = subprocess.run(
            [sys.executable, os.path.join(REPO_ROOT, "scripts", "bap_install.py"), "--mode", "audit",
             "--dir", os.path.join(self.tmp, "global"), "--non-interactive"],
            capture_output=True, text=True, timeout=60)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("--portable", proc.stdout + proc.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "global")))


class TestInstallerRebuild(unittest.TestCase):
    def test_every_rebuild_target_is_a_main_package(self):
        targets = bap_install.rebuild_targets("windows-amd64", ".exe")
        self.assertTrue(targets)
        for mod_dir, pkg, _out, _mirrors in targets:
            mod_path = os.path.join(REPO_ROOT, mod_dir)
            if not os.path.isfile(os.path.join(mod_path, "go.mod")):
                continue
            pkg_dir = os.path.normpath(os.path.join(mod_path, pkg))
            mains = [name for name in os.listdir(pkg_dir) if name.endswith(".go") and not name.endswith("_test.go")
                     and "package main" in open(os.path.join(pkg_dir, name), encoding="utf-8").read()]
            self.assertTrue(mains, f"go build {pkg} in {mod_dir} has no main package ('no Go files' / not a command)")

    def test_release_manifest_is_not_checked_against_a_local_rebuild(self):
        def boom(_require):
            raise AssertionError("inspect_release_sources must not run for a locally rebuilt binary")
        with unittest.mock.patch.object(bap_install, "inspect_release_sources", boom):
            manifest, report = bap_install.inspect_release_after_rebuild(["bap-edge"], False)
        self.assertIsNone(manifest)
        self.assertEqual(report["status"], "rebuilt_locally")
        self.assertFalse(report["source_qualified"])

    def test_source_checkout_build_that_differs_from_the_manifest_is_reported_not_fatal(self):
        def mismatch(_require):
            raise ValueError("release component mismatch: edge")
        with unittest.mock.patch.object(bap_install, "inspect_release_sources", mismatch):
            manifest, report = bap_install.inspect_release_after_rebuild([], False)
            self.assertIsNone(manifest)
            self.assertEqual(report["status"], "source_build_unverified")
            self.assertFalse(report["source_qualified"])
            # A verified bundle is still all-or-nothing, and so is any other manifest problem.
            with self.assertRaises(ValueError):
                bap_install.inspect_release_after_rebuild([], True)

    def test_other_manifest_errors_are_still_fatal(self):
        def broken(_require):
            raise ValueError("release manifest digest mismatch")
        with unittest.mock.patch.object(bap_install, "inspect_release_sources", broken):
            with self.assertRaises(ValueError):
                bap_install.inspect_release_after_rebuild([], False)

    def test_release_manifest_is_checked_when_nothing_was_rebuilt(self):
        with unittest.mock.patch.object(bap_install, "inspect_release_sources", lambda require: ("m", {"status": "ok"})) as _:
            self.assertEqual(bap_install.inspect_release_after_rebuild([], True), ("m", {"status": "ok"}))


if __name__ == "__main__":
    unittest.main()
