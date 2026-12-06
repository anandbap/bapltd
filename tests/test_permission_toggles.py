"""End to end: the control plane owns permission toggles; `bapcontrolplane policy` and the admin API drive them.

Starts a real control plane, changes toggles through the admin API and the CLI, and checks the CLI
refuses to run for an agent. A workstation (`bapedge policy`) can only read. Signed delivery to workstations is covered by the policystore and
control plane unit tests (shared golden vector).
"""
import json
import os
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request

WORKSPACE_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CONTROL_PLANE_BIN = os.path.join(WORKSPACE_ROOT, "bapcontrolplane.exe")
BAPEDGE_BIN = os.path.join(WORKSPACE_ROOT, "bapedge.exe")
ADMIN = "toggle-test-admin-token-123456"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(method, url, body=None, token=ADMIN):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json"})
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw.decode(errors="replace")}


class TestPermissionToggles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="bap-toggles-")
        cls.port = free_port()
        cls.url = f"http://127.0.0.1:{cls.port}"
        cls.cp = subprocess.Popen(
            [CONTROL_PLANE_BIN, "-port", str(cls.port), "-mode", "dev", "-secret", "toggle-test-secret-key-32bytes!!",
             "-admin-token", ADMIN, "-allow-remote-admin", "-db", os.path.join(cls.tmp, "cp.db")],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=cls.tmp)
        for _ in range(60):
            try:
                if call("GET", cls.url + "/api/v1/health", token=None)[0] == 200:
                    return
            except Exception:
                pass
            time.sleep(0.2)
        cls.cp.terminate()
        raise RuntimeError("control plane did not start")

    @classmethod
    def tearDownClass(cls):
        cls.cp.terminate()
        try:
            cls.cp.wait(timeout=10)
        except Exception:
            cls.cp.kill()

    def cli(self, *args, env=None):
        """The administrator's command line, `bapcontrolplane policy`."""
        e = dict(os.environ, BAP_IN_BROKER="", BAP_ADMIN_TOKEN="")
        e.update(env or {})
        return subprocess.run([CONTROL_PLANE_BIN, "policy", *args, "--server", self.url, "--admin-token", ADMIN],
                              capture_output=True, text=True, env=e, cwd=self.tmp, timeout=60)

    def edge(self, *args, env=None):
        """The workstation's command line, `bapedge policy`: read only, no credential."""
        e = dict(os.environ, BAP_STATE_DIR=os.path.join(self.tmp, "state"), BAP_IN_BROKER="", BAP_ADMIN_TOKEN="")
        e.update(env or {})
        return subprocess.run([BAPEDGE_BIN, "policy", *args], capture_output=True, text=True, env=e, cwd=self.tmp, timeout=60)

    def tiers(self):
        status, data = call("GET", self.url + "/api/v1/admin/policy/settings")
        self.assertEqual(status, 200, data)
        return data["permission_tiers"], data

    def test_01_defaults_protect_push_and_free_everyday_git(self):
        tiers, data = self.tiers()
        self.assertEqual(tiers["git-push"], "approve")
        self.assertEqual(tiers["git-local"], "allow")
        ids = [t["id"] for t in data["permission_catalog"]]
        self.assertIn("git-push", ids)
        self.assertNotIn("credentials", ids, "credential rules must never be switchable")
        self.assertIn("push-only", [p["id"] for p in data["permission_presets"]])

    def test_02_changes_need_the_admin_token(self):
        status, _ = call("POST", self.url + "/api/v1/admin/policy/settings",
                         {"permission_tier": {"id": "git-push", "tier": "allow"}}, token="wrong")
        self.assertEqual(status, 401)
        self.assertEqual(self.tiers()[0]["git-push"], "approve")

    def test_03_cli_sets_presets_and_resets(self):
        r = self.cli("set", "git-push", "allow")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertEqual(self.tiers()[0]["git-push"], "allow")

        r = self.cli("preset", "push-only")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        tiers, _ = self.tiers()
        self.assertEqual((tiers["git-push"], tiers["interpreters"], tiers["git-local"]), ("approve", "allow", "allow"))

        v_before = self.tiers()[1]["version"]
        r = self.cli("reset")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        tiers, data = self.tiers()
        self.assertEqual(tiers["interpreters"], "approve")
        self.assertGreater(data["version"], v_before, "every change must advance the signed policy version")

    def test_04_bad_input_is_refused_and_changes_nothing(self):
        before = self.tiers()[0]
        for args in (("set", "no-such-toggle", "allow"), ("set", "git-push", "maybe"), ("preset", "yolo")):
            r = self.cli(*args)
            self.assertNotEqual(r.returncode, 0, args)
        self.assertEqual(self.tiers()[0], before)

    def test_05_show_lists_the_switches(self):
        r = self.cli("show")
        self.assertEqual(r.returncode, 0, r.stderr)
        for word in ("git-push", "interpreters", "push-only"):
            self.assertIn(word, r.stdout)

    def test_06_an_agent_session_cannot_change_policy(self):
        before = self.tiers()[0]
        r = self.cli("set", "git-push", "allow", env={"BAP_IN_BROKER": "1"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("human-operator", r.stderr)
        self.assertEqual(self.tiers()[0], before)

    def test_09_a_workstation_can_only_read_and_needs_no_token(self):
        before = self.tiers()[0]
        r = self.edge("show")
        self.assertEqual(r.returncode, 0, r.stderr)
        for word in ("git-push", "interpreters", "IN FORCE"):
            self.assertIn(word, r.stdout)
        for args in (("set", "git-push", "allow"), ("preset", "push-only"), ("reset",), ("suggest",)):
            r = self.edge(*args)
            self.assertNotEqual(r.returncode, 0, args)
            self.assertIn("owned by the control plane", r.stderr)
        self.assertEqual(self.tiers()[0], before)

    def test_08_suggestions_are_admin_only_and_read_only(self):
        status, _ = call("GET", self.url + "/api/v1/admin/policy/suggestions", token="wrong")
        self.assertEqual(status, 401)
        status, data = call("GET", self.url + "/api/v1/admin/policy/suggestions?days=0")
        self.assertEqual(status, 400)
        before = self.tiers()[0]
        status, data = call("GET", self.url + "/api/v1/admin/policy/suggestions?days=7")
        self.assertEqual(status, 200, data)
        self.assertIn("suggestions", data)
        self.assertEqual(len(data["usage"]), len(self.tiers()[1]["permission_catalog"]))
        self.assertEqual(self.tiers()[0], before, "reading suggestions must never change policy")
        r = self.cli("suggest", "--days", "7")
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertIn("Suggestions only", r.stdout)

    def test_07_policy_test_explains_a_command(self):
        r = self.edge("test", "git checkout main && git push origin main")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ALLOW", r.stdout)
        self.assertIn("approve-git-push", r.stdout)


if __name__ == "__main__":
    unittest.main()
