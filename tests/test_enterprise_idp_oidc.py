#!/usr/bin/env python3
"""
Integration Tests for Enterprise Identity Provider Federation (Okta / Entra / OIDC)
Validates Epic 25:
  - Dev vs Prod Mode OTC isolation
  - RFC 8628 OIDC Device Authorization Flow
  - Dynamic OIDC configuration discovery
  - Cedar Policy Native Evaluation with Principal Claims
"""

import json
import base64
import os
import shutil
import subprocess
import tempfile
import time
import unittest
import urllib.request
import urllib.error
from http.server import HTTPServer, BaseHTTPRequestHandler

WORKSPACE_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CP_BIN = os.environ.get("BAP_CONTROLPLANE_TEST_BIN", os.path.join(WORKSPACE_ROOT, "dist", "windows-amd64", "bapcontrolplane.exe"))
BAPEDGE_BIN = os.environ.get("BAP_EDGE_TEST_BIN", os.path.join(WORKSPACE_ROOT, "dist", "windows-amd64", "bapedge.exe"))

ADMIN_TOKEN = "test-adm-oidc-integration-token-12345"
DEV_PORT = 18881
PROD_PORT = 18882


class TestEnterpriseIdPFederation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global DEV_PORT, PROD_PORT
        # Avoid fixed-port collisions with a developer's installed services.
        with HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler) as dev_port, HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler) as prod_port:
            DEV_PORT, PROD_PORT = dev_port.server_port, prod_port.server_port
        cls.temp_dir = tempfile.mkdtemp(prefix="bap_oidc_test_")
        cls.dev_proc = cls.prod_proc = None
        cls.addClassCleanup(cls._cleanup_fixture)
        for name in ("dev", "prod"):
            os.makedirs(os.path.join(cls.temp_dir, name), mode=0o700)

        # 1. Start Control Plane in DEV mode
        dev_cmd = [
            CP_BIN,
            f"-port={DEV_PORT}",
            f"-admin-token={ADMIN_TOKEN}",
            "-mode=dev",
            "-oidc-provider=entra",
            "-oidc-allowed-domains=corp.internal,enterprise.com",
            "-db=:memory:",
        ]
        dev_env = os.environ.copy()
        dev_env["BAP_ENVIRONMENT"] = "development"
        dev_env["BAP_MODE"] = "dev"
        dev_env["BAP_STATE_DIR"] = os.path.join(cls.temp_dir, "dev")
        dev_env["HOME"] = dev_env["USERPROFILE"] = os.path.join(cls.temp_dir, "dev")
        dev_env["BAP_SECRET_KEY"] = "oidc-fixture-stable-secret-32-characters"
        dev_env["BAP_POLICY_SIGNING_SEED"] = "11" * 32
        dev_env.pop("BAP_POLICY_SIGNING_SEED_PREVIOUS", None)
        client_dir = os.path.join(cls.temp_dir, "client")
        os.makedirs(client_dir, mode=0o700)
        cls.client_env = dev_env.copy()
        cls.client_env["BAP_STATE_DIR"] = cls.client_env["HOME"] = cls.client_env["USERPROFILE"] = client_dir
        cls.client_env["BAP_CREDENTIALS"] = os.path.join(client_dir, "unused-fixture.json")
        cls.client_env["BAP_ZSP_DIR"] = os.path.join(client_dir, "zsp")
        cls.client_env["BAP_ADMIN_TOKEN"] = ADMIN_TOKEN  # --verify-now needs it
        # Keep each control plane's output: when one fails to start, the reason must be in the report.
        cls.dev_log = os.path.join(cls.temp_dir, "dev_cp.log")
        cls.prod_log = os.path.join(cls.temp_dir, "prod_cp.log")
        cls._dev_log_fh = open(cls.dev_log, "wb")
        cls._prod_log_fh = open(cls.prod_log, "wb")
        cls.dev_proc = subprocess.Popen(dev_cmd, cwd=os.path.join(cls.temp_dir, "dev"), stdout=cls._dev_log_fh, stderr=subprocess.STDOUT, env=dev_env)

        # 2. Start Control Plane in PROD mode
        prod_cmd = [
            CP_BIN,
            f"-port={PROD_PORT}",
            f"-admin-token={ADMIN_TOKEN}",
            "-mode=prod",
            "-oidc-provider=okta",
            "-oidc-allowed-domains=corp.internal,enterprise.com",
            "-db=" + os.path.join(cls.temp_dir, "prod", "authority.db"),
            "--initialize-authority",
            "-policy=" + os.path.join(WORKSPACE_ROOT, "policy.cedar"),
            "--policy-max-age=1h",
        ]
        prod_env = os.environ.copy()
        prod_env["BAP_ENVIRONMENT"] = "production"
        prod_env["BAP_MODE"] = "prod"
        prod_env["BAP_STATE_DIR"] = os.path.join(cls.temp_dir, "prod")
        prod_env["HOME"] = prod_env["USERPROFILE"] = os.path.join(cls.temp_dir, "prod")
        prod_env["BAP_SECRET_KEY"] = "oidc-fixture-stable-secret-32-characters"
        prod_env["BAP_POLICY_SIGNING_SEED"] = "22" * 32
        prod_env["BAP_WORKLOAD_ISSUER_KEY"] = base64.b64encode(bytes.fromhex("33" * 32)).decode("ascii")
        prod_env.pop("BAP_POLICY_SIGNING_SEED_PREVIOUS", None)
        cls.prod_proc = subprocess.Popen(prod_cmd, cwd=os.path.join(cls.temp_dir, "prod"), stdout=cls._prod_log_fh, stderr=subprocess.STDOUT, env=prod_env)

        # Wait for both servers to be healthy
        cls._wait_for_health(f"http://127.0.0.1:{DEV_PORT}", cls.dev_proc, cls.dev_log)
        cls._wait_for_health(f"http://127.0.0.1:{PROD_PORT}", cls.prod_proc, cls.prod_log)

    @classmethod
    def _cleanup_fixture(cls):
        for proc in [cls.dev_proc, cls.prod_proc]:
            if proc is None:
                continue
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        for fh in (getattr(cls, "_dev_log_fh", None), getattr(cls, "_prod_log_fh", None)):
            try:
                if fh:
                    fh.close()
            except OSError:
                pass
        if os.path.exists(cls.temp_dir):
            shutil.rmtree(cls.temp_dir, ignore_errors=True)

    @classmethod
    def _wait_for_health(cls, base_url, proc=None, log_path=None):
        deadline = time.time() + 30  # a loaded machine (full suite, antivirus scan) can be slow to start
        while time.time() < deadline:
            if proc is not None and proc.poll() is not None:
                break  # the process already exited: no point waiting
            try:
                req = urllib.request.Request(f"{base_url}/health")
                with urllib.request.urlopen(req, timeout=1) as resp:
                    if resp.status == 200:
                        return
            except Exception:
                time.sleep(0.2)
        tail = ""
        if log_path and os.path.exists(log_path):
            try:
                with open(log_path, "rb") as fh:
                    tail = fh.read()[-1500:].decode("utf-8", errors="replace")
            except OSError:
                pass
        code = "" if proc is None else f" (exit code: {proc.poll()})"
        raise RuntimeError(f"Server at {base_url} failed to start{code}. Output:\n{tail}")

    def test_01_dev_mode_otc_request_needs_admin(self):
        """Dev mode: OTC generation needs the admin token."""
        url = f"http://127.0.0.1:{DEV_PORT}/api/v1/auth/otc/dev-request"
        data = json.dumps({"app_id": "test-dev-worker", "owner_email": "dev@internal.local"}).encode()
        anonymous = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        with self.assertRaises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(anonymous)
        self.assertEqual(refused.exception.code, 401)
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "X-BAP-Admin-Token": ADMIN_TOKEN})
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 201)
            body = json.loads(resp.read().decode())
            self.assertIn("one_time_code", body)
            self.assertEqual(body["mode"], "development")
            otc_code = body["one_time_code"]

        # Enroll with this code
        reg_url = f"http://127.0.0.1:{DEV_PORT}/api/v1/agents/register"
        reg_data = json.dumps({
            "one_time_code": otc_code,
            "binary_hash": "baphsh_mock_dev_hash_999",
            "hostname": "dev-laptop",
        }).encode()
        reg_req = urllib.request.Request(reg_url, data=reg_data, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(reg_req) as resp:
            self.assertEqual(resp.status, 200)

    def test_02_prod_mode_otc_lockdown(self):
        """Prod mode: self-service OTC is blocked (HTTP 403), even with the admin token."""
        url = f"http://127.0.0.1:{PROD_PORT}/api/v1/auth/otc/dev-request"
        data = json.dumps({"app_id": "unauthorized-worker"}).encode()
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", "X-BAP-Admin-Token": ADMIN_TOKEN})
        try:
            with urllib.request.urlopen(req):
                self.fail("Expected HTTP 403 Forbidden in prod mode")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 403)
            err_msg = json.loads(e.read().decode()).get("error", "")
            self.assertIn("production mode", err_msg)

    def test_03_prod_mode_offline_admin_preregister_still_works(self):
        """Prod mode: Offline admin pre-registration with X-BAP-Admin-Token succeeds."""
        url = f"http://127.0.0.1:{PROD_PORT}/api/v1/agents/pre-register"
        data = json.dumps({
            "app_id": "prod-offline-agent",
            "owner_email": "secops@corp.internal",
            "agent_name": "Prod Offline Agent",
            "env_profile": "production",
            "permitted_scopes": ["cli:exec"],
        }).encode()
        req = urllib.request.Request(url, data=data, headers={
            "Content-Type": "application/json",
            "X-BAP-Admin-Token": ADMIN_TOKEN,
        })
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 201)
            body = json.loads(resp.read().decode())
            self.assertIn("one_time_code", body)

    def test_04_oidc_config_discovery(self):
        """Validates dynamic OIDC configuration discovery endpoint."""
        url = f"http://127.0.0.1:{DEV_PORT}/api/v1/auth/oidc/config"
        with urllib.request.urlopen(url) as resp:
            self.assertEqual(resp.status, 200)
            cfg = json.loads(resp.read().decode())
            self.assertTrue(cfg.get("enabled"))
            self.assertEqual(cfg.get("provider"), "entra")
            self.assertIn("corp.internal", cfg.get("allowed_domains", []))

    def test_05_bapedge_login_device_flow(self):
        """Validates bapedge login executing RFC 8628 device flow with corporate identity."""
        creds_path = os.path.join(self.temp_dir, "creds_login_test.json")
        login_cmd = [
            BAPEDGE_BIN,
            "login",
            f"--server=http://127.0.0.1:{DEV_PORT}",
            "--provider=entra",
            "--email=alice@corp.internal",
            "--department=Finance",
            "--groups=finance-team,cloud-auditors",
            "--verify-now",
            "--no-daemon",
            f"--config={creds_path}",
        ]
        res = subprocess.run(login_cmd, cwd=self.temp_dir, env=self.client_env, timeout=30, capture_output=True, text=True, encoding="utf-8", errors="replace")
        self.assertEqual(res.returncode, 0, f"bapedge login failed: {res.stderr}\n{res.stdout}")
        self.assertIn("Corporate Identity Verified", res.stdout)
        self.assertIn("alice@corp.internal", res.stdout)
        self.assertIn("Finance", res.stdout)

        # Check saved credentials
        self.assertTrue(os.path.exists(creds_path))
        with open(creds_path, "r", encoding="utf-8") as f:
            creds = json.load(f)
        self.assertEqual(creds.get("auth_mode"), "oidc")
        self.assertEqual(creds.get("user_email"), "alice@corp.internal")
        self.assertEqual(creds.get("department"), "Finance")
        self.assertIn("finance-team", creds.get("groups", []))

    def test_06_device_portal_html_render(self):
        """Validates that the free community /device portal renders cleanly with user code."""
        url = f"http://127.0.0.1:{DEV_PORT}/device?user_code=ABCD-9999"
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("text/html", resp.headers.get("Content-Type", ""))
            body = resp.read().decode("utf-8")
            self.assertIn("ABCD-9999", body)
            self.assertIn("Sign in with Google", body)
            self.assertIn("Sign in with GitHub", body)

    def test_07_google_identity_login_flow(self):
        """Validates free community / beta login using Google Identity."""
        creds_path = os.path.join(self.temp_dir, "creds_google_login_test.json")
        login_cmd = [
            BAPEDGE_BIN,
            "login",
            f"--server=http://127.0.0.1:{DEV_PORT}",
            "--provider=google",
            "--email=tester@corp.internal",
            "--department=Beta Community",
            "--groups=beta-testers,community-developers",
            "--verify-now",
            "--no-daemon",
            f"--config={creds_path}",
        ]
        res = subprocess.run(login_cmd, cwd=self.temp_dir, env=self.client_env, timeout=30, capture_output=True, text=True, encoding="utf-8", errors="replace")
        self.assertEqual(res.returncode, 0, f"Google login failed: {res.stderr}\n{res.stdout}")
        self.assertIn("Identity Verified", res.stdout)
        self.assertIn("tester@corp.internal", res.stdout)

        with open(creds_path, "r", encoding="utf-8") as f:
            creds = json.load(f)
        self.assertEqual(creds.get("user_email"), "tester@corp.internal")
        self.assertEqual(creds.get("idp_provider"), "google")


if __name__ == "__main__":
    unittest.main()

