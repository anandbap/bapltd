"""End to end: a plain script calls an API and holds no key and no token.

A real control plane, identity service, gateway and enrolled machine. The script only calls
BAP_GATEWAY_LOCAL. The identity service signs each request with the script's identity, and the
gateway asks the control plane about it.

Uses the binaries in dist/windows-amd64, or BAP_TEST_BIN_DIR when set (conftest.py).
"""
import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WORKSPACE_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BIN_DIR = os.path.join(WORKSPACE_ROOT, os.environ.get("BAP_TEST_BIN_DIR") or os.path.join("dist", "windows-amd64"))
CONTROL_PLANE_BIN = os.path.join(BIN_DIR, "bapcontrolplane.exe")
GATEWAY_BIN = os.path.join(BIN_DIR, "bapgateway.exe")
EDGE_BIN = os.path.join(BIN_DIR, "bapedge.exe")

ADMIN_TOKEN = "gateway-pull-admin-token-0123456789"
GATEWAY_TOKEN = "gateway-pull-gateway-token-0123456789"
SECRET = "gateway-pull-signing-secret-0123456789"
AUDIENCE = "urn:bap:test-gateway-pull"
ROLE = "orders-script"

# The program under test. It reads a path on each line and prints what came back.
SCRIPT = """
import json, os, sys, urllib.error, urllib.request

base = os.environ["BAP_GATEWAY_LOCAL"]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
for line in sys.stdin:
    try:
        with opener.open(base + line.strip(), timeout=20) as reply:
            status, body = reply.status, reply.read()
    except urllib.error.HTTPError as err:
        status, body = err.code, err.read()
    print(json.dumps({"status": status, "body": body.decode(errors="replace")}), flush=True)
"""

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(url, method="GET", body=None, headers=None):
    """Returns (status, parsed JSON or raw text)."""
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with OPENER.open(req, timeout=10) as reply:
            status, raw = reply.status, reply.read()
    except urllib.error.HTTPError as err:
        status, raw = err.code, err.read()
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, raw.decode(errors="replace")


class Backend(BaseHTTPRequestHandler):
    """The protected API. It records what reached it."""
    seen = []

    def do_GET(self):
        Backend.seen.append(self.path)
        raw = b'{"order": "ok"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


class TestAPlainScriptThroughTheGateway(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="bap_gw_pull_")
        cls.procs = []
        cls.gateway_proc = None
        cls.addClassCleanup(cls.cleanup)

        cls.backend = ThreadingHTTPServer(("127.0.0.1", 0), Backend)
        threading.Thread(target=cls.backend.serve_forever, daemon=True).start()

        cp_port, cls.gw_port = free_port(), free_port()
        cls.cp, cls.gw = f"http://127.0.0.1:{cp_port}", f"http://127.0.0.1:{cls.gw_port}"
        cls.env = {**os.environ, "BAP_SECRET_KEY": SECRET, "BAP_ADMIN_TOKEN": ADMIN_TOKEN,
                   "BAP_GATEWAY_TOKEN": GATEWAY_TOKEN, "BAP_STATE_DIR": os.path.join(cls.tmp, "state"),
                   "BAP_ISSUER_URL": cls.cp, "BAP_GRANT_AUDIENCE": AUDIENCE, "BAP_CONTROL_PLANE_URL": cls.cp,
                   "ORDERS_TOKEN": "backend-credential"}
        cls.start([CONTROL_PLANE_BIN, "-port", str(cp_port), "-mode", "dev", "-secret", SECRET,
                   "-admin-token", ADMIN_TOKEN, "-db", os.path.join(cls.tmp, "cp.db")], cls.cp + "/health")

        cls.apis = os.path.join(cls.tmp, "apis.json")
        with open(cls.apis, "w", encoding="utf-8") as f:
            json.dump({"apis": [{"name": "orders", "url": f"http://127.0.0.1:{cls.backend.server_port}",
                                 "token_env": "ORDERS_TOKEN", "actions": {"HTTP:GET": ["GET /orders/*"]}}]}, f)
        cls.start_gateway()

        # Enroll this machine, as a developer does with a one-time code.
        status, pre = cls.admin("/api/v1/agents/pre-register", {
            "app_id": "gateway-pull", "owner_email": "alice@corp.test", "agent_name": "GatewayPull",
            "env_profile": "test", "permitted_scopes": ["*"]})
        assert status == 201, pre
        credentials = os.path.join(cls.tmp, "credentials.json")
        done = subprocess.run([EDGE_BIN, "register", "--server", cls.cp, "--config", credentials,
                               "--code", pre.get("one_time_code") or pre.get("code")],
                              env=cls.env, cwd=cls.tmp, capture_output=True, text=True, timeout=60)
        assert done.returncode == 0, done.stdout + done.stderr

        addr_file = os.path.join(cls.tmp, "identity.addr")
        cls.start([EDGE_BIN, "identity", "serve", "--controlplane", cls.cp, "--credentials", credentials,
                   "--addr-file", addr_file, "--gateway", cls.gw, "--audience", AUDIENCE], None)
        deadline = time.time() + 20
        while not os.path.exists(addr_file):
            assert time.time() < deadline and cls.procs[-1].poll() is None, "the identity service did not start"
            time.sleep(0.1)
        with open(addr_file, encoding="utf-8") as f:
            cls.addr = f.read().strip()

        cls.script = os.path.join(cls.tmp, "orders.py")
        with open(cls.script, "w", encoding="utf-8") as f:
            f.write(SCRIPT)
        cls.approve_script()
        status, out = cls.admin("/api/v1/admin/policy/settings", {"grant_rules": {"enforce": True, "rules": [
            {"agent_type": ROLE, "action": "HTTP:GET", "resource": "/orders/7", "months": 1}]}})
        assert status == 200, out

    @classmethod
    def start(cls, argv, health):
        log = open(os.path.join(cls.tmp, f"proc{len(cls.procs)}.log"), "wb")
        proc = subprocess.Popen(argv, env=cls.env, cwd=cls.tmp, stdout=log, stderr=subprocess.STDOUT)
        log.close()
        cls.procs.append(proc)
        if health:
            for _ in range(150):
                assert proc.poll() is None, f"{argv[0]} exited with {proc.returncode}"
                try:
                    if call(health)[0] == 200:
                        return proc
                except OSError:
                    pass
                time.sleep(0.1)
            raise RuntimeError(f"{health} did not become healthy")
        return proc

    @classmethod
    def start_gateway(cls, *more):
        if cls.gateway_proc:
            cls.stop(cls.gateway_proc)
        cls.gateway_proc = cls.start(
            [GATEWAY_BIN, "start", "-port", str(cls.gw_port), "-host", "127.0.0.1", "-controlplane", cls.cp,
             "-audience", AUDIENCE, "-public-url", cls.gw, "-apis", cls.apis, *more], cls.gw + "/health")

    @staticmethod
    def stop(proc):
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

    @classmethod
    def cleanup(cls):
        for proc in reversed(cls.procs):
            if proc.poll() is None:
                cls.stop(proc)
        if getattr(cls, "backend", None):
            cls.backend.shutdown()
            cls.backend.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def admin(cls, path, body=None):
        return call(cls.cp + path, "POST" if body is not None else "GET", body, {"X-BAP-Admin-Token": ADMIN_TOKEN})

    @classmethod
    def run_argv(cls):
        return [EDGE_BIN, "identity", "run", "--addr", cls.addr, "--definition", ROLE, "--", sys.executable, cls.script]

    @classmethod
    def approve_script(cls):
        """The first run asks for approval and does not run. The administrator approves it."""
        first = subprocess.run(cls.run_argv(), env=cls.env, cwd=cls.tmp, input="", capture_output=True,
                               text=True, timeout=60)
        status, out = cls.admin("/api/v1/admin/agent-approvals")
        assert status == 200, out
        waiting = [a for a in out["approvals"] if a["status"] == "pending"]
        assert waiting, "no approval was asked for: " + first.stdout + first.stderr
        for asked in waiting:
            status, out = cls.admin("/api/v1/admin/agent-approvals",
                                    {"id": asked["id"], "decision": "approve", "months": 1, "create_role": True})
            assert status == 200, out

    # -- helpers -------------------------------------------------------------------------------

    def run_script(self):
        """Starts the script as an agent. Returns ask(path) -> reply, or None when it was stopped."""
        errors = open(os.path.join(self.tmp, "script.log"), "ab")
        proc = subprocess.Popen(self.run_argv(), env=self.env, cwd=self.tmp, stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=errors, text=True)
        errors.close()
        lines = queue.Queue()

        def read():
            for line in proc.stdout:
                lines.put(line)
            lines.put("")

        threading.Thread(target=read, daemon=True).start()

        def finish():
            try:
                proc.stdin.close()
                proc.wait(timeout=10)
            except (OSError, subprocess.TimeoutExpired):
                proc.kill()

        self.addCleanup(finish)

        def ask(path):
            try:
                proc.stdin.write(path + "\n")
                proc.stdin.flush()
            except OSError:
                return None
            line = lines.get(timeout=40)
            return json.loads(line) if line else None

        return ask

    # -- tests, in the order they happen -------------------------------------------------------

    def test_1_allowed_by_a_rule_then_refused_without_one_then_after_revoke(self):
        ask = self.run_script()
        reply = ask("/orders/7")
        self.assertIsNotNone(reply, "the script did not run: see script.log")
        self.assertEqual(reply["status"], 200, reply)
        self.assertEqual(Backend.seen, ["/orders/7"])

        reply = ask("/orders/8")
        self.assertEqual(reply["status"], 403, reply)
        self.assertEqual(Backend.seen, ["/orders/7"])

        status, out = self.admin("/api/v1/instances")
        self.assertEqual(status, 200, out)
        running = [i for i in out["instances"] if i["definition"] == ROLE and i["status"] == "active"]
        self.assertTrue(running, out)
        for instance in running:
            status, out = self.admin("/api/v1/instances/revoke", {"instance_id": instance["instance_id"]})
            self.assertEqual(status, 200, out)

        # The service may stop a revoked program before it can ask. Either way nothing gets through.
        reply = ask("/orders/7")
        if reply is not None:
            self.assertIn(reply["status"], (403, 502), reply)
        self.assertEqual(Backend.seen, ["/orders/7"])

    def test_2_a_local_script_is_refused_where_only_enterprise_identities_are_accepted(self):
        before = list(Backend.seen)
        self.start_gateway("-identity", "enterprise")
        self.addCleanup(self.start_gateway)
        reply = self.run_script()("/orders/7")
        self.assertIsNotNone(reply, "the script did not run: see script.log")
        self.assertEqual(reply["status"], 403, reply)
        self.assertIn("enterprise", reply["body"])
        self.assertEqual(Backend.seen, before)

    def test_3_a_direct_call_with_no_identity_is_refused(self):
        before = list(Backend.seen)
        status, body = call(self.gw + "/orders/7")
        self.assertEqual(status, 401, body)
        self.assertEqual(Backend.seen, before)


if __name__ == "__main__":
    unittest.main()
