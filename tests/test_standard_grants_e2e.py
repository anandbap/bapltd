"""End to end: grants are standard OAuth access tokens (ADR-012).

A real control plane and gateway. The test is a generic client and a generic verifier: it learns
everything from RFC 8414 metadata and the RFC 7517 key set, obtains a grant by RFC 8693 token
exchange with RFC 9396 authorization_details and an RFC 9449 DPoP proof, and verifies it with
nothing BAP-specific. Then it shows what the gateway refuses: another audience, a bearer
presentation, a missing or replayed proof, a proof by another key, and a revoked grant (which the
RFC Token Status List also shows).

Uses the binaries in dist/windows-amd64, or BAP_TEST_BIN_DIR when set (conftest.py).
"""
import base64
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import zlib

import _instance
from _instance import acquire, register
from _presenter import (dpop_proof, host_proof_headers,jwk_thumbprint, new_presenter_key, parse_jws, presenter_headers,
                        public_jwk, token_claims, verify_jws)

WORKSPACE_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
# Override to test a fresh build without overwriting dist/.
BIN_DIR = os.path.join(WORKSPACE_ROOT, os.environ.get("BAP_TEST_BIN_DIR") or os.path.join("dist", "windows-amd64"))
CONTROL_PLANE_BIN = os.path.join(BIN_DIR, "bapcontrolplane.exe")
GATEWAY_BIN = os.path.join(BIN_DIR, "bapgateway.exe")

ADMIN_TOKEN = "standard-grants-admin-token-0123456789"
GATEWAY_TOKEN = "standard-grants-gateway-token-0123456789"
SECRET = "standard-grants-signing-secret-0123456789"
TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
RECORDS = "/api/v1/financial-records"
AUDIENCE = "urn:bap:test-standard-grants"  # a gateway refuses the shared default name


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(url, method="GET", body=None, headers=None, form=None):
    """Returns (status, parsed JSON or raw text)."""
    hdrs = dict(headers or {})
    data = body
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    elif isinstance(body, dict):
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    hdrs = host_proof_headers(method, url, hdrs, (form or {}).get("subject_token"))
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as err:
        status, raw = err.code, err.read()
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, raw.decode(errors="replace")


def wait_healthy(url, proc):
    for _ in range(100):
        if proc.poll() is not None:
            raise RuntimeError(f"{url} exited with {proc.returncode}")
        try:
            if call(url)[0] == 200:
                return
        except OSError:
            pass
        time.sleep(0.1)
    raise RuntimeError(f"{url} did not become healthy")


class TestStandardGrantsEndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _instance.ADMIN_TOKEN = ADMIN_TOKEN  # this server's admin approves the agents
        cls.keys = {}
        cls.tmp = tempfile.mkdtemp(prefix="bap_std_grants_")
        cp_port, gw_port = free_port(), free_port()
        cls.cp, cls.gw = f"http://127.0.0.1:{cp_port}", f"http://127.0.0.1:{gw_port}"
        env = {**os.environ, "BAP_SECRET_KEY": SECRET, "BAP_ADMIN_TOKEN": ADMIN_TOKEN,
               "BAP_GATEWAY_TOKEN": GATEWAY_TOKEN, "BAP_STATE_DIR": os.path.join(cls.tmp, "state"),
               "BAP_ISSUER_URL": cls.cp, "BAP_GRANT_AUDIENCE": AUDIENCE}
        cls.procs = []
        cls.procs.append(subprocess.Popen(
            [CONTROL_PLANE_BIN, "-port", str(cp_port), "-mode", "dev", "-secret", SECRET,
             "-admin-token", ADMIN_TOKEN, "-db", os.path.join(cls.tmp, "cp.db")],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=WORKSPACE_ROOT))
        wait_healthy(cls.cp + "/health", cls.procs[0])
        # Central mode: the gateway verifies the grant locally (JWKS, iss, aud, DPoP) and spends
        # each use through RFC 7662 introspection.
        cls.procs.append(subprocess.Popen(
            [GATEWAY_BIN, "-port", str(gw_port), "-controlplane", cls.cp, "-consume=true",
             "-demo", "-host", "127.0.0.1", "-audience", AUDIENCE, "-public-url", cls.gw],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=WORKSPACE_ROOT))
        wait_healthy(cls.gw + "/health", cls.procs[1])

        # Enroll an agent whose proof key the test holds (a generic client).
        cls.key, public_key = new_presenter_key()
        admin = {"X-BAP-Admin-Token": ADMIN_TOKEN}
        status, pre = call(cls.cp + "/api/v1/agents/pre-register", "POST", {
            "app_id": "std-grants", "owner_email": "alice@corp.test", "agent_name": "StdGrants", "env_profile": "test",
            "permitted_scopes": ["api:read", "financial.records.read", RECORDS]}, admin)
        assert status == 201, pre
        cls.agent_id = pre["agent_id"]
        status, reg = call(cls.cp + "/api/v1/agents/register-edge", "POST", {
            "one_time_code": pre.get("one_time_code") or pre.get("code"), "instance_id": "std-grants-ws",
            "hostname": "std-grants", "binary_hash": "0" * 64, "public_key": public_key})
        assert status == 200, reg
        cls.credential = reg["session_token"]
        cls.spiffe_id = reg["spiffe_id"]

    @classmethod
    def tearDownClass(cls):
        for proc in reversed(cls.procs):
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # -- helpers -------------------------------------------------------------------------------

    def metadata(self):
        status, meta = call(self.cp + "/.well-known/oauth-authorization-server")
        self.assertEqual(status, 200, meta)
        return meta

    def exchange(self, resource=AUDIENCE,max_uses=1, key=None):
        """RFC 8693 token exchange for one operation, with a DPoP proof (RFC 9449)."""
        meta = self.metadata()
        details = [{"type": "urn:bap:operation:v1", "actions": ["financial.records.read"],
                    "identifier": RECORDS, "limits": {"max_uses": max_uses}}]
        status, out = call(self.cp + "/oauth2/token", "POST", headers={
            "DPoP": dpop_proof(key or self.key, "POST", meta["token_endpoint"])}, form={
            "grant_type": TOKEN_EXCHANGE, "subject_token": self.credential,
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt", "resource": resource,
            "authorization_details": json.dumps(details), "session_id": "sess-std-grants"})
        return status, out

    def grant(self, resource=AUDIENCE,max_uses=1):
        """A grant issued to a freshly registered agent instance (the only way grants are issued)."""
        status, out, key = acquire(
            self.cp, self.credential, action="financial.records.read", resource=RECORDS,
            session_id="sess-std-grants", constraints={"max_uses": max_uses}, extra={"audience": resource})
        self.assertEqual(status, 200, out)
        self.keys[out["token"]] = key
        return out["token"]

    def key_for(self, token):
        return self.keys[token]

    def get_records(self, headers):
        return call(self.gw + RECORDS, headers=headers)

    # -- tests ---------------------------------------------------------------------------------

    def test_01_generic_verifier_accepts_the_grant_from_metadata_and_jwks_alone(self):
        token = self.grant()
        meta = self.metadata()
        self.assertEqual(meta["issuer"], self.cp)
        self.assertIn(TOKEN_EXCHANGE, meta["grant_types_supported"])
        status, jwks = call(meta["jwks_uri"])
        self.assertEqual(status, 200)

        header, claims = verify_jws(token, jwks)
        self.assertEqual(header["typ"], "at+jwt")                       # RFC 9068
        self.assertEqual(claims["iss"], meta["issuer"])
        self.assertEqual(claims["aud"], AUDIENCE)           # RFC 8707
        self.assertGreater(claims["exp"], time.time())
        self.assertEqual(claims["cnf"]["jkt"], jwk_thumbprint(public_jwk(self.key_for(token))))  # RFC 9449
        self.assertEqual(claims["sub"], "alice@corp.test")              # the user the agent acts for
        context = claims["urn:bap:claims"]                              # RFC 8693 actor: the instance
        self.assertEqual(claims["act"]["sub"], context["instance"])
        self.assertNotEqual(claims["act"]["sub"], self.spiffe_id)
        self.assertEqual(context["host"], self.spiffe_id)               # on this workstation
        detail = claims["authorization_details"][0]                    # RFC 9396
        self.assertEqual((detail["type"], detail["actions"], detail["identifier"]),
                         ("urn:bap:operation:v1", ["financial.records.read"], RECORDS))
        self.assertIn("status_list", claims["status"])                  # Token Status List
        for legacy in ("action", "resource", "scopes", "presenter_key", "session_id", "app_id"):
            self.assertNotIn(legacy, claims, "BAP context belongs under urn:bap:claims")

        status, prm = call(self.gw + "/.well-known/oauth-protected-resource")  # RFC 9728
        self.assertEqual(status, 200)
        self.assertEqual(prm["authorization_servers"], [meta["issuer"]])
        self.assertTrue(prm["dpop_bound_access_tokens_required"])

    def test_02_gateway_accepts_a_dpop_presented_grant_once(self):
        token = self.grant()
        key = self.key_for(token)
        status, body = self.get_records(presenter_headers(token, key, "GET", self.gw + RECORDS))
        self.assertEqual(status, 200, body)
        self.assertEqual(body.get("pep_decision"), "ALLOW")
        status, body = self.get_records(presenter_headers(token, key, "GET", self.gw + RECORDS))
        self.assertIn(status, (401, 403), "a single-use grant was used twice")

    def test_03_token_endpoint_requires_a_registered_instance_key(self):
        other, _ = new_presenter_key()
        status, out = self.exchange(key=other)
        self.assertEqual(status, 400, out)
        self.assertEqual(out.get("error"), "invalid_dpop_proof")

    def test_03b_a_registered_instance_exchanges_for_a_grant_the_gateway_accepts(self):
        status, inst, key = register(self.cp, self.credential)
        self.assertEqual(status, 200, inst)
        status, out = self.exchange(key=key)
        self.assertEqual(status, 200, out)
        self.assertEqual(out["token_type"], "DPoP")
        token = out["access_token"]
        self.assertEqual(token_claims(token)["cnf"]["jkt"], jwk_thumbprint(public_jwk(key)))
        status, body = self.get_records(presenter_headers(token, key, "GET", self.gw + RECORDS))
        self.assertEqual(status, 200, body)

    def test_04_grant_for_another_audience_is_refused(self):
        token = self.grant(resource="https://other-gateway.test")
        self.assertEqual(token_claims(token)["aud"], "https://other-gateway.test")
        status, body = self.get_records(presenter_headers(token, self.key_for(token), "GET", self.gw + RECORDS))
        self.assertIn(status, (401, 403))
        self.assertIn("audience", json.dumps(body))

    def test_05_bearer_and_missing_proof_are_refused(self):
        token = self.grant()
        for headers in ({"Authorization": "Bearer " + token}, {"Authorization": "DPoP " + token}):
            status, body = self.get_records(headers)
            self.assertIn(status, (401, 403), body)
            self.assertIn("dpop", json.dumps(body).lower())

    def test_06_replayed_proof_is_refused(self):
        token = self.grant(max_uses=3)
        key = self.key_for(token)
        headers = presenter_headers(token, key, "GET", self.gw + RECORDS)
        status, body = self.get_records(headers)
        self.assertEqual(status, 200, body)
        status, body = self.get_records(headers)  # the same DPoP jti again
        self.assertIn(status, (401, 403))
        self.assertIn("replay", json.dumps(body).lower())
        # A fresh proof for the same grant still works: only the proof was spent.
        status, body = self.get_records(presenter_headers(token, key, "GET", self.gw + RECORDS))
        self.assertEqual(status, 200, body)

    def test_07_proof_by_another_key_is_refused(self):
        token = self.grant()
        other, _ = new_presenter_key()
        status, body = self.get_records(presenter_headers(token, other, "GET", self.gw + RECORDS))
        self.assertIn(status, (401, 403))
        self.assertIn("jkt", json.dumps(body).lower())

    def test_08_revoked_grant_is_refused_and_listed(self):
        token = self.grant(max_uses=2)
        claims = token_claims(token)
        status, out = call(self.cp + "/api/v1/grants/revoke", "POST", {"grant_id": claims["jti"], "reason": "e2e"},
                           {"X-BAP-Admin-Token": ADMIN_TOKEN})
        self.assertEqual(status, 200, out)
        status, body = self.get_records(presenter_headers(token, self.key_for(token), "GET", self.gw + RECORDS))
        self.assertIn(status, (401, 403))

        # The Token Status List, fetched and verified generically, shows the bit set.
        ref = claims["status"]["status_list"]
        req = urllib.request.Request(ref["uri"])
        with urllib.request.urlopen(req, timeout=10) as resp:
            self.assertEqual(resp.headers["Content-Type"], "application/statuslist+jwt")
            status_token = resp.read().decode()
        _, jwks = call(self.metadata()["jwks_uri"])
        header, lst = verify_jws(status_token, jwks)
        self.assertEqual(header["typ"], "statuslist+jwt")
        self.assertEqual(lst["sub"], ref["uri"])
        bits = zlib.decompress(base64.urlsafe_b64decode(lst["status_list"]["lst"] + "=="))
        idx = ref["idx"]
        self.assertTrue(bits[idx // 8] & (1 << (idx % 8)), "revoked grant is not marked in the status list")

    def test_09_tampered_grant_is_refused(self):
        token = self.grant()
        head, payload, sig = token.split(".")
        claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
        claims["authorization_details"][0]["identifier"] = "/api/v1/core-banking/transfer"
        forged = head + "." + base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=") + "." + sig
        self.assertEqual(parse_jws(forged)[1]["authorization_details"][0]["identifier"], "/api/v1/core-banking/transfer")
        status, body = self.get_records(presenter_headers(forged, self.key_for(token), "GET", self.gw + RECORDS))
        self.assertIn(status, (401, 403))
        self.assertIn("signature", json.dumps(body).lower())


    def test_10_grant_rules_decide_which_agent_type_gets_a_grant(self):
        def rules(enforce, *wanted):
            body = {"grant_rules": {"enforce": enforce, "rules": [
                {"agent_type": a, "action": "financial.records.read", "resource": RECORDS, "months": 1} for a in wanted]}}
            status, out = call(self.cp + "/api/v1/admin/policy/settings", "POST", body, {"X-BAP-Admin-Token": ADMIN_TOKEN})
            self.assertEqual(status, 200, out)

        status, inst, key = register(self.cp, self.credential, definition="finance-agent")
        self.assertEqual(status, 200, inst)
        try:
            rules(True, "someone-else")
            status, out = self.exchange(key=key)
            self.assertEqual(status, 403, out)
            self.assertIn("grant rules", out.get("error_description", ""))
            rules(True, "finance-agent")
            status, out = self.exchange(key=key)
            self.assertEqual(status, 200, out)
        finally:
            rules(False)

if __name__ == "__main__":
    unittest.main()
