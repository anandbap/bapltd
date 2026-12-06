"""Grants for tests: every grant belongs to an agent instance, so a test registers one and asks for it.

    st, body, key = acquire(CP_URL, session_token, binary_hash=h, action="HTTP:GET", resource="/x", session_id="s1")

`body` is the grant (token, grant_id, ...) on 200 or the error body otherwise. `key` is the instance's
private key: present the grant at the gateway with it (scripts/_presenter.presenter_headers).
"""
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _presenter import dpop_proof, new_presenter_key  # noqa: E402


def _post(url, body, headers):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw}


def acquire(cp, session_token, binary_hash="0" * 64, action="HTTP:GET", resource="/", session_id="test-session",
            constraints=None, definition="test-agent", claim="process", extra=None):
    key, pub = new_presenter_key()
    bearer = {"Authorization": "Bearer " + session_token}
    reg_url = cp.rstrip("/") + "/api/v1/instances/register"
    st, inst = _post(reg_url, {"definition": definition, "public_key": pub, "assurance_claim": claim,
                               "proof": dpop_proof(key, "POST", reg_url, session_token)}, bearer)
    if st != 200:
        return st, inst, key
    url = cp.rstrip("/") + "/api/v1/instances/grants"
    body = {"instance_id": inst["instance_id"], "binary_hash": binary_hash, "session_id": session_id,
            "action": action, "resource": resource}
    if constraints:
        body["constraints"] = constraints
    body.update(extra or {})
    st, out = _post(url, body, {**bearer, "DPoP": dpop_proof(key, "POST", url, session_token)})
    if st == 200 and isinstance(out.get("grant"), dict):
        out = {**out["grant"], "instance": inst}
    return st, out, key
