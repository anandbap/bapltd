"""Grants for tests: every grant belongs to an agent instance, so a test registers one and asks for it.

    st, body, key = acquire(CP_URL, session_token, binary_hash=h, action="HTTP:GET", resource="/x", session_id="s1")

Only an approved program gets an identity, so a test or demo that registers one plays the admin: it sets
ADMIN_TOKEN, and the first registration of each name is approved with it.

`body` is the grant (token, grant_id, ...) on 200 or the error body otherwise. `key` is the instance's
private key: present the grant at the gateway with it (scripts/_presenter.presenter_headers).
"""
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _presenter import dpop_proof, host_proof_headers, new_presenter_key  # noqa: E402


def _post(url, body, headers):
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers=host_proof_headers("POST", url, {"Content-Type": "application/json", **headers}))
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, {"raw": raw}


ADMIN_TOKEN = ""  # set by the test or demo that plays the admin


def _register(cp, session_token, definition, claim, more):
    """Registers one instance, approving its request first when an admin still has to.

    more(url) returns the extra fields, with fresh proofs each time.
    """
    key, pub = new_presenter_key()
    url = cp.rstrip("/") + "/api/v1/instances/register"

    def attempt():
        return _post(url, {"definition": definition, "public_key": pub, "assurance_claim": claim,
                           "fingerprint": hashlib.sha256(definition.encode()).hexdigest(), "program": definition,
                           "request_approval": True, "kind": "script", "proof": dpop_proof(key, "POST", url, session_token),
                           **more(url)},
                     {"Authorization": "Bearer " + session_token})

    st, inst = attempt()
    if st == 403 and inst.get("decision") == "pending" and ADMIN_TOKEN:
        print(f"  approval is required: the admin approves {definition}", flush=True)
        approved, out = _post(cp.rstrip("/") + "/api/v1/admin/agent-approvals",
                              {"id": inst["request_id"], "decision": "approve", "months": 1, "create_role": True},
                              {"X-BAP-Admin-Token": ADMIN_TOKEN})
        if approved != 200:
            return approved, out, key, pub
        st, inst = attempt()
    return st, inst, key, pub


def register(cp, session_token, definition="test-agent", claim="process"):
    """Registers one running agent instance. Returns (status, instance or error body, private key)."""
    return _register(cp, session_token, definition, claim, lambda url: {})[:3]

def acquire(cp, session_token, binary_hash="0" * 64, action="HTTP:GET", resource="/x", session_id="test-session",
            constraints=None, definition="test-agent", claim="process", extra=None):
    st, inst, key = register(cp, session_token, definition, claim)
    bearer = {"Authorization": "Bearer " + session_token}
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


def register_child(cp, session_token, parent_instance, parent_key, definition="test-subagent", claim="process"):
    """Registers a subagent instance below parent_instance; the parent proves its key.

    Returns (status, instance body or error body, child private key, child public key).
    """
    return _register(cp, session_token, definition, claim, lambda url: {
        "parent_instance": parent_instance,
        "parent_proof": dpop_proof(parent_key, "POST", url, session_token)})


def delegate(cp, session_token, parent_instance, parent_key, parent_token, request):
    """Delegates from parent_token to a freshly registered subagent instance.

    The parent signs the request; the child proves its own key. Returns (status, body).
    """
    st, child, child_key, child_pub = register_child(cp, session_token, parent_instance, parent_key)
    if st != 200:
        return st, child
    url = cp.rstrip("/") + "/api/v1/grants/delegate"
    body = {**request, "parent_token": parent_token, "child_instance": child["instance_id"],
            "child_public_key": child_pub, "child_proof": dpop_proof(child_key, "POST", url, parent_token)}
    return _post(url, body, {"DPoP": dpop_proof(parent_key, "POST", url, parent_token)})
