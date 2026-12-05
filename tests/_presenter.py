"""Presenter proofs for gateway-protected grants, shared by the end-to-end tests.

A resource grant carries the agent's enrolled Ed25519 key (presenter_key) and instance_id. The
gateway and the control plane accept it only with a fresh proof signed by that key, bound to the
grant, the operation and the request (bap-gateway/presenter.go,
bap-controlplane/internal/authz/presenter.go). scripts/validate_local_orders.py is the reference
client this mirrors. Each proof carries a new nonce, so sign one per request: a reused proof is
refused as a replay before the grant is even checked.
"""
import base64
import hashlib
import json
import secrets
import time
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def new_presenter_key():
    """Returns (private key, public key as the standard base64 that enrollment stores)."""
    key = Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, base64.b64encode(raw).decode()


def derive_operation(method, path):
    """The gateway's own action/resource for a protected route (bap-gateway deriveOperation)."""
    clean = path.rstrip("/")
    if clean.startswith("/api/v1/financial-records"):
        return ("financial.records.read" if method == "GET" else "financial.records.write"), "/api/v1/financial-records"
    if clean.startswith("/api/v1/core-banking"):
        if method == "GET":
            return "core_banking.read", clean
        return ("core_banking.transfer" if method == "POST" else "core_banking.write"), clean
    return "HTTP:" + method, clean


def operation_digest(method, url, body=b"", content_type="", content_encoding="", extra=()):
    """The gateway's request digest (bap-gateway operation_digest.go)."""
    parts = urlsplit(url)
    values = [b"bap-operation-v1", method.encode(), parts.path.encode(), parts.query.encode(),
              content_type.encode(), content_encoding.encode()]
    values += [str(value).encode() for value in extra]
    values.append(body or b"")
    raw = b"".join(len(value).to_bytes(8, "big") + value for value in values)
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def token_claims(token):
    payload = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def presenter_headers(token, key, method, url, body=b"", content_type="", content_encoding="",
                      action=None, resource=None, extra=(), consume=True):
    """Headers proving the caller holds the grant's enrolled key, for exactly this request.

    action/resource default to what the gateway derives for a protected route; pass them for routes
    that name their own (egress proxy, credential exchange). extra are the route-specific values the
    gateway adds to the digest. With consume=False the gateway takes no digest, so none is signed.
    """
    claims = token_claims(token)
    parts = urlsplit(url)
    derived_action, derived_resource = derive_operation(method, parts.path)
    if parts.query:
        derived_resource += "?" + parts.query
    digest = operation_digest(method, url, body, content_type, content_encoding, extra) if consume else ""
    session_id = claims.get("session_id", "")
    proof = {
        "grant_digest": "sha256:" + hashlib.sha256(token.encode()).hexdigest(),
        "instance_id": claims["instance_id"],
        "action": action or derived_action,
        "resource": resource or derived_resource,
        "session_id": session_id,
        "request_digest": digest,
        "nonce": secrets.token_hex(16),
        "issued_at": int(time.time()),
    }
    encoded = base64.urlsafe_b64encode(json.dumps(proof, separators=(",", ":")).encode()).rstrip(b"=")
    signature = base64.urlsafe_b64encode(key.sign(b"bap.presenter.v1." + encoded)).rstrip(b"=")
    return {"X-BAP-Presenter-Proof": (encoded + b"." + signature).decode(), "X-BAP-Session-ID": session_id}
