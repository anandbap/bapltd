"""Presenting standard grants (ADR-012), shared by the end-to-end tests.

A grant is an RFC 9068 access token bound to the agent's enrolled Ed25519 key (cnf.jkt). A
resource server accepts it only with:

* ``Authorization: DPoP <grant>`` and a fresh DPoP proof (RFC 9449) signed by that key for this
  method and URL, and
* when the request has a body or a header the receiver acts on (``X-BAP-Target-URL``), a
  Content-Digest (RFC 9530) and an HTTP Message Signature (RFC 9421) by the same key.

Each proof carries a new jti, so sign one per request: a reused proof is refused as a replay. This
mirrors bap-edge/internal/proofkey (``bapedge grant present``) and bap-controlplane/pkg/jose.
"""
import base64
import hashlib
import json
import secrets
import time
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

BAP_CLAIM = "urn:bap:claims"


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64u_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def public_raw(key):
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


_keys = {}  # jkt -> private key, so host_proof_headers can prove possession


def new_presenter_key():
    """Returns (private key, public key as the standard base64 that enrollment stores)."""
    key = Ed25519PrivateKey.generate()
    _remember(key)
    return key, base64.b64encode(public_raw(key)).decode()


def _remember(key):
    _keys[jwk_thumbprint(public_jwk(key))] = key


def remember_proof_key(path):
    """Loads the key bapedge enrolled with (proof_key.json in a test's own state directory)."""
    with open(path, encoding="utf-8") as handle:
        _remember(Ed25519PrivateKey.from_private_bytes(b64u_decode(json.load(handle)["d"])))


def save_proof_key(key, path):
    """Writes key as bapedge stores it, for a test that hands bapedge a credential bound to it."""
    seed = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"kty": "OKP", "crv": "Ed25519", "x": b64u(public_raw(key)), "d": b64u(seed)}, handle)


def host_proof_headers(method, url, headers, token=None):
    """Returns headers plus X-BAP-Host-Proof when the credential is bound to a key made or loaded here.

    token names a credential sent in the body instead of the Authorization header.
    """
    headers = dict(headers or {})
    if token is None:
        token = next(iter(headers.get("Authorization", "").split()[-1:]), "")
    try:
        key = _keys[parse_jws(token)[1]["cnf"]["jkt"]]
    except (KeyError, TypeError, ValueError):
        return headers
    headers["X-BAP-Host-Proof"] = dpop_proof(key, method, url, token)
    return headers


def public_jwk(key):
    return {"kty": "OKP", "crv": "Ed25519", "x": b64u(public_raw(key))}


def jwk_thumbprint(jwk):
    """RFC 7638 thumbprint of an OKP key (the grant's cnf.jkt)."""
    canonical = json.dumps({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]}, separators=(",", ":"))
    return b64u(hashlib.sha256(canonical.encode()).digest())


def sign_jws(key, header, payload):
    signing_input = b64u(json.dumps(header, separators=(",", ":")).encode()) + "." + \
        b64u(json.dumps(payload, separators=(",", ":")).encode())
    return signing_input + "." + b64u(key.sign(signing_input.encode()))


def parse_jws(token):
    head, payload, sig = token.split(".")
    return json.loads(b64u_decode(head)), json.loads(b64u_decode(payload)), (head + "." + payload).encode(), b64u_decode(sig)


def verify_jws(token, jwks):
    """Verifies an EdDSA JWS with the key set as any RFC 7517 consumer would; returns the claims."""
    header, claims, signing_input, sig = parse_jws(token)
    if header.get("alg") != "EdDSA" or "crit" in header:
        raise ValueError(f"unexpected header {header}")
    for jwk in jwks["keys"]:
        if jwk.get("kid") == header.get("kid") and jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
            Ed25519PublicKey.from_public_bytes(b64u_decode(jwk["x"])).verify(sig, signing_input)
            return header, claims
    raise ValueError(f"no key {header.get('kid')} in the key set")


def dpop_proof(key, method, url, token=None, iat=None, jti=None):
    """An RFC 9449 DPoP proof for one request; ath binds it to the grant."""
    parts = urlsplit(url)
    claims = {"jti": jti or secrets.token_urlsafe(16), "htm": method.upper(),
              "htu": f"{parts.scheme}://{parts.netloc}{parts.path}", "iat": int(iat if iat is not None else time.time())}
    if token:
        claims["ath"] = b64u(hashlib.sha256(token.encode()).digest())
    return sign_jws(key, {"typ": "dpop+jwt", "alg": "EdDSA", "jwk": public_jwk(key)}, claims)


def content_digest(body):
    return "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"


def _component(name, method, url, headers):
    if name == "@method":
        return method.upper()
    if name == "@target-uri":
        return url
    for k, v in headers.items():
        if k.lower() == name:
            return str(v).strip()
    raise KeyError(name)


def message_signature(key, method, url, headers, components, created=None):
    """RFC 9421 Signature-Input and Signature (label sig1, alg ed25519)."""
    created = int(created if created is not None else time.time())
    keyid = jwk_thumbprint(public_jwk(key))
    params = "(" + " ".join(f'"{c}"' for c in components) + f');created={created};keyid="{keyid}";alg="ed25519"'
    lines = [f'"{c}": {_component(c, method, url, headers)}' for c in components]
    lines.append(f'"@signature-params": {params}')
    sig = key.sign("\n".join(lines).encode())
    return "sig1=" + params, "sig1=:" + base64.b64encode(sig).decode() + ":"


def presenter_headers(token, key, method, url, body=b"", content_type="", content_encoding="",
                      action=None, resource=None, extra=(), consume=True, signed_headers=None):
    """Headers that present token for exactly this request.

    signed_headers are request headers the receiver acts on (for the egress proxy,
    ``{"X-BAP-Target-URL": target}``); they are returned too and covered by the signature.
    action, resource, extra, consume and content_* are accepted for older callers and ignored: the
    gateway derives the operation itself and the signature covers the request as sent.
    """
    body = body or b""
    headers = {"Authorization": "DPoP " + token, "DPoP": dpop_proof(key, method, url, token)}
    components = ["@method", "@target-uri", "authorization"]
    if body:
        headers["Content-Digest"] = content_digest(body)
        components.append("content-digest")
    for name, value in (signed_headers or {}).items():
        headers[name] = value
        components.append(name.lower())
    if len(components) > 3:
        headers["Signature-Input"], headers["Signature"] = message_signature(key, method, url, headers, components)
    sid = token_claims(token).get("session_id")
    if sid:
        headers["X-BAP-Session-ID"] = sid
    return headers


def token_claims(token):
    """The grant's claims, with the BAP context (urn:bap:claims) and the operation flattened in
    under their former names (session_id, instance_id, action, resource, ...) for older tests."""
    _, claims, _, _ = parse_jws(token)
    flat = dict(claims)
    bap = claims.get(BAP_CLAIM) or {}
    flat.update({k: v for k, v in bap.items() if k not in flat})
    if "sid" in claims:
        flat.setdefault("session_id", claims["sid"])
    flat.setdefault("grant_id", claims.get("jti"))
    agent = (claims.get("act") or {}).get("sub") or claims.get("sub")
    flat["agent_id"] = agent
    for detail in claims.get("authorization_details") or []:
        if detail.get("type") == "urn:bap:operation:v1":
            if detail.get("actions"):
                flat.setdefault("action", detail["actions"][0])
            if detail.get("identifier"):
                flat.setdefault("resource", detail["identifier"])
            if detail.get("limits"):
                flat.setdefault("constraints", detail["limits"])
            break
    if claims.get("scope"):
        flat.setdefault("scopes", claims["scope"].split())
    return flat


# Kept for tests that compute the gateway's internal request digest.
def derive_operation(method, path):
    clean = path.rstrip("/")
    if clean.startswith("/api/v1/financial-records"):
        return ("financial.records.read" if method == "GET" else "financial.records.write"), "/api/v1/financial-records"
    if clean.startswith("/api/v1/core-banking"):
        if method == "GET":
            return "core_banking.read", clean
        return ("core_banking.transfer" if method == "POST" else "core_banking.write"), clean
    return "HTTP:" + method, clean


def operation_digest(method, url, body=b"", content_type="", content_encoding="", extra=()):
    parts = urlsplit(url)
    values = [b"bap-operation-v1", method.encode(), parts.path.encode(), parts.query.encode(),
              content_type.encode(), content_encoding.encode()]
    values += [str(value).encode() for value in extra]
    values.append(body or b"")
    raw = b"".join(len(value).to_bytes(8, "big") + value for value in values)
    return "sha256:" + hashlib.sha256(raw).hexdigest()
