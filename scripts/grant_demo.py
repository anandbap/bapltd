#!/usr/bin/env python3
"""Sandbox demo of standards-based BAP grants (ADR-012), end to end, all local.

Starts a throwaway control plane (the OAuth authorization server) and a gateway (the resource
server) on free localhost ports in dev mode, enrolls a demo agent, and walks through the life of a
grant, printing what happens and which RFC is responsible at each step:

  0  setup            the workstation enrolls; the agent registers as an instance with its own key
  1  discovery        RFC 8414 metadata + RFC 7517 JWKS: a verifier needs nothing BAP-specific
  2  issuance         RFC 8693 token exchange, RFC 9396 authorization_details, RFC 9449 DPoP
  3  the grant        an RFC 9068 JWT access token: decoded and signature-verified from the JWKS
  4  accepted         the gateway checks the grant and spends its single use
  5  refused          single use spent, wrong audience, bearer, replayed proof, wrong key,
                      tampered grant, revoked grant
  6  admin decides    grant rules: one rule added, same agent allowed; another type refused
  7  revocation       RFC Token Status List, fetched and verified like any other JWT

Nothing here touches your real BAP state: a temporary BAP_STATE_DIR and database are used and
deleted afterwards, and nothing is read from or written to ~/.bap or your audit/enforcement mode.

Usage:  python scripts/grant_demo.py [--pause] [--keep-running] [--bin-dir DIR] [--no-build]
Needs:  Python 3.9+, the `cryptography` package, and either Go (to build fresh binaries, the
        default) or --bin-dir/BAP_DEMO_BIN_DIR pointing at bapcontrolplane + bapgateway.
"""
import argparse
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tests"))
try:
    from _presenter import (dpop_proof, host_proof_headers, jwk_thumbprint, new_presenter_key, parse_jws,  # noqa: E402
                            presenter_headers, public_jwk, token_claims, verify_jws)
    import _instance  # noqa: E402
    from _instance import register  # noqa: E402
except ImportError as exc:  # pragma: no cover
    sys.exit(f"Missing dependency ({exc}). Install it with:  python -m pip install cryptography")

EXE = ".exe" if os.name == "nt" else ""
ADMIN_TOKEN = _instance.ADMIN_TOKEN = "demo-admin-token-0123456789abcdef"
GATEWAY_TOKEN = "demo-gateway-token-0123456789abcdef"
TELEMETRY_TOKEN = "demo-telemetry-token-0123456789abcdef"
SECRET = "demo-signing-secret-0123456789abcdef"
TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
RECORDS = "/api/v1/financial-records"
TRANSFER = "/api/v1/core-banking/transfer"

USE_COLOR = sys.stdout.isatty() and (os.name != "nt" or os.environ.get("WT_SESSION") or os.environ.get("ANSICON"))
PAUSE = False


def c(code, text):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def heading(n, title, rfc):
    print("\n" + c("1;36", f"== Step {n}: {title}") + c("2", f"   [{rfc}]"))
    if PAUSE:
        input(c("2", "   press Enter to run this step... "))


def say(text):
    print("   " + text)


def show(label, value):
    if not isinstance(value, str):
        value = json.dumps(value, indent=2)
    lines = value.splitlines() or [""]
    print(f"   {c('33', label)}: {lines[0]}")
    for line in lines[1:]:
        print("      " + line)


def verdict(ok, text):
    print("   " + (c("32", "ALLOWED  ") if ok else c("31", "REFUSED  ")) + text)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(url, method="GET", body=None, headers=None, form=None):
    hdrs = dict(headers or {})
    data = body
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    elif isinstance(body, dict):
        data = json.dumps(body).encode()
        hdrs["Content-Type"] = "application/json"
    # A workstation credential bound to a key needs proof of it, in the header or as subject_token.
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


def wait_healthy(url, proc, name, log, timeout=180):
    """Wait for a server. The first run of a new exe makes Windows Firewall ask to allow it (the
    servers listen on all interfaces); the user may need a moment to click Allow."""
    start = time.time()
    hinted = False
    while time.time() - start < timeout:
        if proc.poll() is not None:
            fail(f"{name} exited early with code {proc.returncode}", log)
        try:
            if call(url)[0] == 200:
                return
        except OSError:
            pass
        if not hinted and time.time() - start > 4:
            hinted = True
            say(c("33", f"still waiting for {name}... if a Windows Firewall / security popup appeared,"))
            say(c("33", "click 'Allow access' (private network is enough). The demo only uses 127.0.0.1."))
        time.sleep(0.2)
    fail(f"{name} did not become healthy at {url} within {timeout}s", log)


def fail(message, log=None):
    print("\n" + c("1;31", "Demo failed: ") + message)
    if log and os.path.exists(log):
        with open(log, errors="replace") as fh:
            tail = fh.read().splitlines()[-25:]
        print(c("2", f"--- last lines of {log} ---"))
        print("\n".join(tail))
    sys.exit(1)


def build_binaries(dest):
    """Build fresh control plane + gateway binaries so the demo never runs a stale dist/ copy."""
    if not shutil.which("go"):
        sys.exit("Go is not installed. Install Go, or pass --bin-dir with bapcontrolplane and bapgateway.")
    for module, name in (("bap-controlplane", "bapcontrolplane"), ("bap-gateway", "bapgateway")):
        pkg = "./cmd/server" if module == "bap-controlplane" else "."
        print(c("2", f"   building {name}..."))
        result = subprocess.run(["go", "build", "-o", os.path.join(dest, name + EXE), pkg],
                                cwd=os.path.join(ROOT, module), capture_output=True, text=True)
        if result.returncode != 0:
            sys.exit(f"go build failed for {module}:\n{result.stdout}{result.stderr}")


def main():
    global PAUSE
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--pause", action="store_true", help="wait for Enter before each step")
    ap.add_argument("--keep-running", action="store_true",
                    help="after the walk-through leave the servers up for you to poke at, until Ctrl+C")
    ap.add_argument("--bin-dir", default=os.environ.get("BAP_DEMO_BIN_DIR"),
                    help="directory with bapcontrolplane and bapgateway (default: build fresh with Go)")
    ap.add_argument("--no-build", action="store_true", help="use dist/<platform> instead of building")
    args = ap.parse_args()
    PAUSE = args.pause

    tmp = tempfile.mkdtemp(prefix="bap_grant_demo_")
    procs = []
    try:
        bin_dir = args.bin_dir
        if not bin_dir:
            if args.no_build:
                plat = "windows-amd64" if os.name == "nt" else "linux-amd64"
                bin_dir = os.path.join(ROOT, "dist", plat)
            else:
                # A stable path means Windows Firewall asks once, not on every run.
                bin_dir = os.path.join(ROOT, ".grant-demo", "bin")
                os.makedirs(bin_dir, exist_ok=True)
                build_binaries(bin_dir)
        cp_bin = os.path.join(bin_dir, "bapcontrolplane" + EXE)
        gw_bin = os.path.join(bin_dir, "bapgateway" + EXE)
        for path in (cp_bin, gw_bin):
            if not os.path.exists(path):
                sys.exit(f"missing {path}")

        cp_port, gw_port = free_port(), free_port()
        cp, gw = f"http://127.0.0.1:{cp_port}", f"http://127.0.0.1:{gw_port}"
        env = {**os.environ, "BAP_GRANT_AUDIENCE": gw, "BAP_GATEWAY_URL": gw, "BAP_SECRET_KEY": SECRET, "BAP_ADMIN_TOKEN": ADMIN_TOKEN,
               "BAP_GATEWAY_TOKEN": GATEWAY_TOKEN, "BAP_TELEMETRY_TOKEN": TELEMETRY_TOKEN, "BAP_STATE_DIR": os.path.join(tmp, "state"),
               "BAP_ISSUER_URL": cp, "BAP_ENFORCEMENT_MODE": "enforce"}
        print(c("1", "BAP standards-based grants: local sandbox"))
        say(f"control plane (authorization server): {cp}")
        say(f"gateway (resource server):            {gw}")
        cp_log, gw_log = os.path.join(tmp, "controlplane.log"), os.path.join(tmp, "gateway.log")
        say("starting control plane...")
        procs.append(subprocess.Popen(
            [cp_bin, "-port", str(cp_port), "-mode", "dev", "-secret", SECRET, "-admin-token", ADMIN_TOKEN,
             "-db", os.path.join(tmp, "cp.db")], env=env, cwd=tmp,
            stdout=open(cp_log, "w"), stderr=subprocess.STDOUT))
        wait_healthy(cp + "/health", procs[0], "control plane", cp_log)
        say("control plane is up; starting gateway...")
        procs.append(subprocess.Popen(
            [gw_bin, "-port", str(gw_port), "--host", "127.0.0.1", "--public-url", gw, "--audience", gw, "--demo", "-controlplane", cp, "-consume=true"], env=env, cwd=tmp,
            stdout=open(gw_log, "w"), stderr=subprocess.STDOUT))
        wait_healthy(gw + "/health", procs[1], "gateway", gw_log)
        say("both servers are healthy.")

        # ---- enrollment (setup, not part of the grant story) --------------------------------
        host_key, public_key = new_presenter_key()
        admin = {"X-BAP-Admin-Token": ADMIN_TOKEN}
        status, pre = call(cp + "/api/v1/agents/pre-register", "POST", {
            "app_id": "grant-demo", "owner_email": "alice@corp.test", "agent_name": "DemoAgent",
            "env_profile": "test", "permitted_scopes": ["api:read", "financial.records.read", RECORDS,
                                                             "core_banking.transfer", TRANSFER]}, admin)
        assert status == 201, pre
        status, reg = call(cp + "/api/v1/agents/register-edge", "POST", {
            "one_time_code": pre.get("one_time_code") or pre.get("code"), "instance_id": "grant-demo-ws",
            "hostname": "grant-demo", "binary_hash": "0" * 64, "public_key": public_key})
        assert status == 200, reg
        credential, spiffe_id = reg["session_token"], reg["spiffe_id"]
        status, inst, key = register(cp, credential, definition="finance-agent")
        assert status == 200, inst
        print()
        print(c("1", "Setup: the workstation is enrolled and one agent is running on it"))
        say("alice@corp.test pre-registered the workstation. The agent process then made its own Ed25519")
        say("key and registered as an INSTANCE. Every grant is bound to that key, not to the machine.")
        show("workstation (SPIFFE)", spiffe_id)
        show("agent instance (SPIFFE)", inst["instance_id"])
        show("how the identity was verified", inst["assurance"])
        show("instance key thumbprint (RFC 7638)", jwk_thumbprint(public_jwk(key)))

        def set_rules(*rules):
            wanted = [{"agent_type": a, "action": x, "resource": r, "months": 1} for a, x, r in rules]
            status, out = call(cp + "/api/v1/admin/policy/settings", "POST",
                               {"grant_rules": {"enforce": True, "rules": wanted}}, admin)
            assert status == 200, out
            show("grant rules now", [" | ".join(r) for r in rules])

        read_rule = ("finance-agent", "financial.records.read", RECORDS)
        transfer_rule = ("finance-agent", "core_banking.transfer", TRANSFER)
        say("")
        say("The administrator says which TYPE of agent may be granted what. Unlisted means refused.")
        set_rules(read_rule)

        # ---- 1 discovery --------------------------------------------------------------------
        heading(1, "Discovery: a verifier learns everything from public metadata", "RFC 8414, RFC 7517, RFC 9728")
        say("A gateway or any OAuth library only needs the issuer URL. No BAP SDK, no shared secret.")
        _, meta = call(cp + "/.well-known/oauth-authorization-server")
        show("issuer", meta["issuer"])
        show("token_endpoint", meta["token_endpoint"])
        show("jwks_uri", meta["jwks_uri"])
        show("grant types", meta["grant_types_supported"])
        _, jwks = call(meta["jwks_uri"])
        show("signing key (JWKS)", {k: v for k, v in jwks["keys"][0].items() if k != "x"} | {"x": "..."})
        _, prm = call(gw + "/.well-known/oauth-protected-resource")
        say("The gateway publishes who may issue grants for it, and that it requires DPoP:")
        show("gateway metadata", prm)

        # ---- 2 issuance ---------------------------------------------------------------------
        heading(2, "Issuance: the agent exchanges its credential for ONE narrow grant", "RFC 8693, RFC 9396, RFC 8707, RFC 9449")
        say("The agent says exactly what it wants to do (authorization_details), for which gateway")
        say("(resource = audience), and proves it holds its key (a DPoP proof on the token request).")

        def exchange(resource=gw, max_uses=1, signer=None, action="financial.records.read",
                     identifier=RECORDS):
            details = [{"type": "urn:bap:operation:v1", "actions": [action],
                        "identifier": identifier, "limits": {"max_uses": max_uses}}]
            return call(meta["token_endpoint"], "POST",
                        headers={"DPoP": dpop_proof(signer or key, "POST", meta["token_endpoint"])},
                        form={"grant_type": TOKEN_EXCHANGE, "subject_token": credential,
                              "subject_token_type": "urn:ietf:params:oauth:token-type:jwt", "resource": resource,
                              "authorization_details": json.dumps(details), "session_id": "sess-grant-demo"})

        status, out = exchange()
        assert status == 200, out
        grant = out["access_token"]
        show("request", {"grant_type": "token-exchange", "resource": gw,
                         "authorization_details": [{"type": "urn:bap:operation:v1",
                                                    "actions": ["financial.records.read"],
                                                    "identifier": RECORDS, "limits": {"max_uses": 1}}]})
        show("response", {k: (v[:40] + "...") if k == "access_token" else v for k, v in out.items()})
        other, _ = new_presenter_key()
        status, out = exchange(signer=other)
        verdict(False, f"someone else asking with a different key: HTTP {status} {out.get('error')}")
        status, out = exchange(signer=host_key)
        verdict(False, f"the workstation's own key asking: HTTP {status} {out.get('error')}")
        say("Only a registered agent instance can get a grant. A stolen credential string is not enough.")
        status, out = exchange(action="core_banking.transfer", identifier="/api/v1/core-banking/transfer")
        verdict(status == 200, f"the same agent asking to move money: HTTP {status} {out.get('error_description')}")
        say("Refused at issuance by the grant rules: no token exists to misuse.")

        # ---- 3 the grant --------------------------------------------------------------------
        heading(3, "The grant is a standard JWT access token", "RFC 9068, RFC 7519, RFC 8037")
        header, claims = verify_jws(grant, jwks)
        say("Verified with only the JWKS above (Ed25519 signature OK). Header and claims:")
        show("header", header)
        show("claims", claims)
        say("Read it like this:")
        say("  sub = the human the agent acts for     act.sub = the agent instance (RFC 8693 actor)")
        say("  urn:bap:claims.instance = which agent process on that workstation")
        say("  aud = which gateway may accept it      cnf.jkt = the key that must prove possession")
        say("  authorization_details = the ONE operation and its limits (max_uses=1)")
        say("  status = where to check revocation     exp/jti = short life, unique id")

        # ---- 4 accepted ---------------------------------------------------------------------
        heading(4, "The gateway accepts it: grant + fresh proof of possession", "RFC 9449, RFC 7662")
        say("The agent signs a NEW DPoP proof for this exact method and URL, then calls the gateway.")
        say("The gateway verifies signature, iss, aud, exp, cnf.jkt, DPoP, then spends one use via")
        say("token introspection at the control plane.")
        status, body = call(gw + RECORDS, headers=presenter_headers(grant, key, "GET", gw + RECORDS))
        verdict(status == 200, f"GET {RECORDS} -> HTTP {status}, pep_decision={body.get('pep_decision') if isinstance(body, dict) else body}")

        # ---- 5 refused ----------------------------------------------------------------------
        heading(5, "What the gateway refuses", "RFC 9449, RFC 8707, RFC 7662")

        def attempt(label, headers):
            status, body = call(gw + RECORDS, headers=headers)
            reason = json.dumps(body) if not isinstance(body, str) else body
            verdict(status == 200, f"{label}: HTTP {status}  {c('2', reason[:110])}")

        attempt("same grant used again (single use already spent)",
                presenter_headers(grant, key, "GET", gw + RECORDS))
        status, out = exchange(resource="https://other-gateway.test")
        attempt("grant issued for ANOTHER gateway (audience mismatch)",
                presenter_headers(out["access_token"], key, "GET", gw + RECORDS))
        fresh = exchange()[1]["access_token"]
        attempt("bearer presentation, no proof of possession", {"Authorization": "Bearer " + fresh})
        replay = presenter_headers(fresh, key, "GET", gw + RECORDS)
        attempt("first use with a valid proof", replay)
        attempt("the SAME proof replayed (DPoP jti already seen)", replay)
        stolen = exchange(max_uses=3)[1]["access_token"]
        attempt("stolen grant presented with the thief's own key", presenter_headers(stolen, other, "GET", gw + RECORDS))
        head, payload, sig = exchange()[1]["access_token"].split(".")
        forged_claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
        forged_claims["authorization_details"][0]["identifier"] = "/api/v1/core-banking/transfer"
        forged = head + "." + base64.urlsafe_b64encode(json.dumps(forged_claims).encode()).decode().rstrip("=") + "." + sig
        attempt("grant edited to target /core-banking/transfer (signature breaks)",
                presenter_headers(forged, key, "GET", gw + RECORDS))

        # ---- 6 the administrator decides ----------------------------------------------------
        heading(6, "The administrator decides which agents get what", "grant rules on top of RFC 8693")
        say("The workstation registration permits transfers. The rules do not give them to this agent yet.")

        def transfer():
            return exchange(action="core_banking.transfer", identifier=TRANSFER)

        status, out = transfer()
        verdict(status == 200, f"finance-agent asking to move money: HTTP {status} {out.get('error_description')}")
        say("The admin adds one rule (the same call the Admin screen makes). Nothing restarts:")
        set_rules(read_rule, transfer_rule)
        status, out = transfer()
        verdict(status == 200, f"the same agent asking again: HTTP {status}")
        moving = out["access_token"]
        _, _, other_agent = register(cp, credential, definition="marketing-agent")
        status, out = exchange(signer=other_agent)
        verdict(status == 200, f"a marketing-agent asking to read the records: HTTP {status} {out.get('error_description')}")
        say("The admin takes the transfer rule away. The grant already issued dies with it:")
        set_rules(read_rule)
        ref = token_claims(moving)["status"]["status_list"]
        with urllib.request.urlopen(ref["uri"], timeout=10) as resp:
            _, lst = verify_jws(resp.read().decode(), jwks)
        bits = zlib.decompress(base64.urlsafe_b64decode(lst["status_list"]["lst"] + "=="))
        show("held transfer grant revoked", bool(bits[ref["idx"] // 8] & (1 << (ref["idx"] % 8))))
        status, out = transfer()
        verdict(status == 200, f"asking to move money again: HTTP {status} {out.get('error')}")

        # ---- 7 revocation -------------------------------------------------------------------
        heading(7, "Revocation: an admin kills a live grant, and anyone can see it", "Token Status List (IETF OAuth WG)")
        live = exchange(max_uses=5)[1]["access_token"]
        live_claims = token_claims(live)
        attempt("before revocation", presenter_headers(live, key, "GET", gw + RECORDS))
        status, out = call(cp + "/api/v1/grants/revoke", "POST",
                           {"grant_id": live_claims["jti"], "reason": "demo"}, admin)
        say(f"admin revoked grant {live_claims['jti'][:18]}... -> HTTP {status}")
        attempt("after revocation", presenter_headers(live, key, "GET", gw + RECORDS))
        ref = live_claims["status"]["status_list"]
        with urllib.request.urlopen(ref["uri"], timeout=10) as resp:
            status_jwt = resp.read().decode()
        _, lst = verify_jws(status_jwt, jwks)
        bits = zlib.decompress(base64.urlsafe_b64decode(lst["status_list"]["lst"] + "=="))
        idx = ref["idx"]
        say(f"The grant carries status.status_list = {{uri, idx={idx}}}. A verifier fetches that signed list")
        say("(statuslist+jwt) and reads bit idx. That is how OFFLINE gateways learn about revocation:")
        show("revoked bit set", bool(bits[idx // 8] & (1 << (idx % 8))))

        say("")
        say("Revoking the whole agent instance ends its grants and stops it getting new ones:")
        last = exchange(max_uses=5)[1]["access_token"]
        status, out = call(cp + "/api/v1/instances/revoke", "POST",
                           {"instance_id": inst["instance_id"], "reason": "demo"}, admin)
        say(f"admin revoked the agent instance -> HTTP {status}")
        attempt("the grant it already held", presenter_headers(last, key, "GET", gw + RECORDS))
        status, out = exchange()
        verdict(status == 200, f"asking for a new grant: HTTP {status} {out.get('error_description')}")

        print("\n" + c("1;32", "Done.") + " Everything above used only public standards plus the BAP operation type.")
        say("Docs: docs/adr/ADR-012-Standards-Based-Grants.md and API_GUIDE.md section 3.6.")
        if args.keep_running:
            print("\n" + c("1", "Servers are still running. Press Ctrl+C to stop."))
            say(f"metadata: {cp}/.well-known/oauth-authorization-server")
            say(f"jwks:     {cp}/.well-known/jwks.json")
            say(f"gateway:  {gw}{RECORDS}   (needs a grant + DPoP proof)")
            say(f"admin token (demo only): {ADMIN_TOKEN}")
            try:
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                pass
    finally:
        for proc in reversed(procs):
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
