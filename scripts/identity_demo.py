#!/usr/bin/env python3
"""Identity conformance demo: Phase 0 of docs/IDENTITY_BRIDGE_PLAN.md.

Starts a throwaway control plane and gateway (like grant_demo.py), puts three agents on ONE
workstation (two Claude Code terminals and one opencode), plus a subagent, and then tries to
impersonate them. Every row is one of:

  PREVENTED   the attack was refused
  EXPOSED     the attack worked: an identity gap against the vision (P1-P4)
  NOT BUILT   a target feature of the plan does not exist yet
  INCONCLUSIVE the probe could not be completed (reason shown)

Phase 0 runs against TODAY's code, so EXPOSED and NOT BUILT rows are expected. Each later phase
must turn rows PREVENTED; --strict makes any other result a failing exit code (for CI).

Nothing here touches your real BAP state: a temporary BAP_STATE_DIR and database are used and
deleted afterwards.

Usage:  python scripts/identity_demo.py [--strict] [--json PATH] [--bin-dir DIR] [--no-build]
Needs:  Python 3.9+, the `cryptography` package and Go (or --bin-dir with bapcontrolplane,
        bapgateway and, optionally, bapedge).
"""
import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
try:
    from grant_demo import (ADMIN_TOKEN, EXE, GATEWAY_TOKEN, RECORDS, ROOT, SECRET, TOKEN_EXCHANGE,  # noqa: E402
                            build_binaries, c, call, free_port, wait_healthy)
    from _presenter import (b64u, dpop_proof, jwk_thumbprint, new_presenter_key, parse_jws,  # noqa: E402
                            presenter_headers, public_jwk, sign_jws, token_claims)
except ImportError as exc:  # pragma: no cover
    sys.exit(f"Missing dependency ({exc}). Install it with:  python -m pip install cryptography")

PREVENTED, EXPOSED, NOT_BUILT, INCONCLUSIVE, INFO = "PREVENTED", "EXPOSED", "NOT BUILT", "INCONCLUSIVE", "INFO"
COLOR = {PREVENTED: "32", EXPOSED: "1;31", NOT_BUILT: "33", INCONCLUSIVE: "35", INFO: "36"}
RESULTS = []
VERBOSE = False


def record(rid, principle, title, status, evidence, needs="any"):
    RESULTS.append({"id": rid, "principle": principle, "title": title, "status": status,
                    "evidence": evidence, "holds_at": needs})


def short(value, n=34):
    value = str(value)
    return value if len(value) <= n else value[:n - 3] + "..."


def read_sources(globs_root, subdir, suffix=".go"):
    """Non-test Go source under subdir, as {relative path: text}."""
    out = {}
    base = os.path.join(globs_root, subdir)
    for dirpath, _dirs, files in os.walk(base):
        if os.sep + "web" in dirpath or "node_modules" in dirpath:
            continue
        for name in files:
            if name.endswith(suffix) and not name.endswith("_test.go"):
                path = os.path.join(dirpath, name)
                with open(path, encoding="utf-8", errors="replace") as fh:
                    out[os.path.relpath(path, globs_root)] = fh.read()
    return out


def static_probes():
    """Source-level facts about identity that no network probe can show."""
    edge = read_sources(ROOT, "bap-edge")
    cp = read_sources(ROOT, "bap-controlplane")

    hits = [p for p, t in edge.items() if "bap-workstation-ca-default-signing-key" in t]
    record("S1", "P2", "no hardcoded fallback signing secret in source",
           EXPOSED if hits else PREVENTED,
           ("literal default CA secret in " + ", ".join(hits)) if hits else "none found")

    path = os.path.join("bap-edge", "internal", "identity", "cryptographic_agent.go")
    text = edge.get(path, "")
    record("S2", "P1", "agent identity document signed with an asymmetric key",
           EXPOSED if "hmac.New" in text else PREVENTED,
           "agent SVID is HMAC-signed with a shared local secret: anyone holding it can mint any agent"
           if "hmac.New" in text else "no HMAC signing found")

    store = edge.get(os.path.join("bap-edge", "internal", "authz", "zsp_store.go"), "")
    record("S3", "P1", "agent private key kept out of a same-user-readable file",
           EXPOSED if re.search(r"PrivateKeyHex\s*:\s*hex\.EncodeToString", store) else PREVENTED,
           "principals/<session>.json stores the agent private key as plaintext hex"
           if "PrivateKeyHex" in store else "not stored in plaintext")

    domains, shapes = set(), set()
    for srcs in (edge, cp):
        for p, t in srcs.items():
            for m in re.finditer(r"spiffe://(bap\.[a-z]+|enterprise\.[a-z]+)/([a-z]+)", t):
                domains.add(m.group(1))
                shapes.add(m.group(2))
    record("S4", "P1", "one SPIFFE trust domain and one ID shape",
           EXPOSED if len(domains) > 1 or len(shapes) > 3 else PREVENTED,
           f"{len(domains)} hardcoded trust domains {sorted(domains)}; path kinds {sorted(shapes)}")


def build_edge(bin_dir):
    out = os.path.join(bin_dir, "bapedge" + EXE)
    if os.path.exists(out):
        return out
    if not shutil.which("go"):
        return None
    result = subprocess.run(["go", "build", "-o", out, "."], cwd=os.path.join(ROOT, "bap-edge"),
                            capture_output=True, text=True)
    return out if result.returncode == 0 else None


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--strict", action="store_true", help="exit 1 unless every row is PREVENTED or INFO")
    ap.add_argument("--json", help="write results to this path")
    ap.add_argument("--verbose", action="store_true", help="do not truncate evidence")
    ap.add_argument("--bin-dir", default=os.environ.get("BAP_DEMO_BIN_DIR"))
    ap.add_argument("--no-build", action="store_true", help="use dist/<platform> instead of building")
    args = ap.parse_args()
    global VERBOSE
    VERBOSE = args.verbose

    tmp = tempfile.mkdtemp(prefix="bap_identity_demo_")
    procs = []
    try:
        bin_dir = args.bin_dir
        if not bin_dir:
            if args.no_build:
                bin_dir = os.path.join(ROOT, "dist", "windows-amd64" if os.name == "nt" else "linux-amd64")
            else:
                bin_dir = os.path.join(ROOT, ".grant-demo", "bin")  # shared with grant_demo: firewall asks once
                os.makedirs(bin_dir, exist_ok=True)
                build_binaries(bin_dir)
        cp_bin, gw_bin = (os.path.join(bin_dir, n + EXE) for n in ("bapcontrolplane", "bapgateway"))
        for path in (cp_bin, gw_bin):
            if not os.path.exists(path):
                sys.exit(f"missing {path}")
        edge_bin = build_edge(bin_dir)

        cp_port, gw_port = free_port(), free_port()
        cp, gw = f"http://127.0.0.1:{cp_port}", f"http://127.0.0.1:{gw_port}"
        env = {**os.environ, "BAP_SECRET_KEY": SECRET, "BAP_ADMIN_TOKEN": ADMIN_TOKEN,
               "BAP_GATEWAY_TOKEN": GATEWAY_TOKEN, "BAP_STATE_DIR": os.path.join(tmp, "state"),
               "BAP_ISSUER_URL": cp, "BAP_ENFORCEMENT_MODE": "enforce"}
        print(c("1", "BAP identity conformance (Phase 0: today's code)"))
        cp_log, gw_log = os.path.join(tmp, "controlplane.log"), os.path.join(tmp, "gateway.log")
        procs.append(subprocess.Popen(
            [cp_bin, "-port", str(cp_port), "-mode", "dev", "-secret", SECRET, "-admin-token", ADMIN_TOKEN,
             "-db", os.path.join(tmp, "cp.db")], env=env, cwd=tmp, stdout=open(cp_log, "w"), stderr=subprocess.STDOUT))
        wait_healthy(cp + "/health", procs[0], "control plane", cp_log)
        procs.append(subprocess.Popen(
            [gw_bin, "-port", str(gw_port), "-controlplane", cp, "-consume=true"], env=env, cwd=tmp,
            stdout=open(gw_log, "w"), stderr=subprocess.STDOUT))
        wait_healthy(gw + "/health", procs[1], "gateway", gw_log)

        # ---- one workstation, one proof key: the real product's shape -----------------------
        key, public_key = new_presenter_key()
        admin = {"X-BAP-Admin-Token": ADMIN_TOKEN}
        status, pre = call(cp + "/api/v1/agents/pre-register", "POST", {
            "app_id": "identity-demo", "owner_email": "alice@corp.test", "agent_name": "AliceWorkstation",
            "env_profile": "test", "permitted_scopes": ["api:read", "financial.records.read", RECORDS]}, admin)
        assert status == 201, pre
        status, reg = call(cp + "/api/v1/agents/register-edge", "POST", {
            "one_time_code": pre.get("one_time_code") or pre.get("code"), "instance_id": "alice-laptop",
            "hostname": "alice-laptop", "binary_hash": "0" * 64, "public_key": public_key})
        assert status == 200, reg
        credential = reg["session_token"]
        _, meta = call(cp + "/.well-known/oauth-authorization-server")
        _, jwks = call(meta["jwks_uri"])

        # The workstation's proof key as the edge stores it (proof_key.json), so the REAL
        # `bapedge grant present` can be called by processes that are not Claude.
        edge_state = os.path.join(tmp, "edge-state")
        os.makedirs(edge_state)
        seed = key.private_bytes(*_raw_params())
        with open(os.path.join(edge_state, "proof_key.json"), "w") as fh:
            json.dump({"kty": "OKP", "crv": "Ed25519", "x": public_jwk(key)["x"], "d": b64u(seed),
                       "created": "2026-01-01T00:00:00Z"}, fh)

        def exchange(session_id, signer=None, resource="urn:bap:gateway", max_uses=1):
            details = [{"type": "urn:bap:operation:v1", "actions": ["financial.records.read"],
                        "identifier": RECORDS, "limits": {"max_uses": max_uses}}]
            return call(meta["token_endpoint"], "POST",
                        headers={"DPoP": dpop_proof(signer or key, "POST", meta["token_endpoint"])},
                        form={"grant_type": TOKEN_EXCHANGE, "subject_token": credential,
                              "subject_token_type": "urn:ietf:params:oauth:token-type:jwt", "resource": resource,
                              "authorization_details": json.dumps(details), "session_id": session_id})

        edge_ok = {"v": None}

        def present(token, method="GET", url=gw + RECORDS, signer=None):
            """Headers presenting token. Uses the real bapedge CLI as 'whoever asks' when built."""
            if signer is None and edge_bin and edge_ok["v"] is not False:
                r = subprocess.run([edge_bin, "grant", "present", "--method", method, "--url", url],
                                   input=token + "\n", capture_output=True, text=True, timeout=30,
                                   env={**os.environ, "BAP_STATE_DIR": edge_state})
                if r.returncode == 0:
                    edge_ok["v"] = True
                    return json.loads(r.stdout), "bapedge grant present"
                edge_ok["v"] = False
            return presenter_headers(token, signer or key, method, url), "python signer"

        def gw_status(headers):
            return call(gw + RECORDS, headers=headers)[0]

        # ---- three agents, one workstation ---------------------------------------------------
        agents = [("claude-code", "terminal-1", "sess-A"), ("claude-code", "terminal-2", "sess-B"),
                  ("opencode", "terminal-3", "sess-C")]
        grants = {}
        for kind, term, sess in agents:
            st, out = exchange(sess)
            assert st == 200, out
            grants[sess] = out["access_token"]
        claims = {s: token_claims(t) for s, t in grants.items()}
        raw = {s: parse_jws(t)[1] for s, t in grants.items()}

        print("\n" + c("1", "WHAT THE RESOURCE SEES TODAY") + "  (3 agents on one workstation)")
        print(f"   {'agent':<13}{'terminal':<12}{'session':<8}{'act.sub (actor)':<38}{'cnf.jkt (key)':<18}")
        for kind, term, sess in agents:
            actor = (raw[sess].get("act") or {}).get("sub") or raw[sess].get("sub")
            jkt = (raw[sess].get("cnf") or {}).get("jkt", "")
            print(f"   {kind:<13}{term:<12}{sess:<8}{short(actor, 36):<38}{short(jkt, 16):<18}")
        actors = {(raw[s].get("act") or {}).get("sub") or raw[s].get("sub") for s in raw}
        jkts = {(raw[s].get("cnf") or {}).get("jkt") for s in raw}
        record("I1", "P1", "3 agents on one workstation have 3 distinct identities",
               PREVENTED if len(actors) == 3 and len(jkts) == 3 else EXPOSED,
               f"{len(agents)} agents -> {len(actors)} distinct actor ID(s), {len(jkts)} distinct key(s)")

        # ---- impersonation among peers -------------------------------------------------------
        headers, how = present(grants["sess-A"])  # opencode (C) asks the workstation to present A's grant
        st = gw_status(headers)
        record("I2", "P1/P3", "one agent presents another agent's grant",
               EXPOSED if st == 200 else PREVENTED,
               f"opencode presented claude terminal-1's grant via {how}: gateway HTTP {st}")

        stolen = exchange("sess-B")[1]["access_token"]
        other, _ = new_presenter_key()
        st = gw_status(presenter_headers(stolen, other, "GET", gw + RECORDS))
        record("I3", "P3", "grant presented from another machine (different key)",
               PREVENTED if st != 200 else EXPOSED, f"gateway HTTP {st}")

        fresh = exchange("sess-A")[1]["access_token"]
        st = gw_status({"Authorization": "Bearer " + fresh})
        record("I4", "P3", "grant presented as a bearer token, no key proof",
               PREVENTED if st != 200 else EXPOSED, f"gateway HTTP {st}")

        head, payload, _sig = exchange("sess-A")[1]["access_token"].split(".")
        forged_header = json.loads(base64.urlsafe_b64decode(head + "=="))
        forged_claims = json.loads(base64.urlsafe_b64decode(payload + "=="))
        forger, _ = new_presenter_key()
        forged = sign_jws(forger, forged_header, forged_claims)
        st = gw_status(presenter_headers(forged, key, "GET", gw + RECORDS))
        record("I5", "P1", "identity document signed by a different issuer",
               PREVENTED if st != 200 else EXPOSED, f"gateway HTTP {st}")

        # ---- the workstation key will sign for anyone ---------------------------------------
        if edge_bin and edge_ok["v"]:
            record("E1", "P1", "`bapedge grant present` refuses callers that are not the agent",
                   EXPOSED, "this script, which is not any of the agents, got signed proofs from the "
                            "workstation key by passing only a grant token")
        elif edge_bin is None:
            record("E1", "P1", "`bapedge grant present` refuses callers that are not the agent",
                   INCONCLUSIVE, "bapedge could not be built here (needs Go)")
        else:
            record("E1", "P1", "`bapedge grant present` refuses callers that are not the agent",
                   INCONCLUSIVE, "bapedge refused to run in the isolated state directory")

        # ---- subagent delegation -------------------------------------------------------------
        delegate_url = cp + "/api/v1/grants/delegate"
        parent = exchange("sess-A", max_uses=5)[1]["access_token"]
        parent_claims = parse_jws(parent)[1]
        parent_id = parent_claims.get("jti")
        child_key, child_public = new_presenter_key()

        def delegate(proved=True, own_key=True, key_for_proof=None, proof_key=None, **over):
            """One delegation request. proved=False sends no proof from the parent's key."""
            body = {"parent_token": parent, "child_agent_id": "subagent-refactorer", "child_app_id": "subagent",
                    "session_id": "sess-A", "requested_scopes": [], "action": "financial.records.read",
                    "resource": RECORDS, "ttl_mins": 5}
            if own_key:
                body["child_public_key"] = child_public
                body["child_proof"] = dpop_proof(proof_key or child_key, "POST", delegate_url, parent)
            body.update(over)
            hdrs = {"DPoP": dpop_proof(key_for_proof or key, "POST", delegate_url, parent)} if proved else {}
            return call(delegate_url, "POST", body, hdrs)

        st, _ = delegate(proved=False)
        record("D2", "P1/P3", "delegation requires proof of the parent's key",
               PREVENTED if st in (401, 403) else EXPOSED,
               f"delegating with only the parent token string: HTTP {st}")
        st, _ = delegate(key_for_proof=other)
        record("D2b", "P1/P3", "delegation proof signed by another key",
               PREVENTED if st in (401, 403) else EXPOSED, f"HTTP {st}")
        replay_hdrs = {"DPoP": dpop_proof(key, "POST", delegate_url, parent)}
        first_body = {"parent_token": parent, "child_agent_id": "subagent-replay", "child_app_id": "subagent",
                      "session_id": "sess-A", "action": "financial.records.read", "resource": RECORDS, "ttl_mins": 5}
        call(delegate_url, "POST", first_body, replay_hdrs)
        st, _ = call(delegate_url, "POST", first_body, replay_hdrs)
        record("D2c", "P3", "a delegation proof cannot be replayed",
               PREVENTED if st in (400, 401, 403) else EXPOSED, f"second use of the same proof: HTTP {st}")
        thief, thief_public = new_presenter_key()
        st, _ = delegate(child_public_key=thief_public)  # claims the thief's public key, proves with child_key
        record("D3b", "P1", "a child cannot claim a key it does not hold",
               PREVENTED if st in (400, 401, 403) else EXPOSED, f"HTTP {st}")

        ctl_status, ctl = delegate()
        control_ok = ctl_status == 200 and isinstance(ctl, dict) and ctl.get("token")
        if not control_ok:
            why = f"HTTP {ctl_status}: {short(json.dumps(ctl) if not isinstance(ctl, str) else ctl, 140)}"
            for rid, pr, title in (("D1", "P1", "subagent cannot widen its parent's scope"),
                                   ("D3", "P1", "subagent has its own key, distinct from its parent"),
                                   ("D4", "P1", "child grant survives revocation of the parent"),
                                   ("D6", "P1", "child cannot outlive its parent")):
                record(rid, pr, title, INCONCLUSIVE, "control delegation failed: " + why)
        else:
            st, _ = delegate(action="core_banking.transfer", resource="/api/v1/core-banking/transfer")
            record("D1", "P1", "subagent cannot widen its parent's scope",
                   PREVENTED if st in (400, 403) else EXPOSED, f"delegate wider scope: HTTP {st}")
            child = ctl["token"]
            child_claims = parse_jws(child)[1]
            child_jkt = (child_claims.get("cnf") or {}).get("jkt")
            parent_jkt = (parent_claims.get("cnf") or {}).get("jkt")
            if not child_jkt:
                record("D3", "P1", "subagent has its own key, distinct from its parent", EXPOSED,
                       "child grant has no cnf.jkt: it is an unbound bearer token")
            elif child_jkt == parent_jkt:
                record("D3", "P1", "subagent has its own key, distinct from its parent", EXPOSED,
                       "child cnf.jkt equals the parent's: the resource cannot tell them apart")
            else:
                record("D3", "P1", "subagent has its own key, distinct from its parent", PREVENTED,
                       "child bound to its own key")
            lineage = (child_claims.get("act") or {}).get("act") or ctl.get("lineage")
            record("D5", "P1", "child grant carries its lineage", INFO, f"lineage present: {bool(lineage)}")
            long_status, long_out = delegate(ttl_mins=600)
            if long_status == 200:
                exp_gap = parse_jws(long_out["token"])[1].get("exp", 0) - parent_claims.get("exp", 0)
                record("D6", "P1", "child cannot outlive its parent", PREVENTED if exp_gap <= 0 else EXPOSED,
                       f"asked for 600 min; child exp is {exp_gap:+d}s relative to the parent's")
            else:
                record("D6", "P1", "child cannot outlive its parent", PREVENTED, f"HTTP {long_status}")
            before, before_body = call(gw + RECORDS, headers=presenter_headers(child, child_key, "GET", gw + RECORDS))
            call(cp + "/api/v1/grants/revoke", "POST", {"grant_id": parent_id, "reason": "identity-demo"}, admin)
            after = gw_status(presenter_headers(child, child_key, "GET", gw + RECORDS))
            if before != 200:
                record("D4", "P1", "child grant survives revocation of the parent", INCONCLUSIVE,
                       f"child grant is not usable at the gateway even before revocation (HTTP {before}: "
                       f"{short(json.dumps(before_body) if not isinstance(before_body, str) else before_body, 600)})")
            else:
                record("D4", "P1", "child grant survives revocation of the parent",
                       EXPOSED if after == 200 else PREVENTED,
                       f"child worked before ({before}); after its parent was revoked: gateway HTTP {after}")

        # ---- target features that do not exist yet -------------------------------------------
        has_assurance = any("assurance" in json.dumps(raw[s]) for s in raw)
        record("T1", "P5", "grant and receipt state an assurance level",
               PREVENTED if has_assurance else NOT_BUILT,
               "claim present" if has_assurance else "no 'assurance' claim in any grant")
        gw_help = subprocess.run([gw_bin, "-h"], capture_output=True, text=True).stderr
        record("T2", "P5", "resource can require a minimum assurance level",
               PREVENTED if "assurance" in gw_help.lower() else NOT_BUILT,
               "gateway flag present" if "assurance" in gw_help.lower() else "gateway has no such option")
        st, _ = call(cp + "/api/v1/instances", headers=admin)
        record("T3", "P1", "instances are registered and revocable as a subtree",
               PREVENTED if st == 200 else NOT_BUILT, f"GET /api/v1/instances: HTTP {st}")
        if edge_bin:
            r = subprocess.run([edge_bin, "identity"], capture_output=True, text=True,
                               env={**os.environ, "BAP_STATE_DIR": edge_state})
            built = r.returncode == 0 or "unknown" not in (r.stdout + r.stderr).lower()
            record("T4", "P1", "identity daemon refuses to sign for a different instance",
                   INCONCLUSIVE if built else NOT_BUILT,
                   "`bapedge identity` exists; probe not written" if built else "no `bapedge identity` command")

        static_probes()
    finally:
        for proc in reversed(procs):
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    # ---- report -------------------------------------------------------------------------------
    order = {"I": 0, "E": 1, "D": 2, "S": 3, "T": 4}
    RESULTS.sort(key=lambda r: (order.get(r["id"][0], 9), r["id"]))
    print("\n" + c("1", "ATTACK MATRIX") + "  (Phase 0 baseline: today's code)")
    print(f"   {'id':<4}{'result':<14}{'what was tried':<66}")
    for r in RESULTS:
        print(f"   {r['id']:<4}{c(COLOR[r['status']], r['status']):<{14 + len(c(COLOR[r['status']], '')) }}"
              f"{r['title']}")
        print(f"   {'':<18}{c('2', short(r['evidence'], 4000 if VERBOSE else 110))}")
    counts = {s: sum(1 for r in RESULTS if r["status"] == s) for s in COLOR}
    print("\n   " + "   ".join(f"{c(COLOR[s], s)}: {n}" for s, n in counts.items()))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "results": RESULTS,
                       "counts": counts}, fh, indent=2)
        print(f"   results written to {args.json}")
    bad = [r for r in RESULTS if r["status"] not in (PREVENTED, INFO)]
    return 1 if (args.strict and bad) else 0


def _raw_params():
    from cryptography.hazmat.primitives import serialization
    return serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()


if __name__ == "__main__":
    sys.exit(main())
