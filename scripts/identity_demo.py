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
    """Always rebuild: a cached bapedge from an older checkout would silently test old code."""
    out = os.path.join(bin_dir, "bapedge" + EXE)
    if not shutil.which("go"):
        return out if os.path.exists(out) else None
    result = subprocess.run(["go", "build", "-o", out, "."], cwd=os.path.join(ROOT, "bap-edge"),
                            capture_output=True, text=True)
    if result.returncode != 0:
        print("   bapedge did not build:", result.stderr.strip()[-400:])
        return None
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--strict", action="store_true", help="exit 1 unless every row is PREVENTED or INFO")
    ap.add_argument("--json", help="write results to this path")
    ap.add_argument("--verbose", action="store_true", help="do not truncate evidence")
    ap.add_argument("--bin-dir", default=os.environ.get("BAP_DEMO_BIN_DIR"))
    ap.add_argument("--no-build", action="store_true", help="use dist/<platform> instead of building")
    ap.add_argument("--keep-running", action="store_true",
                    help="after the matrix, leave the servers up and print steps to try it by hand")
    args = ap.parse_args()
    global VERBOSE
    VERBOSE = args.verbose

    keep = {}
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
        record("I1", "P1", "3 agents on one workstation have 3 distinct identities (legacy mode, host key not retired)",
               PREVENTED if len(actors) == 3 and len(jkts) == 3 else EXPOSED,
               f"{len(agents)} agents -> {len(actors)} distinct actor ID(s), {len(jkts)} distinct key(s)")

        # ---- impersonation among peers -------------------------------------------------------
        headers, how = present(grants["sess-A"])  # opencode (C) asks the workstation to present A's grant
        st = gw_status(headers)
        record("I2", "P1/P3", "one agent presents another agent's grant (legacy mode, host key not retired)",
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
            record("E1", "P1", "`bapedge grant present` refuses callers that are not the agent (legacy mode; see R1-R3)",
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

        # ---- instances: one key per running agent -------------------------------------------
        reg_url, igrant_url = cp + "/api/v1/instances/register", cp + "/api/v1/instances/grants"
        host_hdr = {"Authorization": "Bearer " + credential}

        def register(definition, ikey, ipub, parent=None, parent_key=None, claim=None, proof_key=None,
                     headers=None, proof=None):
            body = {"definition": definition, "public_key": ipub,
                    "proof": proof or dpop_proof(proof_key or ikey, "POST", reg_url, credential)}
            if parent:
                body["parent_instance"] = parent["instance_id"]
                if parent_key:
                    body["parent_proof"] = dpop_proof(parent_key, "POST", reg_url, credential)
            if claim:
                body["assurance_claim"] = claim
            return call(reg_url, "POST", body, host_hdr if headers is None else headers)

        def instance_grant(inst, ikey, session, proof_key=None, max_uses=3):
            body = {"instance_id": inst["instance_id"], "binary_hash": "0" * 64, "session_id": session,
                    "action": "financial.records.read", "resource": RECORDS,
                    "constraints": {"max_uses": max_uses}}
            return call(igrant_url, "POST", body, {
                **host_hdr, "DPoP": dpop_proof(proof_key or ikey, "POST", igrant_url, credential)})

        def bapc(claims):
            return claims.get("urn:bap:claims") or {}

        def jtxt(v):
            return short(json.dumps(v) if not isinstance(v, str) else v, 200)

        inst_defs = [("claude-code", "isess-A"), ("claude-code", "isess-B"), ("opencode", "isess-C")]
        insts, ikeys, igrants, iraw = [], [], [], []
        why = ""
        for definition, sess in inst_defs:
            k, pub = new_presenter_key()
            st, inst = register(definition, k, pub, claim="process")
            if st != 200:
                why = f"register HTTP {st}: {jtxt(inst)}"
                break
            st, g = instance_grant(inst, k, sess)
            if st != 200:
                why = f"grant HTTP {st}: {jtxt(g)}"
                break
            insts.append(inst)
            ikeys.append(k)
            igrants.append(g["grant"]["token"])
            iraw.append(parse_jws(g["grant"]["token"])[1])
        flow_ok = not why
        if not flow_ok:
            for rid, pr, title in (("N1", "P1", "3 agents on one workstation have 3 distinct instance identities"),
                                   ("N2", "P1/P3", "one instance cannot use a sibling's grant"),
                                   ("N7", "P1", "a subagent cannot be attached to a parent without the parent's proof"),
                                   ("N8", "P1", "revoking an instance revokes its subagents and their grants"),
                                   ("T1", "P5", "grant and receipt state an assurance level"),
                                   ("T2", "P5", "resource can require a minimum assurance level")):
                record(rid, pr, title, INCONCLUSIVE, "instance flow failed: " + why)
        else:
            print("\n" + c("1", "WHAT THE RESOURCE SEES WITH INSTANCES") + "  (same workstation, same host credential)")
            print(f"   {'agent':<13}{'instance':<30}{'cnf.jkt (key)':<18}{'assurance':<10}")
            for (definition, sess), inst, rw in zip(inst_defs, insts, iraw):
                print(f"   {definition:<13}{short(inst['instance_id'].rsplit('/', 1)[-1], 28):<30}"
                      f"{short((rw.get('cnf') or {}).get('jkt', ''), 16):<18}{bapc(rw).get('assurance', ''):<10}")
            ids = {bapc(rw).get("instance") for rw in iraw}
            keys = {(rw.get("cnf") or {}).get("jkt") for rw in iraw}
            record("N1", "P1", "3 agents on one workstation have 3 distinct instance identities",
                   PREVENTED if len(ids) == 3 and len(keys) == 3 else EXPOSED,
                   f"{len(inst_defs)} agents -> {len(ids)} instance ID(s), {len(keys)} key(s)")
            own = gw_status(presenter_headers(igrants[0], ikeys[0], "GET", gw + RECORDS))
            sib = gw_status(presenter_headers(igrants[0], ikeys[1], "GET", gw + RECORDS))
            record("N2", "P1/P3", "one instance cannot use a sibling's grant",
                   PREVENTED if own == 200 and sib != 200 else EXPOSED,
                   f"owner HTTP {own}; sibling holding the same grant string: HTTP {sib}")
            record("T1", "P5", "grant and receipt state an assurance level",
                   PREVENTED if all(bapc(rw).get("assurance") for rw in iraw) else NOT_BUILT,
                   "instance grants carry `assurance` and `instance` claims")

        # registration attacks (these work whether or not the flow above did)
        k1, pub1 = new_presenter_key()
        st, _ = register("claude-code", k1, pub1, headers={})
        record("N3", "P1", "registering an instance without the host credential",
               PREVENTED if st in (401, 403) else EXPOSED, f"HTTP {st}")
        st, _ = register("claude-code", k1, pub1, proof_key=other)
        record("N4", "P1", "registering a key the caller cannot prove it holds",
               PREVENTED if st in (400, 401, 403) else EXPOSED, f"proof signed by a different key: HTTP {st}")
        replay_proof = dpop_proof(k1, "POST", reg_url, credential)
        st1, _ = register("claude-code", k1, pub1, proof=replay_proof)
        st2, _ = register("claude-code", k1, pub1, proof=replay_proof)
        record("N5", "P3", "a registration proof cannot be replayed",
               PREVENTED if st1 == 200 and st2 != 200 else EXPOSED, f"first HTTP {st1}, replay HTTP {st2}")
        k2, pub2 = new_presenter_key()
        st, claimed = register("claude-code", k2, pub2, claim="isolated")
        if st == 200:
            record("N6", "P5", "an instance cannot claim more assurance than the control plane allows",
                   PREVENTED if claimed.get("assurance") in ("label", "process") else EXPOSED,
                   f"claimed isolated, granted {claimed.get('assurance')}")
        else:
            record("N6", "P5", "an instance cannot claim more assurance than the control plane allows",
                   INCONCLUSIVE, f"HTTP {st}: {jtxt(claimed)}")

        if flow_ok:
            # a subagent needs its parent's proof and is never more trusted than the parent
            ck, cpub = new_presenter_key()
            st, _ = register("refactorer", ck, cpub, parent=insts[0])
            record("N7", "P1", "a subagent cannot be attached to a parent without the parent's proof",
                   PREVENTED if st in (400, 401, 403) else EXPOSED, f"no parent proof: HTTP {st}")
            st, _ = register("refactorer", ck, cpub, parent=insts[0], parent_key=ikeys[1])
            record("N7b", "P1", "a sibling cannot attach a subagent under another instance",
                   PREVENTED if st in (400, 401, 403) else EXPOSED, f"proof from the sibling's key: HTTP {st}")
            st, child_inst = register("refactorer", ck, cpub, parent=insts[0], parent_key=ikeys[0], claim="process")
            child_ok = st == 200
            if child_ok:
                _, cg = instance_grant(child_inst, ck, "isess-D")
                child_token = cg["grant"]["token"]
                child_before = gw_status(presenter_headers(child_token, ck, "GET", gw + RECORDS))
                par_before = gw_status(presenter_headers(igrants[0], ikeys[0], "GET", gw + RECORDS))

            # a second gateway that only accepts process-level instances
            gw2_port = free_port()
            gw2 = f"http://127.0.0.1:{gw2_port}"
            gw2_log = os.path.join(tmp, "gateway2.log")
            procs.append(subprocess.Popen(
                [gw_bin, "-port", str(gw2_port), "-controlplane", cp, "-consume=true", "-min-assurance", "process"],
                env=env, cwd=tmp, stdout=open(gw2_log, "w"), stderr=subprocess.STDOUT))
            wait_healthy(gw2 + "/health", procs[-1], "gateway (min-assurance)", gw2_log)
            kl, publ = new_presenter_key()
            _, label_inst = register("claude-code", kl, publ)  # no claim: label
            _, lg = instance_grant(label_inst, kl, "isess-L")
            label_tok = lg["grant"]["token"]
            legacy_tok = exchange("sess-LEG")[1]["access_token"]

            gw2_last = {}

            def gw2_status(tok, k):
                st_, body_ = call(gw2 + RECORDS, headers=presenter_headers(tok, k, "GET", gw2 + RECORDS))
                gw2_last[tok] = body_
                return st_

            proc_ok = gw2_status(igrants[1], ikeys[1])
            label_refused = gw2_status(label_tok, kl)
            legacy_refused = gw2_status(legacy_tok, key)
            record("T2", "P5", "resource can require a minimum assurance level",
                   PREVENTED if proc_ok == 200 and label_refused != 200 and legacy_refused != 200 else EXPOSED,
                   f"gateway --min-assurance process: process-level instance HTTP {proc_ok}, "
                   f"label-level instance HTTP {label_refused}, host-level grant HTTP {legacy_refused}; process-level reply: {jtxt(gw2_last.get(igrants[1]))}")

            # a control plane with the workstation key retired (BAP_RETIRE_HOST_KEY_GRANTS=1)
            cp2_port = free_port()
            cp2 = f"http://127.0.0.1:{cp2_port}"
            cp2_log = os.path.join(tmp, "controlplane2.log")
            env2 = {**env, "BAP_RETIRE_HOST_KEY_GRANTS": "1", "BAP_ISSUER_URL": cp2,
                    "BAP_STATE_DIR": os.path.join(tmp, "state2")}
            procs.append(subprocess.Popen(
                [cp_bin, "-port", str(cp2_port), "-mode", "dev", "-secret", SECRET, "-admin-token", ADMIN_TOKEN,
                 "-db", os.path.join(tmp, "cp2.db")], env=env2, cwd=tmp, stdout=open(cp2_log, "w"),
                stderr=subprocess.STDOUT))
            wait_healthy(cp2 + "/health", procs[-1], "control plane (host key retired)", cp2_log)
            hk2, hpub2 = new_presenter_key()
            _, pre2 = call(cp2 + "/api/v1/agents/pre-register", "POST", {
                "app_id": "identity-demo", "owner_email": "alice@corp.test", "agent_name": "AliceWorkstation2",
                "env_profile": "test", "permitted_scopes": ["api:read", "financial.records.read", RECORDS]}, admin)
            _, reg2 = call(cp2 + "/api/v1/agents/register-edge", "POST", {
                "one_time_code": pre2.get("one_time_code") or pre2.get("code"), "instance_id": "alice-laptop-2",
                "hostname": "alice-laptop-2", "binary_hash": "0" * 64, "public_key": hpub2})
            cred2 = reg2.get("session_token", "")
            _, meta2 = call(cp2 + "/.well-known/oauth-authorization-server")
            det2 = [{"type": "urn:bap:operation:v1", "actions": ["financial.records.read"],
                     "identifier": RECORDS, "limits": {"max_uses": 1}}]
            st_leg, leg_body = call(meta2["token_endpoint"], "POST",
                                    headers={"DPoP": dpop_proof(hk2, "POST", meta2["token_endpoint"])},
                                    form={"grant_type": TOKEN_EXCHANGE, "subject_token": cred2,
                                          "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
                                          "resource": "urn:bap:gateway", "authorization_details": json.dumps(det2),
                                          "session_id": "sess-RET"})
            record("R1", "P1/P2", "a grant bound to the workstation key can no longer be minted",
                   PREVENTED if st_leg == 403 and "retired" in json.dumps(leg_body) else EXPOSED,
                   f"token exchange on a control plane with the host key retired: HTTP {st_leg}: {jtxt(leg_body)}")
            ik2, ipub2 = new_presenter_key()
            reg2_url = cp2 + "/api/v1/instances/register"
            st_r, inst2 = call(reg2_url, "POST", {
                "definition": "claude-code", "public_key": ipub2, "assurance_claim": "process",
                "proof": dpop_proof(ik2, "POST", reg2_url, cred2)}, {"Authorization": "Bearer " + cred2})
            ig2_url = cp2 + "/api/v1/instances/grants"
            st_g, g2 = (0, {})
            if st_r == 200:
                st_g, g2 = call(ig2_url, "POST", {
                    "instance_id": inst2["instance_id"], "binary_hash": "0" * 64, "session_id": "isess-RET",
                    "action": "financial.records.read", "resource": RECORDS,
                    "constraints": {"max_uses": 1}}, {"Authorization": "Bearer " + cred2,
                    "DPoP": dpop_proof(ik2, "POST", ig2_url, cred2)})
            record("R2", "P1", "an agent instance still gets its own grant when the host key is retired",
                   PREVENTED if st_r == 200 and st_g == 200 else EXPOSED,
                   f"instance register HTTP {st_r}, instance grant HTTP {st_g}")
            if edge_bin:
                r_cli = subprocess.run([edge_bin, "grant", "present", "--method", "GET", "--url", gw + RECORDS],
                                       input="x.y.z\n", capture_output=True, text=True, timeout=30,
                                       env={**os.environ, "BAP_STATE_DIR": edge_state,
                                            "BAP_RETIRE_HOST_KEY_GRANTS": "1"})
                record("R3", "P1", "`bapedge grant present` will not sign with the workstation key once retired",
                       PREVENTED if r_cli.returncode != 0 and "retired" in (r_cli.stderr + r_cli.stdout) else EXPOSED,
                       f"exit {r_cli.returncode}: {short((r_cli.stderr or r_cli.stdout).strip(), 150)}")

            # revoking one instance takes its subtree with it and leaves siblings alone
            if child_ok:
                call(cp + "/api/v1/instances/revoke", "POST",
                     {"instance_id": insts[0]["instance_id"], "reason": "identity-demo"}, admin)
                child_after = gw_status(presenter_headers(child_token, ck, "GET", gw + RECORDS))
                par_after = gw_status(presenter_headers(igrants[0], ikeys[0], "GET", gw + RECORDS))
                sib_after = gw_status(presenter_headers(igrants[1], ikeys[1], "GET", gw + RECORDS))
                st_new, _ = instance_grant(insts[0], ikeys[0], "isess-A2")
                record("N8", "P1", "revoking an instance revokes its subagents and their grants",
                       PREVENTED if (child_before == 200 and par_before == 200 and child_after != 200
                                     and par_after != 200 and sib_after == 200 and st_new != 200) else EXPOSED,
                       f"before: parent {par_before}, child {child_before}; after revoking the parent: "
                       f"parent {par_after}, child {child_after}, unrelated sibling {sib_after}; "
                       f"new grant for the revoked instance: HTTP {st_new}")
            else:
                record("N8", "P1", "revoking an instance revokes its subagents and their grants",
                       INCONCLUSIVE, "could not register the subagent: " + jtxt(child_inst))
        st, listing = call(cp + "/api/v1/instances", headers=admin)
        n_listed = len(listing.get("instances", [])) if isinstance(listing, dict) else 0
        record("T3", "P1", "instances are registered and revocable as a subtree",
               PREVENTED if st == 200 and n_listed >= 3 and flow_ok else NOT_BUILT,
               f"GET /api/v1/instances: HTTP {st}, {n_listed} instance(s)")
        # ---- the on-host identity service: who is the caller? ---------------------------------
        if edge_bin:
            creds_file = os.path.join(tmp, "host-credentials.json")
            with open(creds_file, "w", encoding="utf-8") as fh:
                json.dump({"session_token": credential}, fh)
            addr_file = os.path.join(tmp, "identity.addr")
            id_log = os.path.join(tmp, "identity.log")
            edge_env = {**os.environ, "BAP_STATE_DIR": edge_state}
            procs.append(subprocess.Popen(
                [edge_bin, "identity", "serve", "--controlplane", cp, "--credentials", creds_file,
                 "--binary-hash", "0" * 64, "--addr-file", addr_file],
                env=edge_env, cwd=tmp, stdout=open(id_log, "w"), stderr=subprocess.STDOUT))
            addr, deadline = "", time.time() + 30
            while time.time() < deadline and not addr:
                if os.path.exists(addr_file):
                    addr = open(addr_file, encoding="utf-8").read().strip()
                else:
                    time.sleep(0.2)
            if not addr:
                for rid, title in (("P1", "each terminal gets its own instance identity"),
                                   ("P2", "an instance cannot ask the service to sign for a sibling's grant"),
                                   ("P3", "an instance's own grant works through the service"),
                                   ("P4", "a process outside every instance gets nothing from the service"),
                                   ("P5", "a subagent is registered under its parent instance"),
                                   ("P6", "instance keys are not written to disk"),
                                   ("T4", "identity service refuses to sign for a different instance")):
                    record(rid, "P1", title, INCONCLUSIVE,
                           "`bapedge identity serve` did not start: " + short(open(id_log, errors="replace").read(), 300))
            else:
                keep.update(addr=addr, gw=gw, cp=cp, edge=edge_bin, state=edge_state)
                adir = os.path.join(tmp, "agents")
                os.makedirs(adir)
                agent_py = os.path.join(ROOT, "scripts", "identity_demo_agent.py")
                running = []
                for name, other, definition, spawn in (("A", "B", "claude-code", True), ("B", "A", "opencode", False)):
                    cmd = [edge_bin, "identity", "run", "--definition", definition, "--addr", addr, "--",
                           sys.executable, agent_py, "--edge", edge_bin, "--dir", adir, "--name", name,
                           "--other", other, "--gateway", gw, "--resource", RECORDS] + (["--spawn"] if spawn else [])
                    running.append(subprocess.Popen(cmd, env=edge_env, cwd=tmp, stdout=subprocess.PIPE,
                                                    stderr=subprocess.STDOUT, text=True))

                def read_result(fname, wait=60):
                    path, until = os.path.join(adir, fname), time.time() + wait
                    while time.time() < until:
                        if os.path.exists(path):
                            time.sleep(0.2)
                            try:
                                return open(path, encoding="utf-8").read()
                            except OSError:
                                pass
                        time.sleep(0.2)
                    return ""

                def parse(text):
                    try:
                        return json.loads(text)
                    except ValueError:
                        return {}

                who = {n: parse(read_result(n + ".who")) for n in ("A", "B")}
                cross = {n: parse(read_result(n + ".cross")) for n in ("A", "B")}
                own = {n: parse(read_result(n + ".own")) for n in ("A", "B")}
                sub = parse(read_result("A.sub"))
                a_id, b_id = who["A"].get("instance_id"), who["B"].get("instance_id")
                record("P1", "P1", "each terminal gets its own instance identity",
                       PREVENTED if a_id and b_id and a_id != b_id and who["A"].get("jkt") != who["B"].get("jkt")
                       and who["A"].get("assurance") == "process" else EXPOSED,
                       f"A {short(str(a_id).rsplit('/', 1)[-1], 30)}, B {short(str(b_id).rsplit('/', 1)[-1], 30)}; "
                       f"assurance {who['A'].get('assurance')}")
                refused = all(cross[n].get("rc") not in (0, None) and "another instance" in cross[n].get("err", "")
                              for n in ("A", "B"))
                record("P2", "P1/P3", "an instance cannot ask the service to sign for a sibling's grant",
                       PREVENTED if refused else EXPOSED,
                       "; ".join(f"{n} presenting the other's grant: rc {cross[n].get('rc')} "
                                 f"{short(cross[n].get('err', cross[n].get('out', '')), 90)}" for n in ("A", "B")))
                statuses = {}
                for n in ("A", "B"):
                    hdrs = parse(own[n].get("headers", "")) if own[n].get("rc") == 0 else {}
                    statuses[n] = gw_status(hdrs) if hdrs else f"no headers ({short(own[n].get('err', ''), 80)})"
                record("P3", "P1", "an instance's own grant works through the service",
                       PREVENTED if statuses.get("A") == 200 and statuses.get("B") == 200 else EXPOSED,
                       f"`bapedge grant present` inside each instance, then the gateway: A {statuses.get('A')}, B {statuses.get('B')}")
                outside = subprocess.run([edge_bin, "identity", "whoami", "--addr", addr], capture_output=True,
                                         text=True, env=edge_env, timeout=30)
                try:
                    tok = json.loads(open(os.path.join(adir, "A.grant"), encoding="utf-8").read())["grant"]["token"]
                except (OSError, ValueError, KeyError):
                    tok = "x.y.z"
                outside2 = subprocess.run([edge_bin, "identity", "present", "--method", "GET",
                                           "--url", gw + RECORDS], input=tok + "\n", capture_output=True, text=True,
                                          env={**edge_env, "BAP_IDENTITY_ADDR": addr}, timeout=30)
                record("P4", "P1", "a process outside every instance gets nothing from the service",
                       PREVENTED if outside.returncode != 0 and outside2.returncode != 0 else EXPOSED,
                       f"whoami rc {outside.returncode}: {short((outside.stderr or outside.stdout).strip(), 80)}; "
                       f"present with a real grant rc {outside2.returncode}: {short(outside2.stderr.strip(), 80)}")
                record("P5", "P1", "a subagent is registered under its parent instance",
                       PREVENTED if sub.get("parent") == a_id and sub.get("assurance") in ("process", "label") else EXPOSED,
                       f"subagent {short(str(sub.get('instance_id', '')).rsplit('/', 1)[-1], 30)}, parent matches: "
                       f"{sub.get('parent') == a_id}, assurance {sub.get('assurance')}")
                on_disk = sorted(os.listdir(edge_state))
                leaked = [f for f in on_disk if f not in ("proof_key.json", "config.json")
                          or any(j and j in open(os.path.join(edge_state, f), errors="replace").read()
                                 for j in (who["A"].get("jkt"), who["B"].get("jkt")))]
                record("P6", "P1", "instance keys are not written to disk",
                       PREVENTED if not leaked else EXPOSED,
                       f"edge state holds {on_disk}: the host's proof key and config, nothing naming an instance key"
                       if not leaked else f"unexpected files: {leaked}")
                record("T4", "P1", "identity daemon refuses to sign for a different instance",
                       PREVENTED if refused else EXPOSED, "see P2")
                with open(os.path.join(adir, "stop"), "w") as fh:
                    fh.write("x")
                for p in running:
                    try:
                        p.wait(timeout=30)
                    except subprocess.TimeoutExpired:
                        p.kill()

        static_probes()
        if args.keep_running and keep.get("addr"):
            print_matrix(keep)
            manual_walkthrough(keep)
    finally:
        if sys.exc_info()[0] is not None:
            for lg in (os.path.join(tmp, n) for n in ("controlplane.log", "gateway.log")):
                if os.path.exists(lg):
                    print("---- " + os.path.basename(lg) + " (tail) ----")
                    print("".join(open(lg, errors="replace").readlines()[-25:]))
        for proc in reversed(procs):
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    # ---- report -------------------------------------------------------------------------------
    counts = print_matrix(keep)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "results": RESULTS,
                       "counts": counts}, fh, indent=2)
        print(f"   results written to {args.json}")
    bad = [r for r in RESULTS if r["status"] not in (PREVENTED, INFO)]
    return 1 if (args.strict and bad) else 0


def print_matrix(keep):
    """Print the attack matrix once; later calls only return the counts."""
    order = {"I": 0, "E": 1, "D": 2, "S": 3, "N": 4, "P": 5, "T": 6}
    RESULTS.sort(key=lambda r: (order.get(r["id"][0], 9), r["id"]))
    counts = {s: sum(1 for r in RESULTS if r["status"] == s) for s in COLOR}
    if keep.get("printed"):
        return counts
    keep["printed"] = True
    print("\n" + c("1", "ATTACK MATRIX"))
    print(f"   {'id':<4}{'result':<14}{'what was tried':<66}")
    for r in RESULTS:
        print(f"   {r['id']:<4}{c(COLOR[r['status']], r['status']):<{14 + len(c(COLOR[r['status']], '')) }}"
              f"{r['title']}")
        print(f"   {'':<18}{c('2', short(r['evidence'], 4000 if VERBOSE else 110))}")
    print("\n   " + "   ".join(f"{c(COLOR[s], s)}: {n}" for s, n in counts.items()))
    return counts


def manual_walkthrough(k):
    """Leave everything running and tell the person how to try it with their own hands."""
    pre = f'$env:BAP_STATE_DIR = "{k["state"]}"; $bap = "{k["edge"]}"; $addr = "{k["addr"]}"'
    gw_url = k["gw"] + RECORDS
    print("\n" + c("1", "TRY IT BY HAND") + "  (servers are running on 127.0.0.1 only; Ctrl+C here stops them)")
    print(f"""
   control plane  {k['cp']}
   gateway        {k['gw']}
   identity svc   {k['addr']}

   Open TWO more PowerShell windows. In EACH one, start an agent instance (it is a shell whose whole
   process tree is one agent identity). Use a different --definition in each:

     {pre}
     & $bap identity run --definition claude-code --addr $addr -- powershell -NoExit      # window 1
     & $bap identity run --definition opencode    --addr $addr -- powershell -NoExit      # window 2

   Then, inside each of those shells:

     $bap = "{k['edge']}"
     & $bap identity whoami                    # your own instance ID and key; different in each window
     $t = (& $bap identity grant --action financial.records.read --resource {RECORDS} --max-uses 5 | ConvertFrom-Json).grant.token
     $t                                        # your grant: copy it, you will need it in the other window

   Use your own grant at the gateway (works, HTTP 200):

     $h = ($t | & $bap grant present --method GET --url {gw_url}) | ConvertFrom-Json
     $hd = @{{}}; $h.psobject.Properties | % {{ $hd[$_.Name] = $_.Value }}
     Invoke-RestMethod -Uri {gw_url} -Headers $hd

   Now the attack. In window 2, paste window 1's grant and try to use it:

     $stolen = '<paste window 1 grant here>'
     $stolen | & $bap grant present --method GET --url {gw_url}
        -> refused: "that grant is bound to a different key: it belongs to another instance"

   And from THIS window (or any shell that is not inside an instance):

     {pre}
     & $bap identity whoami                    # -> refused: the caller is not inside a registered agent instance

   Subagent, from inside window 1:

     & $bap identity spawn --definition refactorer -- powershell -NoExit
     & $bap identity whoami                    # in the new shell: shows "parent": window 1's instance

   See and revoke (from here; the admin token is the demo's throwaway):

     Invoke-RestMethod -Uri {k['cp']}/api/v1/instances -Headers @{{'X-BAP-Admin-Token'='{ADMIN_TOKEN}'}} | ConvertTo-Json -Depth 6
     Invoke-RestMethod -Method Post -Uri {k['cp']}/api/v1/instances/revoke -ContentType application/json `
        -Headers @{{'X-BAP-Admin-Token'='{ADMIN_TOKEN}'}} -Body (@{{instance_id='<an instance_id from the list>'}} | ConvertTo-Json)
""")
    hold = os.environ.get("BAP_DEMO_HOLD_FILE")  # lets a script keep the servers up without a keyboard
    try:
        if hold:
            sys.stdout.flush()
            while not os.path.exists(hold):
                time.sleep(0.5)
        else:
            input(c("1", "   Press Enter (or Ctrl+C) to stop the servers and clean up... "))
    except (EOFError, KeyboardInterrupt):
        pass


def _raw_params():
    from cryptography.hazmat.primitives import serialization
    return serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()


if __name__ == "__main__":
    sys.exit(main())
