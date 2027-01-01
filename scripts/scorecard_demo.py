#!/usr/bin/env python3
"""Run the Security Assurance checks against a throwaway BAP deployment and record what happened.

Starts a test orders API, a control plane and a gateway, registers agents, and tries what each
requirement says must work and what it says must be refused. The results go to the control plane,
which decides from its own log what may be called verified.

Usage:  python scripts/scorecard_demo.py [--keep-open] [--publish URL]
        --publish also posts the run to another control plane, using BAP_ADMIN_TOKEN.
"""
import argparse
import collections
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import grant_demo as g  # noqa: E402  (also puts tests/ on the path)
import codex_api_demo as cx  # noqa: E402
import _instance  # noqa: E402
from _presenter import dpop_proof, new_presenter_key, presenter_headers, token_claims  # noqa: E402

RIG = "test orders API, gateway and control plane started by scorecard_demo.py"
ORDER = "/orders/1001"
OTHER_ORDER = "/orders/1002"

Agent = collections.namedtuple("Agent", "id key public")
Grant = collections.namedtuple("Grant", "token id holder")
Use = collections.namedtuple("Use", "status delivered sent")


class Orders(cx.OrdersAPI):
    """The test API, which also keeps the grant ID the gateway told it about."""
    grant_ids = []

    def handle_any(self):
        if self.headers.get("Authorization") == "Bearer " + cx.BACKEND_TOKEN:
            Orders.grant_ids.append(self.headers.get("X-BAP-Verified-Grant"))
        super().handle_any()

    do_GET = do_POST = do_DELETE = handle_any


def need(ok, what):
    if not ok:
        raise RuntimeError(what)


def refused(use):
    """Refused means the answer was a refusal AND the request never reached the test API."""
    return use.status in (401, 403) and not use.delivered


class Rig:
    def __init__(self, cp, gw, orders, admin, credential, host_agent):
        self.cp, self.gw, self.orders = cp, gw, orders
        self.admin, self.cred, self.host_agent = admin, credential, host_agent

    def agent(self, kind="orders-agent"):
        st, inst, key = _instance.register(self.cp, self.cred, kind)
        need(st == 200, f"registering an agent: HTTP {st} {inst}")
        return Agent(inst["instance_id"], key, "")

    def register_child(self, parent):
        return _instance.register_child(self.cp, self.cred, parent.id, parent.key, definition="orders-subagent")

    def child(self, parent):
        st, inst, key, public = self.register_child(parent)
        need(st == 200, f"registering a subagent: HTTP {st} {inst}")
        return Agent(inst["instance_id"], key, public)

    def ask(self, agent, action="orders.read", resource=ORDER):
        url = self.cp + "/api/v1/instances/grants"
        body = {"instance_id": agent.id, "binary_hash": "0" * 64, "session_id": "scorecard-" + agent.id[-16:],
                "action": action, "resource": resource}
        return _instance._post(url, body, {"Authorization": "Bearer " + self.cred,
                                           "DPoP": dpop_proof(agent.key, "POST", url, self.cred)})

    def grant(self, agent, resource=ORDER):
        st, out = self.ask(agent, resource=resource)
        need(st == 200, f"asking for a grant: HTTP {st} {out}")
        return Grant(out["grant"]["token"], out["grant"]["grant_id"], agent)

    def delegate(self, parent, child, **request):
        url = self.cp + "/api/v1/grants/delegate"
        body = {**request, "parent_token": parent.token, "child_agent_id": self.host_agent,
                "child_instance": child.id, "child_public_key": child.public,
                "child_proof": dpop_proof(child.key, "POST", url, parent.token)}
        return _instance._post(url, body, {"DPoP": dpop_proof(parent.holder.key, "POST", url, parent.token)})

    def delegated(self, parent, **request):
        """A new subagent of parent's holder, with a grant handed down from parent."""
        return self.hand_down(parent, self.child(parent.holder), **request)

    def hand_down(self, parent, child, **request):
        st, out = self.delegate(parent, child, **request)
        need(st == 200, f"delegating: HTTP {st} {out}")
        return Grant(out["token"], out["grant_id"], child)

    def use(self, grant, path=ORDER, key=None, extra=None):
        """Presents the grant at the gateway, signed with its holder's key unless told otherwise."""
        url = self.gw + path
        headers = presenter_headers(grant.token, key or grant.holder.key, "GET", url)
        headers.update(extra or {})
        return self.send(url, headers)

    def send(self, url, headers):
        before = len(Orders.reached)
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=15) as resp:
                status = resp.status
        except urllib.error.HTTPError as err:
            status = err.code
        return Use(status, len(Orders.reached) > before, url + "\n" + json.dumps(headers))

    def revoke(self, agent):
        st, out = g.call(self.cp + "/api/v1/instances/revoke", "POST",
                         {"instance_id": agent.id, "reason": "scorecard"}, self.admin)
        need(st == 200, f"revoking: HTTP {st} {out}")


# Each check returns (passed, what was seen, evidence), and may add how many milliseconds it measured.

def cites(*grants):
    return [{"grant_id": x.id} for x in grants]


def asked(agent, action, resource):
    return [{"instance_id": agent.id, "action": action, "resource": resource}]


def agent_distinct_identity(rig):
    a, b = rig.grant(rig.agent()), rig.grant(rig.agent())
    return (a.holder.id != b.holder.id, "two agents, two instance IDs",
            [{"grant_id": x.id, "instance_id": x.holder.id} for x in (a, b)])


def no_grant_without_rule(rig):
    a = rig.agent()
    rig.grant(a)  # what the rules do allow is granted, so the refusal below is the missing rule
    st, _ = rig.ask(a, "orders.refund")
    return st == 403, f"asking to refund with no rule: HTTP {st}", asked(a, "orders.refund", ORDER)


def used_once(rig):
    grant = rig.grant(rig.agent())
    first, again = rig.use(grant), rig.use(grant)
    return (first.status == 200 and first.delivered and refused(again),
            f"first use HTTP {first.status}, second use HTTP {again.status}", cites(grant))


def grant_expires_within_5m(rig):
    grant = rig.grant(rig.agent())
    claims = token_claims(grant.token)
    lasts = claims["exp"] - claims["iat"]
    return lasts <= 300, f"the grant lasts {lasts} seconds", cites(grant)


def copied_grant_refused(rig):
    grant = rig.grant(rig.agent())
    thief = rig.use(grant, key=new_presenter_key()[0])
    owner = rig.use(grant)
    return (refused(thief) and owner.status == 200,
            f"another key: HTTP {thief.status}; then the owner: HTTP {owner.status}", cites(grant))


def grant_for_one_record(rig):
    grant = rig.grant(rig.agent())
    other = rig.use(grant, OTHER_ORDER)
    own = rig.use(grant)
    return (refused(other) and own.status == 200,
            f"another record: HTTP {other.status}; its own record: HTTP {own.status}", cites(grant))


def direct_call_refused(rig):
    st, _ = g.call(rig.orders + ORDER)
    return st == 401, f"the test API without its secret: HTTP {st}", []


def works(rig, grant):
    """A refusal only means something where the same access works."""
    use = rig.use(grant)
    need(use.status == 200 and use.delivered, f"the call that should work was not let through: HTTP {use.status}")


def no_grant_refused(rig):
    works(rig, rig.grant(rig.agent()))
    bare = rig.send(rig.gw + ORDER, {})
    return refused(bare), f"the gateway with no grant: HTTP {bare.status}", []


def revoke_stops_issued_grant(rig):
    a = rig.agent()
    works(rig, rig.grant(a))
    grant = rig.grant(a)
    start = time.monotonic()
    rig.revoke(a)
    after = rig.use(grant)
    ms = max(1, round((time.monotonic() - start) * 1000))
    return refused(after), f"first use after revoking: HTTP {after.status}", cites(grant), ms


def revoke_stops_new_grants(rig):
    a = rig.agent()
    rig.grant(a)
    rig.revoke(a)
    st, _ = rig.ask(a)
    return st == 403, f"the revoked agent asks again: HTTP {st}", asked(a, "orders.read", ORDER)


def revoke_stops_subagents(rig):
    parent = rig.agent()
    child = rig.child(parent)
    # Each from its own parent grant: a subagent's use is also a use of the grant it came from.
    first, held = rig.hand_down(rig.grant(parent), child), rig.hand_down(rig.grant(parent), child)
    works(rig, first)
    rig.revoke(parent)
    after = rig.use(held)
    return refused(after), f"the subagent's grant after its parent was revoked: HTTP {after.status}", cites(held)


def resource_receives_grant_id(rig, extra=None):
    grant = rig.grant(rig.agent())
    use = rig.use(grant, extra=extra)
    seen = Orders.grant_ids[-1] if use.delivered else None
    return (use.status == 200 and seen == grant.id,
            f"HTTP {use.status}; the API was told {seen} for grant {grant.id}", cites(grant))


def forged_grant_header_replaced(rig):
    return resource_receives_grant_id(rig, extra={"X-BAP-Verified-Grant": "forged"})


def call_without_api_secret(rig):
    grant = rig.grant(rig.agent())
    use = rig.use(grant)
    held = cx.BACKEND_TOKEN in use.sent
    return (use.status == 200 and use.delivered and not held,
            f"HTTP {use.status}; the agent's request " + ("held" if held else "did not hold") + " the API's secret", cites(grant))


def chain(rig, hops):
    """A root grant handed down hops times. Returns the last grant."""
    grant = rig.grant(rig.agent())
    for _ in range(hops):
        grant = rig.delegated(grant)
    return grant


def three_hops_allowed(rig):
    grant = chain(rig, 3)
    use = rig.use(grant)
    return use.status == 200 and use.delivered, f"the third subagent's call: HTTP {use.status}", cites(grant)


def fourth_hop_refused(rig):
    grant = chain(rig, 3)
    st, body, _, _ = rig.register_child(grant.holder)
    return st != 200 and "too deep" in json.dumps(body), f"a fourth subagent: HTTP {st} {body.get('error', '')}", []


def cannot_widen(rig, action, resource):
    # Grant rules are checked first, up the whole chain. orders-lead may refund, so what refuses here
    # is that the grant handed down only reads.
    parent = rig.grant(rig.agent("orders-lead"))
    child = rig.child(parent.holder)
    st, out = rig.delegate(parent, child, action=action, resource=resource)
    return (st == 403 and out.get("error") == "PrivilegeEscalationBlocked",
            f"delegating {action} on {resource}: HTTP {st} {out.get('error', '')}", asked(child, action, resource))


def child_cannot_widen_action(rig):
    return cannot_widen(rig, "orders.refund", ORDER)


def child_cannot_widen_resource(rig):
    return cannot_widen(rig, "orders.read", "/orders/*")


def child_expiry_not_later(rig):
    parent = rig.grant(rig.agent())
    child = rig.delegated(parent, ttl_minutes=60)
    mine, theirs = token_claims(child.token)["exp"], token_claims(parent.token)["exp"]
    return mine <= theirs, f"asked for 60 minutes; ends {theirs - mine} seconds before the parent's", cites(child, parent)


def child_shares_use_budget(rig):
    parent = rig.grant(rig.agent())
    child = rig.delegated(parent)
    first = rig.use(child)
    after = rig.use(parent)
    return (first.status == 200 and refused(after),
            f"the subagent's use: HTTP {first.status}; then the parent's: HTTP {after.status}", cites(parent))


CHECKS = {
    "agent-distinct-identity": agent_distinct_identity,
    "no-grant-without-rule": no_grant_without_rule,
    "grant-single-use": used_once,
    "grant-expires-within-5m": grant_expires_within_5m,
    "copied-grant-refused": copied_grant_refused,
    "replayed-grant-refused": used_once,
    "grant-for-one-record": grant_for_one_record,
    "direct-call-refused": direct_call_refused,
    "no-grant-refused": no_grant_refused,
    "revoke-stops-issued-grant": revoke_stops_issued_grant,
    "revoke-stops-new-grants": revoke_stops_new_grants,
    "revoke-stops-subagents": revoke_stops_subagents,
    "resource-receives-grant-id": resource_receives_grant_id,
    "forged-grant-header-replaced": forged_grant_header_replaced,
    "call-without-api-secret": call_without_api_secret,
    "three-hops-allowed": three_hops_allowed,
    "fourth-hop-refused": fourth_hop_refused,
    "child-cannot-widen-action": child_cannot_widen_action,
    "child-cannot-widen-resource": child_cannot_widen_resource,
    "child-expiry-not-later": child_expiry_not_later,
    "child-shares-use-budget": child_shares_use_budget,
}


def run_checks(rig):
    results = []
    for name, check in CHECKS.items():
        try:
            passed, detail, evidence, *ms = check(rig)
        except Exception as exc:
            passed, detail, evidence, ms = False, f"{type(exc).__name__}: {exc}", [], []
        print(f"  [{'PASS' if passed else 'FAIL'}] {name}: {detail}", flush=True)
        results.append({"check": name, "passed": bool(passed), "detail": detail[:300], "evidence": evidence,
                        **({"ms": ms[0]} if ms else {})})
    return results


def publish(url, token, run):
    st, out = g.call(url.rstrip("/") + "/api/v1/assurance/runs", "POST", run, {"X-BAP-Admin-Token": token})
    need(st == 201, f"recording the run at {url}: HTTP {st} {out}")


def start_deployment(tmp, procs):
    """Starts the test API, control plane and gateway, and enrolls one host. Returns (rig, api server)."""
    bin_dir = os.path.join(g.ROOT, ".grant-demo", "bin")
    os.makedirs(bin_dir, exist_ok=True)
    g.build_binaries(bin_dir)

    api = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Orders)
    threading.Thread(target=api.serve_forever, daemon=True).start()
    orders = f"http://127.0.0.1:{api.server_address[1]}"
    apis_file = os.path.join(tmp, "apis.json")
    with open(apis_file, "w", encoding="utf-8") as fh:
        json.dump({"apis": [{**cx.APIS["apis"][0], "url": orders}]}, fh)

    cp_port, gw_port = g.free_port(), g.free_port()
    cp, gw = f"http://127.0.0.1:{cp_port}", f"http://127.0.0.1:{gw_port}"
    clean = {k: v for k, v in os.environ.items() if not k.upper().startswith("BAP_")}
    env = {**clean, "BAP_GRANT_AUDIENCE": gw, "BAP_GATEWAY_URL": gw, "BAP_SECRET_KEY": g.SECRET, "BAP_ADMIN_TOKEN": g.ADMIN_TOKEN, "BAP_GATEWAY_TOKEN": g.GATEWAY_TOKEN,
           "BAP_TELEMETRY_TOKEN": g.TELEMETRY_TOKEN, "BAP_STATE_DIR": os.path.join(tmp, "state"),
           "BAP_ISSUER_URL": cp, "BAP_ENFORCEMENT_MODE": "enforce"}

    def start(name, url, cmd, child_env):
        path = os.path.join(tmp, name + ".log")
        procs.append(subprocess.Popen(cmd, env=child_env, cwd=tmp, stdin=subprocess.DEVNULL,
                                      stdout=open(path, "w"), stderr=subprocess.STDOUT))
        g.wait_healthy(url + "/health", procs[-1], name, path)

    start("controlplane", cp, [os.path.join(bin_dir, "bapcontrolplane" + g.EXE), "-port", str(cp_port), "-mode", "dev",
                               "-secret", g.SECRET, "-admin-token", g.ADMIN_TOKEN, "-db", os.path.join(tmp, "cp.db")], env)
    # Only the gateway is given the orders API's credential.
    start("gateway", gw, [os.path.join(bin_dir, "bapgateway" + g.EXE), "-port", str(gw_port), "--host", "127.0.0.1", "--public-url", gw, "--audience", gw, "-controlplane", cp,
                          "-consume=true", "-apis", apis_file], {**env, "ORDERS_API_TOKEN": cx.BACKEND_TOKEN})

    admin = {"X-BAP-Admin-Token": g.ADMIN_TOKEN}
    st, pre = g.call(cp + "/api/v1/agents/pre-register", "POST", {
        "app_id": "scorecard", "owner_email": "alice@corp.test", "agent_name": "Scorecard", "env_profile": "test",
        "permitted_scopes": ["orders.*", "/orders*"]}, admin)
    need(st == 201, f"pre-register: HTTP {st} {pre}")
    _, public = new_presenter_key()
    st, reg = g.call(cp + "/api/v1/agents/register-edge", "POST", {
        "one_time_code": pre.get("one_time_code") or pre.get("code"), "instance_id": "scorecard-ws",
        "hostname": "scorecard", "binary_hash": "0" * 64, "public_key": public})
    need(st == 200, f"register-edge: HTTP {st} {reg}")

    rules = [{"agent_type": kind, "action": action, "resource": "/orders/*", "months": 1} for kind, action in (
        ("orders-agent", "orders.read"), ("orders-lead", "orders.read"), ("orders-lead", "orders.refund"),
        ("orders-subagent", "orders.read"), ("orders-subagent", "orders.refund"))]
    st, out = g.call(cp + "/api/v1/admin/policy/settings", "POST", {"grant_rules": {"enforce": True, "rules": rules}}, admin)
    need(st == 200, f"grant rules: HTTP {st} {out}")
    return Rig(cp, gw, orders, admin, reg["session_token"], reg["agent_id"]), api


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--keep-open", action="store_true", help="leave the servers up to look at the page, until Enter")
    ap.add_argument("--publish", metavar="URL", help="also record the run at this control plane (needs BAP_ADMIN_TOKEN)")
    args = ap.parse_args()
    token = os.environ.get("BAP_ADMIN_TOKEN", "")
    if args.publish and not token:
        ap.error("--publish needs the other control plane's admin token in BAP_ADMIN_TOKEN")

    tmp = tempfile.mkdtemp(prefix="bap_scorecard_")
    procs, api, results, problem = [], None, [], ""
    try:
        rig, api = start_deployment(tmp, procs)
        results = run_checks(rig)
        st, report = g.call(rig.cp + "/api/v1/assurance", headers=rig.admin)
        need(st == 200, f"reading the release: HTTP {st} {report}")
        run = {"script": "scorecard_demo.py", "release": report["release"], "rig": RIG, "results": results}
        publish(rig.cp, g.ADMIN_TOKEN, run)
        if args.publish:
            publish(args.publish, token, run)
        if args.keep_open:
            print(f"\nSecurity Assurance: {rig.cp}/dashboard/v4/#assurance   (admin token: {g.ADMIN_TOKEN})")
            try:
                input("Press Enter (or Ctrl+C) to shut down...")
            except (EOFError, KeyboardInterrupt):
                pass
    except (Exception, SystemExit) as exc:
        problem = f"the run did not finish: {type(exc).__name__}: {exc}"
        print(problem)
    finally:
        for proc in reversed(procs):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if api:
            api.shutdown()
            api.server_close()
        shutil.rmtree(tmp, ignore_errors=True)

    passed = sum(r["passed"] for r in results)
    ok = not problem and len(results) == len(CHECKS) and passed == len(results)
    summary = f"RESULT: {'PASS' if ok else 'FAIL'}   {passed}/{len(CHECKS)} checks passed"
    print("\n" + summary)
    path = os.path.join(g.ROOT, "localonly-scorecard-report.txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join([time.strftime("%Y-%m-%d %H:%M:%S"), summary, problem] +
                           [f"{'PASS' if r['passed'] else 'FAIL'} {r['check']}: {r['detail']}" for r in results]) + "\n")
    print(f"Report saved to: {path}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
