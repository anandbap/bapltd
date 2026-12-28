#!/usr/bin/env python3
"""One demo agent for scripts/fleet_demo.py. No LLM: it picks work at random from fixed sets.

It enrolls its workstation, opens a session, registers itself as an agent instance with its own key,
and then works: one single-use grant per call, through the gateway. Now and then it misbehaves so the
dashboard has something to refuse. It reports each step to the launcher as one JSON line on stdout.
"""
import argparse
import datetime
import json
import os
import random
import sys
import time

# The work each kind of agent does: (resource, what) pairs its grant rules allow.
# Nobody is ever allowed to delete.
VERBS = {"orders": "refund", "invoices": "approve", "patients": "discharge", "tickets": "close",
         "deploys": "rollback"}
TYPES = {
    "support-bot": ("Customer Support", [("orders", "read"), ("orders", "refund"), ("tickets", "read"),
                                         ("tickets", "close")],
                    ["Investigate why a customer was charged twice", "Fix the late delivery complaint",
                     "Refund the damaged parcel", "Close out the weekend ticket queue"]),
    "billing-bot": ("Finance", [("invoices", "read"), ("invoices", "approve"), ("orders", "read")],
                    ["Reconcile the month end invoices", "Investigate a mismatched payment",
                     "Approve supplier invoices that match an order", "Report overdue accounts"]),
    "care-bot": ("Clinical Operations", [("patients", "read"), ("patients", "discharge")],
                 ["Prepare discharge paperwork", "Investigate a missing lab result",
                  "Document the ward handover", "Test the bed availability report"]),
    "release-bot": ("Engineering", [("deploys", "read"), ("deploys", "rollback"), ("tickets", "read")],
                    ["Roll back the failing release", "Investigate the error spike after deploy",
                     "Document the release notes", "Test the canary before rollout"]),
    "triage-bot": ("IT Service Desk", [("tickets", "read"), ("tickets", "close")],
                   ["Fix the duplicate password reset tickets", "Investigate the printer outage reports",
                    "Close stale access requests", "Document the recurring VPN fault"]),
}
FIRST = ["Aisha", "Bruno", "Chen", "Dalia", "Emeka", "Farah", "Goran", "Hana", "Ivo", "Jun", "Kavya", "Liam",
         "Mira", "Noor", "Omar"]
LAST = ["Abara", "Berg", "Costa", "Das", "Endo", "Fischer", "Garcia", "Haddad", "Ito", "Jansen", "Khan", "Lopez"]
MAX_AGENTS = len(FIRST) * len(LAST)


def plan_fleet(count, seed):
    """Who runs what. No two agents share a person, a host or a mission."""
    rng = random.Random(seed)
    people = rng.sample([f"{f}.{l}".lower() for f in FIRST for l in LAST], count)
    tickets = rng.sample(range(1000, 10000), count)
    kinds = list(TYPES)
    fleet = []
    for i, (person, ticket) in enumerate(zip(people, tickets)):
        kind = kinds[i % len(kinds)]
        fleet.append({"n": i, "type": kind, "person": person, "email": f"{person}@corp.test",
                      "host": f"lt-{person.replace('.', '-')}",
                      "mission": f"{rng.choice(TYPES[kind][2])} (CASE-{ticket})"})
    return fleet


def emit(kind, text, **more):
    print(json.dumps({"kind": kind, "text": text, **more}), flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--cp", required=True)
    ap.add_argument("--gw", required=True)
    ap.add_argument("--me", required=True, help="this agent's entry from plan_fleet, as JSON")
    ap.add_argument("--run", required=True, help="id of this demo run")
    args = ap.parse_args()
    me, cp, gw = json.loads(args.me), args.cp, args.gw

    import grant_demo as g  # puts tests/ on the path
    import _instance
    from _presenter import dpop_proof, new_presenter_key, presenter_headers

    # An agent is not an administrator: it asks, and waits for someone else to approve.
    _instance.ADMIN_TOKEN = ""
    rng = random.Random(f"{args.run}-{me['n']}")
    team, allowed, _ = TYPES[me["type"]]
    session_id = f"sess-fleet-{args.run}-{me['n']:03d}"

    def post(url, body, headers):
        try:
            return g.call(url, "POST", body, headers)
        except OSError as exc:
            return 0, {"error": str(exc)}

    # 1. The workstation enrolls with its one-time code and its own key.
    _, public_key = new_presenter_key()
    status, reg = post(cp + "/api/v1/agents/register-edge", {
        "one_time_code": os.environ["FLEET_OTC"], "instance_id": f"ws-{args.run}-{me['n']:03d}",
        "hostname": me["host"], "binary_hash": "0" * 64, "public_key": public_key}, {})
    if status != 200:
        sys.exit(f"enrollment failed: HTTP {status} {reg}")
    credential = reg["session_token"]
    bearer = {"Authorization": "Bearer " + credential}
    emit("enrolled", f"{me['host']} enrolled")

    # 2. A session: what this run is for.
    status, out = post(cp + "/api/v1/sessions/start", {
        "session_id": session_id, "app_id": me["type"], "agent_name": f"{me['type']} ({me['person']})",
        "hostname": me["host"], "client_pid": os.getpid(), "user_prompt": me["mission"]}, bearer)
    if status != 200:
        sys.exit(f"session start failed: HTTP {status} {out}")

    def heartbeat():
        # A silent session is closed after 15 minutes.
        post(cp + "/api/v1/sessions/heartbeat", {"session_id": session_id}, bearer)

    # 3. The agent registers as an instance with a key of its own. A new kind of agent waits for approval.
    def register(definition, waiting_text, make):
        said = False
        while True:
            try:
                status, inst, key = make()
            except OSError as exc:
                status, inst, key = 0, {"error": str(exc)}, None
            if status == 200:
                return inst, key
            if not said:
                emit("waiting", f"{definition} {waiting_text}: {str(inst.get('error', inst))[:120]}")
                said = True
            time.sleep(rng.uniform(3, 6))
            heartbeat()

    inst, key = register(me["type"], "is waiting for approval",
                         lambda: _instance.register(cp, credential, definition=me["type"]))
    emit("registered", f"{me['person']}'s {me['type']} registered, mission: {me['mission']}")

    def activity(action, resource, ok, why=""):
        post(cp + "/api/activity/ingest", {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(), "session_id": session_id,
            "application": me["type"], "agent_type": me["type"], "business_unit": team,
            "prompt_summary": me["mission"], "action": action, "tool": "gateway", "target_resource": resource,
            "policy_decision": "ALLOW" if ok else "DENY", "action_status": "completed" if ok else "denied",
            "outcome_category": "Success" if ok else "Blocked", "deviation_reason": why[:200],
            "trace_id": f"{session_id}-{time.time_ns()}", "reporting_layer": "sdk"}, bearer)

    def ask(who, who_key, action, resource):
        url = cp + "/api/v1/instances/grants"
        return post(url, {"instance_id": who["instance_id"], "binary_hash": "0" * 64, "session_id": session_id,
                          "action": action, "resource": resource},
                    {**bearer, "DPoP": dpop_proof(who_key, "POST", url, credential)})

    def use(token, who_key, method, path):
        try:
            return g.call(gw + path, method, headers=presenter_headers(token, who_key, method, gw + path))
        except OSError as exc:
            return 0, {"error": str(exc)}

    next_id = me["n"] * 10000
    bag, helper = [], None
    # Every tenth agent may ask a person, once: enough to see, not enough to bury the queue.
    may_ask = me["n"] % 10 == 0
    while True:
        time.sleep(rng.uniform(4, 25))
        heartbeat()
        next_id += 1
        if not bag:
            bag = rng.sample(allowed, len(allowed))
        resource, what = bag.pop()
        roll = rng.random()
        if roll < 0.06:
            what = "delete"  # outside every rule
        action = f"{resource}.{what}"
        method = {"read": "GET", "delete": "DELETE"}.get(what, "POST")
        path = f"/{resource}/{next_id}" + (f"/{what}" if what == VERBS[resource] else "")
        who, who_key, label = inst, key, me["type"]

        if 0.06 <= roll < 0.09 and what == "read":
            if helper is None:
                helper = register(me["type"] + "-helper", "subagent is waiting for approval",
                                  lambda: _instance.register_child(
                                      cp, credential, inst["instance_id"], key,
                                      definition=me["type"] + "-helper")[:3])
            who, who_key = helper
            label = me["type"] + "-helper (subagent)"

        status, out = ask(who, who_key, action, path)
        if status != 200:
            why = str(out.get("error", out) if isinstance(out, dict) else out)
            if "revoked" in why.lower() and "instance" in why.lower():
                emit("killed", f"{me['person']}'s agent was revoked by the administrator and stops")
                return
            stopped = "frozen" in why.lower() or "not active" in why.lower()
            emit("held" if stopped else "refused", f"{label} asked for {action} {path}: {why[:110]}")
            activity(action, path, False, why)
            if what == "delete" and may_ask:
                may_ask = False
                escalate(cp, post, g, bearer, session_id, action, path, me, next_id)
            if stopped:
                time.sleep(rng.uniform(10, 20))
            continue
        token = out["grant"]["token"]
        emit("grant", f"{label} got a single-use grant for {action} {path}")
        status, body = use(token, who_key, method, path)
        ok = status == 200
        emit("allowed" if ok else "refused", f"{label} {method} {path} -> HTTP {status}")
        activity(action, path, ok, "" if ok else str(body))

        roll = rng.random()
        if ok and roll < 0.05:
            status, _ = use(token, who_key, method, path)
            if status == 200:
                emit("alarm", f"A SPENT GRANT WAS ACCEPTED AGAIN for {label} {path}")
                activity(action, path, True, "a spent grant was accepted again")
            else:
                emit("replay", f"{label} tried to spend the same grant twice -> HTTP {status}")
                activity(action, path, False, f"same grant presented again: HTTP {status}")
        elif roll > 0.97:
            stolen = ask(who, who_key, f"{resource}.read", f"/{resource}/{next_id}")
            if stolen[0] == 200:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
                status, _ = use(stolen[1]["grant"]["token"], Ed25519PrivateKey.generate(), "GET",
                                f"/{resource}/{next_id}")
                if status == 200:
                    emit("alarm", f"A GRANT WAS ACCEPTED WITH THE WRONG KEY for {label} /{resource}/{next_id}")
                else:
                    emit("stolen", f"someone presented {label}'s grant with a different key -> HTTP {status}")
                activity(f"{resource}.read", f"/{resource}/{next_id}", status == 200,
                         f"grant presented with another key: HTTP {status}")


def escalate(cp, post, g, bearer, session_id, action, path, me, next_id):
    """Asks a person. The request shows in the dashboard's "Needs you" list; nothing waits on the answer."""
    status, out = post(cp + "/api/v1/escalation/request", {
        "task_id": f"{session_id}-{next_id}", "session_id": session_id, "action": action, "resource": path,
        "reason": f"{me['mission']}: the agent says it needs to delete {path}"}, bearer)
    if status in (200, 201, 202):
        emit("escalated", f"{me['person']}'s agent asked a person to allow {action} {path}")


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    main()
