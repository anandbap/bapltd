#!/usr/bin/env python3
"""A SPIFFE agent gets through Envoy with a short-lived BAP grant; other scripts do not.

    agent (identity run) -> Envoy in Docker -> orders API
                               |__ asks the control plane about every request

Runs a throwaway control plane, identity service, API and Envoy, then writes demo-report.html.
Nothing touches your real BAP state.

Usage:  python scripts/spiffe_envoy_demo.py
Needs:  Go, Docker or Podman, and `python -m pip install cryptography`.
"""
import base64
import html
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import grant_demo as g  # noqa: E402
from identity_demo import _raw_params, build_edge  # noqa: E402
from _presenter import b64u, new_presenter_key, public_jwk  # noqa: E402
from spiffe_demo_rogue import send  # noqa: E402

IMAGE = os.environ.get("BAP_ENVOY_IMAGE", "docker.io/envoyproxy/envoy:v1.31-latest")
AGENT, OTHER, ORDER = "orders-agent", "intern-bot", "/orders/1001"
STEPS = []


class OrdersAPI(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"order": 1001, "customer": "Acme Corp", "total": 4200,
                           "caller_verified_by_bap": self.headers.get("x-bap-verified-workload", ""),
                           "running_on": self.headers.get("x-bap-verified-host", "")}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def envoy_config(cp_port, backend_port, host):
    """envoy/envoy.yaml with this run's ports; authorization goes to CP, traffic to the API."""
    with open(os.path.join(g.ROOT, "envoy", "envoy.yaml"), encoding="utf-8") as fh:
        text = fh.read()
    # The API here is not the control plane, so it must not be sent the gateway's token.
    text, removed = re.subn(r"(?s)# BEGIN records-token.*?# END records-token", "", text)
    assert removed == 1, "envoy/envoy.yaml changed: records-token block not found"
    head, mark, tail = text.partition("# Protected Backend")
    assert mark, "envoy/envoy.yaml changed: backend marker not found"
    head = head.replace("8080", str(cp_port)).replace("timeout: 0.5s", "timeout: 5s")
    tail = tail.replace("8080", str(backend_port))
    return (head + mark + tail).replace("host.containers.internal", host).replace("__BAP_GATEWAY_TOKEN__", g.GATEWAY_TOKEN)


def claims_of(token):
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def agent_of(claims):
    return (claims.get("act") or {}).get("sub") or claims.get("sub", "")


def grant_facts(token):
    """What the report may show about a grant: never the token itself."""
    c = claims_of(token)
    d = (c.get("authorization_details") or [{}])[0]
    return {"grant id": c.get("jti", ""), "issued to (the agent)": agent_of(c),
            "workstation it runs on": (c.get("urn:bap:claims") or {}).get("host", ""),
            "task": f"{' '.join(d.get('actions', []))} {d.get('identifier', '')}",
            "uses": (d.get("limits") or {}).get("max_uses", ""),
            "lifetime": f"{c.get('exp', 0) - c.get('iat', 0)} seconds",
            "bound to key": (c.get("cnf") or {}).get("jkt", "")}


def step(title, who, expect, ok, result, detail="", grant=None):
    """expect is ALLOWED or DENIED; ok says whether that is what happened, for the right reason."""
    STEPS.append({"title": title, "who": who, "expect": expect, "ok": bool(ok), "result": result,
                  "detail": detail, "grant": grant, "at": time.strftime("%H:%M:%S")})
    print(f"  [{'PASS' if ok else 'FAIL'}] {len(STEPS)}. {title}\n         {result}", flush=True)


def denied(reply, *words):
    return reply["status"] in (401, 403) and all(w in reply["body"].lower() for w in words)


def shown(reply):
    return f"HTTP {reply['status']}: {reply['body'].strip()[:300]}"


def write_report(path, chain):
    e = html.escape
    links = "".join(f"<li><b>{e(k)}</b><br><code>{e(v)}</code></li>" for k, v in chain)
    cards = []
    for n, s in enumerate(STEPS, 1):
        facts = "".join(f"<tr><th>{e(k)}</th><td>{e(str(v))}</td></tr>" for k, v in (s["grant"] or {}).items())
        cards.append(
            f"<section class='{s['expect'].lower()}{'' if s['ok'] else ' wrong'}'><h2>{n}. {e(s['title'])}</h2>"
            f"<p><b>{s['expect'] if s['ok'] else 'UNEXPECTED RESULT'}</b> &middot; {e(s['who'])} &middot; {s['at']}</p>"
            f"<pre>{e(s['result'])}</pre>" + (f"<p>{e(s['detail'])}</p>" if s["detail"] else "")
            + (f"<table>{facts}</table>" if facts else "") + "</section>")
    passed = sum(s["ok"] for s in STEPS)
    doc = f"""<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>BAP agent identity demo</title>
<style>
:root{{color-scheme:light dark}} body{{font:16px/1.5 system-ui,sans-serif;max-width:860px;margin:auto;padding:24px}}
section{{border:1px solid #8886;border-left:8px solid;border-radius:6px;padding:4px 16px;margin:16px 0}}
.allowed{{border-left-color:#1a7f37}} .denied{{border-left-color:#c62828}} .wrong{{background:#f9a82533}}
pre{{white-space:pre-wrap;word-break:break-all;background:#8881;padding:8px;border-radius:4px}}
table{{font-size:13px;word-break:break-all}} th{{text-align:left;padding-right:12px;white-space:nowrap}} h2{{font-size:18px}}
</style>
<h1>Only the agent with a live BAP grant gets through</h1>
<p>Agent &rarr; Envoy &rarr; orders API. Envoy asks BAP about every request.
Recorded {time.strftime('%Y-%m-%d %H:%M')}. <b>{passed} of {len(STEPS)} steps behaved as expected.</b></p>
<h2>Who is who</h2><ol style="word-break:break-all">{links}</ol>
{''.join(cards)}
<section><h2>What this does not stop</h2><p>A process running as the same operating-system user can start
the approved script itself and get a valid instance. The approval covers the script and the program that
runs it, not the libraries the script imports. Run untrusted code as another user or in a container.</p>
</section></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


def main():
    runner = shutil.which("docker") or shutil.which("podman")
    if not runner or not shutil.which("go"):
        sys.exit("Needs Go, and Docker or Podman, on PATH.")
    host = "host.docker.internal" if "docker" in os.path.basename(runner).lower() else "host.containers.internal"
    tmp = tempfile.mkdtemp(prefix="bap_spiffe_demo_")
    report = os.path.join(g.ROOT, "demo-report.html")
    procs, container, api, chain = [], f"bap-spiffe-demo-{os.getpid()}", None, []
    clean = {k: v for k, v in os.environ.items() if not k.upper().startswith("BAP_")}
    try:
        bin_dir = os.path.join(g.ROOT, ".grant-demo", "bin")
        os.makedirs(bin_dir, exist_ok=True)
        print("Building the control plane and bapedge...", flush=True)
        g.build_binaries(bin_dir)
        edge = build_edge(bin_dir)
        if not edge:
            raise RuntimeError("bapedge did not build")

        api = http.server.ThreadingHTTPServer(("0.0.0.0", 0), OrdersAPI)
        threading.Thread(target=api.serve_forever, daemon=True).start()
        cp_port, envoy_port = g.free_port(), g.free_port()
        cp, url = f"http://127.0.0.1:{cp_port}", f"http://127.0.0.1:{envoy_port}{ORDER}"
        env = {**clean, "BAP_SECRET_KEY": g.SECRET, "BAP_ADMIN_TOKEN": g.ADMIN_TOKEN,
               "BAP_GATEWAY_TOKEN": g.GATEWAY_TOKEN, "BAP_STATE_DIR": os.path.join(tmp, "state"),
               "BAP_ISSUER_URL": cp, "BAP_ENFORCEMENT_MODE": "enforce"}

        def start(name, cmd, child_env):
            log = os.path.join(tmp, name + ".log")
            procs.append(subprocess.Popen(cmd, env=child_env, cwd=tmp, stdin=subprocess.DEVNULL,
                                          stdout=open(log, "w"), stderr=subprocess.STDOUT))
            return procs[-1], log

        proc, log = start("controlplane", [os.path.join(bin_dir, "bapcontrolplane" + g.EXE), "-port", str(cp_port),
                          "-mode", "dev", "-secret", g.SECRET, "-admin-token", g.ADMIN_TOKEN,
                          "-db", os.path.join(tmp, "cp.db"), "-ttl", "1"], env)
        g.wait_healthy(cp + "/health", proc, "control plane", log)

        # Enroll this "workstation" and allow exactly one thing: orders-agent may GET orders.
        key, public_key = new_presenter_key()
        admin = {"X-BAP-Admin-Token": g.ADMIN_TOKEN}
        status, pre = g.call(cp + "/api/v1/agents/pre-register", "POST", {
            "app_id": "spiffe-demo", "owner_email": "alice@corp.test", "agent_name": "SpiffeDemo",
            "env_profile": "test", "permitted_scopes": ["GET", "/orders*"]}, admin)
        assert status == 201, f"pre-register: {status} {pre}"
        status, reg = g.call(cp + "/api/v1/agents/register-edge", "POST", {
            "one_time_code": pre.get("one_time_code") or pre.get("code"), "instance_id": "spiffe-demo-ws",
            "hostname": "spiffe-demo", "binary_hash": "0" * 64, "public_key": public_key})
        assert status == 200, f"register-edge: {status} {reg}"
        # The payroll rule is deliberate: the workstation itself has no right to payroll.
        status, out = g.call(cp + "/api/v1/admin/policy/settings", "POST", {"grant_rules": {"enforce": True, "rules": [
            {"agent_type": AGENT, "action": "GET", "resource": "/orders/*", "months": 1},
            {"agent_type": AGENT, "action": "GET", "resource": "/payroll/*", "months": 1}]}}, admin)
        assert status == 200, f"grant rules: {status} {out}"
        for role in (AGENT, OTHER):  # nothing can ask for a role that does not exist
            status, out = g.call(cp + "/api/v1/admin/agent-roles", "POST", {"name": role}, admin)
            assert status == 200, f"role: {status} {out}"

        state = os.path.join(tmp, "edge-state")
        os.makedirs(state)
        with open(os.path.join(state, "proof_key.json"), "w") as fh:
            json.dump({"kty": "OKP", "crv": "Ed25519", "x": public_jwk(key)["x"],
                       "d": b64u(key.private_bytes(*_raw_params())), "created": "2026-01-01T00:00:00Z"}, fh)
        creds, addr_file = os.path.join(tmp, "host-credentials.json"), os.path.join(tmp, "identity.addr")
        with open(creds, "w", encoding="utf-8") as fh:
            json.dump({"session_token": reg["session_token"]}, fh)
        edge_env = {**clean, "BAP_STATE_DIR": state}
        proc, log = start("identity", [edge, "identity", "serve", "--controlplane", cp, "--credentials", creds,
                          "--binary-hash", "0" * 64, "--addr-file", addr_file], edge_env)
        addr, deadline = "", time.time() + 30
        while not addr:
            if proc.poll() is not None or time.time() > deadline:
                raise RuntimeError("identity service did not start: " + open(log, errors="replace").read()[-1500:])
            if os.path.exists(addr_file):
                addr = open(addr_file, encoding="utf-8").read().strip()
            time.sleep(0.2)

        cfg = os.path.join(tmp, "envoy.yaml")
        with open(cfg, "w", encoding="utf-8") as fh:
            fh.write(envoy_config(cp_port, api.server_address[1], host))
        os.chmod(cfg, 0o644)
        subprocess.run([runner, "run", "-d", "--name", container, "-p", f"127.0.0.1:{envoy_port}:10000",
                        "--add-host", "host.docker.internal:host-gateway", "-v", f"{cfg}:/etc/envoy/envoy.yaml:ro",
                        IMAGE, "-c", "/etc/envoy/envoy.yaml"], check=True, stdout=subprocess.DEVNULL)
        deadline = time.time() + 60
        while True:
            try:
                if send(url, {})["status"] in (401, 403):
                    break
            except OSError:
                pass
            if time.time() > deadline:
                raise RuntimeError("Envoy is not refusing anonymous requests yet")
            time.sleep(0.5)

        def start_agent():
            procs.append(subprocess.Popen(
                [edge, "identity", "run", "--definition", AGENT, "--addr", addr, "--",
                 sys.executable, "-I", os.path.join(HERE, "spiffe_demo_agent.py"), edge],
                env=edge_env, cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
            return procs[-1]

        def approve(name):
            """The admin approves the program's pending request; returns it, or None."""
            listed = g.call(cp + "/api/v1/admin/agent-approvals", "GET", None, admin)[1]
            for req in listed.get("approvals", []):
                if req["name"] == name and req["status"] == "pending":
                    status, out = g.call(cp + "/api/v1/admin/agent-approvals", "POST",
                                         {"id": req["id"], "decision": "approve", "months": 1}, admin)
                    assert status == 200, f"approve: {status} {out}"
                    return req
            return None

        agent = start_agent()

        def ask(may_fail=False, **msg):
            agent.stdin.write(json.dumps(msg) + "\n")
            agent.stdin.flush()
            for line in agent.stdout:
                if line.startswith("@@"):
                    reply = json.loads(line[2:])
                    if "error" in reply and not may_fail:
                        raise RuntimeError(f"agent {msg['do']}: {reply['error']}")
                    return reply
            raise RuntimeError("the agent process stopped")

        def new_grant():
            return ask(do="grant", resource=ORDER)["grant"]["token"]

        def call_with(token):
            return send(url, ask(do="present", url=url, token=token))

        def rogue(mode, token="", extra=(), as_type=None):
            cmd = [sys.executable, "-I", os.path.join(HERE, "spiffe_demo_rogue.py"), mode, url, *extra]
            if as_type:
                cmd = [edge, "identity", "run", "--definition", as_type, "--addr", addr, "--", *cmd]
            r = subprocess.run(cmd, input=token, env={**edge_env, "BAP_IDENTITY_ADDR": addr}, cwd=tmp,
                               capture_output=True, text=True, timeout=60)
            for line in r.stdout.splitlines():
                if line.startswith("@@"):
                    return json.loads(line[2:])
            raise RuntimeError(f"rogue {mode} did not report: {(r.stderr or r.stdout)[-600:]}")

        code = agent.wait(timeout=30)  # refused before it runs
        reply = send(url, {})
        req = approve(AGENT)
        step("A program nobody approved is not started", AGENT + " (not approved)", "DENIED",
             code != 0 and denied(reply) and req,
             f"launch exit code: {code}\ncalling the API: {shown(reply)}",
             "Its request is now waiting for an admin, named by its code's fingerprint"
             + (f" ({req['id']}: {req['program']})." if req else "."))
        agent = start_agent()  # the admin has approved; start it again

        me = ask(do="whoami")
        spiffe_id = me["instance_id"]

        token = new_grant()
        reply = call_with(token)
        workstation = reg["spiffe_id"]
        chain[:] = [("Workstation (enrolled once; may GET /orders*)", workstation),
                    (f"Python agent '{AGENT}', created by BAP under that workstation, with its own key", spiffe_id),
                    ("Grant (one task, one use, one minute)", "GET " + ORDER)]
        seen = json.loads(reply["body"]) if reply["status"] == 200 else {}
        step("An admin approved it, and now it reads an order",AGENT + " " + spiffe_id, "ALLOWED",
             agent_of(claims_of(token)) == spiffe_id != workstation
             and seen.get("caller_verified_by_bap") == spiffe_id and seen.get("running_on") == workstation,
             shown(reply), "The API is told the agent is the caller, not the workstation.", grant_facts(token))

        reply = call_with(token)
        step("The same grant is used again", AGENT, "DENIED", denied(reply, "uses"), shown(reply),
             "A new, valid signature does not help: the one use is spent.")

        token = new_grant()
        reply = send(url[:-len(ORDER)] + "/orders/1002", ask(do="present", url=url[:-len(ORDER)] + "/orders/1002", token=token))
        step("A grant for order 1001 is used on order 1002", AGENT, "DENIED", denied(reply, "resource mismatch"),
             shown(reply), "A grant is for one task.", grant_facts(token))

        out = ask(may_fail=True, do="grant", resource="/payroll/42")
        step("The agent asks for something its workstation cannot do", AGENT, "DENIED",
             "outside the permitted resource" in out.get("error", ""), out.get("error", "a grant was issued")[:300],
             "A rule names this agent for payroll, but a child only gets a subset of its parent's rights.")

        reply = rogue("claim", extra=[spiffe_id])[0]
        step("A rogue script claims the agent's SPIFFE ID", "rogue script", "DENIED", denied(reply), shown(reply),
             "A SPIFFE ID sent as text proves nothing.")

        token = new_grant()
        with_key, bearer = rogue("stolen", token)
        step("The rogue steals a fresh, unused grant", "rogue script", "DENIED", denied(with_key) and denied(bearer),
             f"Signed with its own key: {shown(with_key)}\nSent as a bearer token: {shown(bearer)}",
             "The grant only works with the agent's key, which never leaves the identity service.", grant_facts(token))

        tries = rogue("ask", token, [edge])
        step("The rogue asks the identity service itself", "rogue script, not launched as an agent", "DENIED",
             all(t["rc"] != 0 and "agent instance" in t["body"] for t in tries),
             "\n".join(f"{t['command']}: exit {t['rc']}: {t['body'][:200]}" for t in tries),
             "The service checks which process is calling.")

        # The agent even hands its child a fresh grant: the child still cannot sign with it.
        tries = ask(do="child", token=new_grant(), cmd=[sys.executable, "-I", os.path.join(HERE, "spiffe_demo_rogue.py"), "ask", url, edge])["tries"]
        step("The agent itself launches the rogue", "rogue script, child of " + AGENT, "DENIED",
             all(t["rc"] != 0 and "share its identity" in t["body"] for t in tries),
             "\n".join(f"{t['command']}: exit {t['rc']}: {t['body'][:200]}" for t in tries),
             "A child process does not get its parent's ID.")

        try:  # not approved, so it is never started and reports nothing
            rogue("ask", token, [edge], as_type=OTHER)
            refused = ""
        except RuntimeError as exc:
            refused = str(exc)
        req = approve(OTHER)
        step("The rogue is launched under another name", OTHER + " (not approved)", "DENIED",
             "not approved" in refused and req, refused[-300:], "Picking a name does not get it started.")

        grant_try = rogue("ask", token, [edge], as_type=OTHER)[0]
        step("Even approved, it may only do what a rule allows", OTHER, "DENIED",
             grant_try["rc"] != 0 and "rule" in grant_try["body"].lower(),
             f"exit {grant_try['rc']}: {grant_try['body'][:300]}", "It has a real identity, but no rule allows it.")

        token = new_grant()
        wait = max(0, claims_of(token)["exp"] - time.time()) + 5
        print(f"  waiting {wait:.0f}s for a grant to expire...", flush=True)
        time.sleep(wait)
        reply = call_with(token)
        step("The agent uses a grant after it expires", AGENT, "DENIED", denied(reply, "expire"), shown(reply),
             "Grants in this run live for one minute.", grant_facts(token))

        headers = ask(do="present", url=url, token=new_grant())
        status, out = g.call(cp + "/api/v1/instances/revoke", "POST",
                             {"instance_id": spiffe_id, "reason": "demo"}, admin)
        assert status == 200, f"revoke: {status} {out}"
        reply = send(url, headers)
        step("An admin revokes the agent", AGENT + " (revoked)", "DENIED", denied(reply, "revok"), shown(reply),
             "The request was signed before the revocation and the grant was unused.")
    except Exception as exc:
        step("The demo ran to the end", "harness", "ALLOWED", False, f"{type(exc).__name__}: {exc}")
        for name in ("controlplane.log", "identity.log"):
            path = os.path.join(tmp, name)
            if os.path.exists(path):
                print(f"---- {name} ----\n" + "".join(open(path, errors="replace").readlines()[-25:]))
        subprocess.run([runner, "logs", "--tail", "25", container])
    finally:
        subprocess.run([runner, "rm", "-f", container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for proc in reversed(procs):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if api:
            api.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)

    write_report(report, chain)
    ok = len(STEPS) == 13 and all(s["ok"] for s in STEPS)
    print(f"\n{'PASS' if ok else 'FAIL'}. Report: {report}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
