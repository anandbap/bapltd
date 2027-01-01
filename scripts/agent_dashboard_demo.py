#!/usr/bin/env python3
"""The agents dashboard, watch mode and OpenAPI import, on real BAP binaries.

A fake orders API is protected from its OpenAPI file alone. A LangChain agent (scripted model, so no
model download or API key) calls it over and over, and you run it from the dashboard in your browser.

  python scripts/agent_dashboard_demo.py            you click: watch, approve rules, kill the agent
  python scripts/agent_dashboard_demo.py --check    the same thing scored automatically (what CI runs)
"""
import argparse
import http.server
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import grant_demo as g
from _approval import approve_first
from _presenter import b64u, new_presenter_key, public_jwk
from codex_api_demo import BACKEND_TOKEN, OrdersAPI
from identity_demo import _raw_params, build_edge

SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "Orders API", "version": "1.0"},
    "paths": {
        "/orders/{id}": {"get": {}, "delete": {}},
        "/orders/{id}/refund": {"post": {}},
    },
}
READ = ("GET", "/orders/1001")
REFUND = ("POST", "/orders/1001/refund")
DELETE = ("DELETE", "/orders/1001")


class Agent:
    """One running agent. call() gives it a request to make and waits for what happened."""

    def __init__(self, proc, calls_log, out_path):
        self.proc, self.calls_log, self.out_path = proc, calls_log, out_path

    def rows(self):
        if not os.path.exists(self.calls_log):
            return []
        with open(self.calls_log, encoding="utf-8") as fh:
            return [json.loads(x) for x in fh if x.endswith("\n")]

    def call(self, request, timeout=90):
        before = len(self.rows())
        self.proc.stdin.write(f"{request[0]} {request[1]}\n".encode())
        self.proc.stdin.flush()
        deadline = time.time() + timeout
        while time.time() < deadline:
            rows = self.rows()
            if len(rows) > before:
                return rows[-1]
            if self.proc.poll() is not None:
                break
            time.sleep(0.1)
        with open(self.out_path, errors="replace") as fh:
            raise RuntimeError(f"the agent did not make {request}:\n" + fh.read()[-2000:])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="run every step automatically and report pass or fail")
    ap.add_argument("--no-browser", action="store_true", help="don't open the dashboard automatically")
    ap.add_argument("--seconds", type=int, default=0, help="stop by itself after this many seconds")
    args = ap.parse_args()
    if not importlib.util.find_spec("langchain") or not importlib.util.find_spec("langgraph"):
        sys.exit("LangChain is not installed for this Python. Run: python -m pip install langchain langgraph")

    tmp = tempfile.mkdtemp(prefix="bap_dashboard_demo_")
    procs, orders, checks = [], None, []

    def check(name, ok, detail=""):
        checks.append(ok)
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"\n         {detail}" if detail else ""), flush=True)

    clean_env = {k: v for k, v in os.environ.items() if not k.upper().startswith("BAP_")}
    try:
        print("Building BAP...", flush=True)
        bin_dir = os.path.join(g.ROOT, ".grant-demo", "bin")
        os.makedirs(bin_dir, exist_ok=True)
        g.build_binaries(bin_dir)
        edge = build_edge(bin_dir)
        if not edge:
            raise RuntimeError("bapedge did not build")
        gateway_bin = os.path.join(bin_dir, "bapgateway" + g.EXE)

        orders = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OrdersAPI)
        threading.Thread(target=orders.serve_forever, daemon=True).start()
        backend = f"http://127.0.0.1:{orders.server_address[1]}"

        spec_file, apis_file = os.path.join(tmp, "openapi.json"), os.path.join(tmp, "apis.json")
        with open(spec_file, "w", encoding="utf-8") as fh:
            json.dump(SPEC, fh)
        print("\nProtecting the orders API from its OpenAPI file:", flush=True)
        subprocess.run([gateway_bin, "import-openapi", "-url", backend, "-token-env", "ORDERS_API_TOKEN",
                        "-out", apis_file, spec_file], check=True, stderr=sys.stdout)

        cp_port, gw_port = g.free_port(), g.free_port()
        cp, gw = f"http://127.0.0.1:{cp_port}", f"http://127.0.0.1:{gw_port}"
        env = {**clean_env, "BAP_GRANT_AUDIENCE": gw, "BAP_GATEWAY_URL": gw, "BAP_SECRET_KEY": g.SECRET, "BAP_ADMIN_TOKEN": g.ADMIN_TOKEN,
               "BAP_GATEWAY_TOKEN": g.GATEWAY_TOKEN, "BAP_STATE_DIR": os.path.join(tmp, "state"),
               "BAP_ISSUER_URL": cp, "BAP_ENFORCEMENT_MODE": "enforce"}

        def start(name, cmd, child_env, stdin=subprocess.DEVNULL):
            path = os.path.join(tmp, name + ".log")
            procs.append(subprocess.Popen(cmd, env=child_env, cwd=tmp, stdin=stdin,
                                          stdout=open(path, "w"), stderr=subprocess.STDOUT))
            return procs[-1], path

        proc, path = start("controlplane", [os.path.join(bin_dir, "bapcontrolplane" + g.EXE), "-port", str(cp_port),
                           "-mode", "dev", "-secret", g.SECRET, "-admin-token", g.ADMIN_TOKEN,
                           "-db", os.path.join(tmp, "cp.db")], env)
        g.wait_healthy(cp + "/health", proc, "control plane", path)
        proc, path = start("gateway", [gateway_bin, "-port", str(gw_port), "--host", "127.0.0.1", "--public-url", gw, "--audience", gw, "-controlplane", cp, "-consume=true",
                           "-apis", apis_file], {**env, "ORDERS_API_TOKEN": BACKEND_TOKEN})
        g.wait_healthy(gw + "/health", proc, "gateway", path)

        key, public_key = new_presenter_key()
        admin = {"X-BAP-Admin-Token": g.ADMIN_TOKEN}
        status, pre = g.call(cp + "/api/v1/agents/pre-register", "POST", {
            "app_id": "dashboard-demo", "owner_email": "alice@corp.test", "agent_name": "DashboardDemo", "env_profile": "test",
            "permitted_scopes": ["orders.*", "/orders*"]}, admin)
        if status != 201:
            raise RuntimeError(f"pre-register: HTTP {status} {pre}")
        status, reg = g.call(cp + "/api/v1/agents/register-edge", "POST", {
            "one_time_code": pre.get("one_time_code") or pre.get("code"), "instance_id": "dashboard-demo-ws",
            "hostname": "dashboard-demo", "binary_hash": "0" * 64, "public_key": public_key})
        if status != 200:
            raise RuntimeError(f"register-edge: HTTP {status} {reg}")

        state = os.path.join(tmp, "edge-state")
        os.makedirs(state)
        with open(os.path.join(state, "proof_key.json"), "w") as fh:
            json.dump({"kty": "OKP", "crv": "Ed25519", "x": public_jwk(key)["x"],
                       "d": b64u(key.private_bytes(*_raw_params())), "created": "2026-01-01T00:00:00Z"}, fh)
        creds = os.path.join(tmp, "host-credentials.json")
        with open(creds, "w", encoding="utf-8") as fh:
            json.dump({"session_token": reg["session_token"]}, fh)
        addr_file = os.path.join(tmp, "identity.addr")
        edge_env = {**clean_env, "BAP_STATE_DIR": state}
        proc, path = start("identity", [edge, "identity", "serve", "--controlplane", cp, "--credentials", creds,
                           "--binary-hash", "0" * 64, "--addr-file", addr_file], edge_env)
        addr, deadline = "", time.time() + 30
        while not addr:
            if proc.poll() is not None or time.time() > deadline:
                raise RuntimeError("identity service did not start:\n" + open(path, errors="replace").read()[-1500:])
            if os.path.exists(addr_file):
                addr = open(addr_file, encoding="utf-8").read().strip()
            time.sleep(0.2)

        calls_log = os.path.join(tmp, "calls.jsonl")
        launch = [edge, "identity", "run", "--definition", "support-bot", "--addr", addr, "--",
                  sys.executable, "-I", os.path.join(HERE, "langchain_agent.py"), "--gateway", gw, "--bapedge", edge,
                  "--tmp", tmp, "--log", calls_log, "--scripted-model", "--chat"]
        approve_first(launch, cp, g.ADMIN_TOKEN, edge_env, tmp)
        proc, out_path = start("agent", launch, edge_env, subprocess.PIPE)
        agent = Agent(proc, calls_log, out_path)

        def overview():
            st, out = g.call(cp + "/api/v1/admin/agents/overview", headers=admin)
            if st != 200:
                raise RuntimeError(f"overview: HTTP {st} {out}")
            return out

        if args.check:
            def attempt(name, request, outcome):
                OrdersAPI.reached.clear()
                row = agent.call(request)
                arrived = request in OrdersAPI.reached
                check(name, row["outcome"] == outcome and arrived == (outcome == "ALLOWED"),
                      f"{row['outcome']}: {row['detail'][:260]}")

            print("\nWatch mode: nothing is blocked, BAP takes notes")
            attempt("the agent reads an order: allowed", READ, "ALLOWED")
            attempt("the agent refunds an order: allowed", REFUND, "ALLOWED")
            seen = overview()
            suggested = {(r["agent_type"], r["action"], r["resource"]) for r in seen["suggested"]}
            want = {("support-bot", "orders.read", "/orders/*"), ("support-bot", "orders.refund", "/orders/*")}
            check("BAP suggests exactly the two rules it saw being used", suggested == want, str(sorted(suggested)))
            check("the dashboard shows the agent as active",
                  [(a["agent_type"], a["status"]) for a in seen["agents"]] == [("support-bot", "active")])

            print("\nThe admin approves them and starts blocking")
            rules = [{"months": 1, **{k: r[k] for k in ("agent_type", "action", "resource")}} for r in seen["suggested"]]
            st, out = g.call(cp + "/api/v1/admin/policy/settings", "POST", {"grant_rules": {"enforce": True, "rules": rules}}, admin)
            check("the rules are saved", st == 200, "" if st == 200 else str(out))
            attempt("the agent still reads orders", READ, "ALLOWED")
            attempt("the agent still refunds", REFUND, "ALLOWED")
            attempt("the agent tries to delete an order, which it never did before: refused", DELETE, "REFUSED")
            seen = overview()
            check("the dashboard shows that refusal", bool(seen["calls"]) and seen["calls"][0]["action"] == "orders.delete"
                  and not seen["calls"][0]["allowed"])

            print("\nThe admin presses Kill")
            st, out = g.call(cp + "/api/v1/instances/revoke", "POST", {"instance_id": seen["agents"][0]["instance_id"]}, admin)
            check("the agent is revoked", st == 200, "" if st == 200 else str(out))
            attempt("the same agent reads an order again: refused", READ, "REFUSED")
            check("the dashboard shows the agent as revoked", [a["status"] for a in overview()["agents"]] == ["revoked"])
            ok = all(checks)
            print(f"\nRESULT: {'PASS' if ok else 'FAIL'}   {sum(checks)}/{len(checks)} checks")
            sys.exit(0 if ok else 1)

        url = cp + "/dashboard/#agents"
        print(f"""
Open the dashboard:   {url}
Admin token:          {g.ADMIN_TOKEN}

An agent is now reading, refunding and deleting orders, every few seconds. Try this:
  1. Watch the calls arrive. Everything is allowed: you are in watch mode.
  2. Under "Suggested rules", untick orders.delete.
  3. Click "Approve selected and start blocking". Deletes turn red, the rest keeps working.
  4. Click "Kill" next to the agent. Everything turns red.

Ctrl+C here to stop.""", flush=True)
        if not args.no_browser:
            webbrowser.open(url)
        cycle = [READ, REFUND, READ, DELETE]
        i, began = 0, time.time()
        while not args.seconds or time.time() - began < args.seconds:
            agent.call(cycle[i % len(cycle)])
            i += 1
            time.sleep(3)
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
        for p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        if orders:
            orders.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
