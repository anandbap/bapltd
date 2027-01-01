#!/usr/bin/env python3
"""150 agents, one local control plane, zero standing privileges. No LLM needed.

Installs a throwaway, portable BAP (control plane with SQLite, gateway, a stand-in business API) into one
folder, starts the agents as separate Python programs, and deletes the folder when you press Enter.
What to look at in the dashboard: docs/FLEET_DEMO.md.

  python scripts/fleet_demo.py                 150 agents (about 5 GB of free memory)
  python scripts/fleet_demo.py --agents 30     a smaller fleet
  python scripts/fleet_demo.py --auto          approve every agent type for you (nothing to click)

Needs: Python 3.9+, the `cryptography` package, and Go (or --bin-dir with bapcontrolplane and bapgateway).
"""
import argparse
import collections
import http.server
import json
import os
import random
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from fleet_agent import MAX_AGENTS, TYPES, VERBS, plan_fleet  # noqa: E402

HELD = "release-bot"  # left for you to approve on /agents, unless --auto
MARKER = ".bap-fleet-demo"


class BusinessAPI(http.server.BaseHTTPRequestHandler):
    """The system behind the gateway. It only answers a caller that has the gateway's credential."""
    token = ""

    def do_GET(self):
        ok = self.headers.get("Authorization") == "Bearer " + self.token
        body = json.dumps({"ok": ok, "path": self.path}).encode()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_DELETE = do_GET

    def log_message(self, *args):
        pass


class Server(http.server.ThreadingHTTPServer):
    request_queue_size = 256
    daemon_threads = True


def openapi_spec():
    paths = {}
    for resource, verb in VERBS.items():
        paths[f"/{resource}/{{id}}"] = {"get": {}, "delete": {}}
        paths[f"/{resource}/{{id}}/{verb}"] = {"post": {}}
    return {"openapi": "3.0.0", "info": {"title": "Business API", "version": "1.0"}, "paths": paths}


def grant_rules():
    """Each kind of agent gets its own operations; its subagent only the reads."""
    rules = []
    for kind, (_, allowed, _) in TYPES.items():
        for resource, what in allowed:
            for who in [kind] + ([kind + "-helper"] if what == "read" else []):
                rules.append({"agent_type": who, "action": f"{resource}.{what}", "resource": f"/{resource}/*",
                              "months": 1})
    return rules


def fresh_folder(path):
    """An empty install folder. It deletes only a folder this demo made."""
    if os.path.exists(path):
        if not os.path.exists(os.path.join(path, MARKER)):
            sys.exit(f"{path} exists and this demo did not make it. Pass another --dir.")
        shutil.rmtree(path)
    os.makedirs(path)
    open(os.path.join(path, MARKER), "w").close()
    for sub in ("bin", "logs", "state"):
        os.makedirs(os.path.join(path, sub))


def delete_folder(root):
    """Windows lets go of a stopped program's files a little late. The marker goes last, so a folder that
    could not be emptied is still recognised, and replaced, next time."""
    for _ in range(20):
        try:
            for entry in os.scandir(root):
                if entry.name != MARKER:
                    (shutil.rmtree if entry.is_dir() else os.remove)(entry.path)
            shutil.rmtree(root)
            print("Deleted " + root)
            return
        except OSError:
            time.sleep(0.5)
    print("Could not fully delete " + root)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--agents", type=int, default=150, help=f"1 to {MAX_AGENTS}")
    ap.add_argument("--dir", default=os.path.join(tempfile.gettempdir(), "bap-fleet-demo"),
                    help="install folder (a fixed one, so Windows Firewall asks once)")
    ap.add_argument("--bin-dir", help="directory with bapcontrolplane and bapgateway (default: build with Go)")
    ap.add_argument("--auto", action="store_true", help="approve every kind of agent for you")
    ap.add_argument("--keep", action="store_true", help="don't delete the install folder at the end")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--seed", default=None, help="repeat a fleet exactly")
    args = ap.parse_args()
    if not 1 <= args.agents <= MAX_AGENTS:
        sys.exit(f"--agents takes 1 to {MAX_AGENTS}")

    try:
        import grant_demo as g
    except ImportError as exc:
        sys.exit(f"Missing dependency ({exc}). Run: python -m pip install cryptography")

    root = os.path.abspath(args.dir)
    fresh_folder(root)
    bin_dir, logs = os.path.join(root, "bin"), os.path.join(root, "logs")
    procs, api, agents = [], None, []
    counts, recent, lock = collections.Counter(), collections.deque(maxlen=8), threading.Lock()
    stop = threading.Event()
    try:
        print("Installing a portable BAP into " + root, flush=True)
        if args.bin_dir:
            for name in ("bapcontrolplane", "bapgateway"):
                shutil.copy2(os.path.join(args.bin_dir, name + g.EXE), bin_dir)
        else:
            g.build_binaries(bin_dir)
        cp_bin = os.path.join(bin_dir, "bapcontrolplane" + g.EXE)
        gw_bin = os.path.join(bin_dir, "bapgateway" + g.EXE)

        # Nothing of a BAP already installed on this machine is read or written.
        clean = {k: v for k, v in os.environ.items() if not k.upper().startswith("BAP_")}
        admin_token, secret, api_token = (secrets.token_hex(16) for _ in range(3))
        BusinessAPI.token = api_token
        api = Server(("127.0.0.1", 0), BusinessAPI)
        threading.Thread(target=api.serve_forever, daemon=True).start()
        backend = f"http://127.0.0.1:{api.server_address[1]}"

        spec_file, apis_file = os.path.join(root, "openapi.json"), os.path.join(root, "apis.json")
        with open(spec_file, "w", encoding="utf-8") as fh:
            json.dump(openapi_spec(), fh)
        subprocess.run([gw_bin, "import-openapi", "-url", backend, "-token-env", "BUSINESS_API_TOKEN",
                        "-out", apis_file, spec_file], check=True, capture_output=True)

        cp_port, gw_port = g.free_port(), g.free_port()
        cp, gw = f"http://127.0.0.1:{cp_port}", f"http://127.0.0.1:{gw_port}"
        env = {**clean, "BAP_GRANT_AUDIENCE": gw, "BAP_GATEWAY_URL": gw, "BAP_SECRET_KEY": secret, "BAP_ADMIN_TOKEN": admin_token,
               "BAP_GATEWAY_TOKEN": secrets.token_hex(16), "BAP_STATE_DIR": os.path.join(root, "state"),
               "BAP_ISSUER_URL": cp, "BAP_ENFORCEMENT_MODE": "enforce"}

        def start(name, cmd, child_env):
            log = os.path.join(logs, name + ".log")
            procs.append(subprocess.Popen(cmd, env=child_env, cwd=root, stdin=subprocess.DEVNULL,
                                          stdout=open(log, "w"), stderr=subprocess.STDOUT))
            return procs[-1], log

        proc, log = start("controlplane", [cp_bin, "-port", str(cp_port), "-mode", "dev", "-secret", secret,
                                           "-admin-token", admin_token, "-db", os.path.join(root, "cp.db")], env)
        g.wait_healthy(cp + "/health", proc, "control plane", log)
        proc, log = start("gateway", [gw_bin, "-port", str(gw_port), "--host", "127.0.0.1", "--public-url", gw, "--audience", gw, "-controlplane", cp, "-consume=true",
                                      "-apis", apis_file], {**env, "BUSINESS_API_TOKEN": api_token})
        g.wait_healthy(gw + "/health", proc, "gateway", log)

        admin = {"X-BAP-Admin-Token": admin_token}
        status, out = g.call(cp + "/api/v1/admin/policy/settings", "POST",
                             {"grant_rules": {"enforce": True, "rules": grant_rules()}}, admin)
        if status != 200:
            raise RuntimeError(f"grant rules: HTTP {status} {out}")

        def approver():
            while not stop.wait(2):
                try:
                    _, seen = g.call(cp + "/api/v1/admin/agents/overview", headers=admin)
                    for r in seen.get("requests", []):
                        if r["status"] != "pending" or (not args.auto and r["name"] == HELD):
                            continue
                        g.call(cp + "/api/v1/admin/agent-approvals", "POST",
                               {"id": r["id"], "decision": "approve", "months": 1, "create_role": True}, admin)
                except (OSError, AttributeError, KeyError):
                    pass

        threading.Thread(target=approver, daemon=True).start()

        def follow(proc):
            for line in proc.stdout:
                try:
                    event = json.loads(line)
                    with lock:
                        counts[event["kind"]] += 1
                        if event["kind"] not in ("grant", "allowed", "enrolled"):
                            recent.append(event["text"])
                except (ValueError, KeyError):
                    pass

        held = "" if args.auto else f"""
  FIRST: the {HELD}s wait for you. Open the roles page, "Needs decision", and press Approve."""
        print(f"""
Agents:       {cp}/dashboard/#agents
Console:      {cp}/dashboard/
Admin token:  {admin_token}
{held}
What you will see
  Roles page: agents and their subagents appear; each call is Allowed or Refused with the reason.
              "Kill" stops one agent and its program exits.
  Dashboard:  unlock with the token. Counters and "What agents did" fill up. "Needs you" holds a few
              agents asking to delete something (deciding does not change what the agent does next).
              Freeze all, and the terminal shows every agent being held until you lift it.
  More: docs/FLEET_DEMO.md

Press Enter at any time to stop everything{"" if args.keep else " and delete the portable install"}.
""", flush=True)
        if not args.no_browser:
            webbrowser.open(cp + "/dashboard/#agents")
        threading.Thread(target=lambda: (sys.stdin.readline(), stop.set()), daemon=True).start()

        seed = args.seed or secrets.token_hex(3)
        run = secrets.token_hex(3)
        print(f"Starting {args.agents} agents (seed {seed})...", flush=True)
        for me in plan_fleet(args.agents, seed):
            if stop.is_set():
                break
            status, pre = g.call(cp + "/api/v1/agents/pre-register", "POST", {
                "app_id": me["type"], "owner_email": me["email"], "agent_name": me["type"], "env_profile": "test",
                "permitted_scopes": [f"{r}.*" for r in VERBS] + [f"/{r}*" for r in VERBS]}, admin)
            if status != 201:
                raise RuntimeError(f"pre-register: HTTP {status} {pre}")
            agent = subprocess.Popen(
                [sys.executable, "-u", os.path.join(HERE, "fleet_agent.py"), "--cp", cp, "--gw", gw,
                 "--run", run, "--me", json.dumps(me)],
                env={**clean, "FLEET_OTC": pre.get("one_time_code") or pre.get("code")}, cwd=root,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True,
                stderr=open(os.path.join(logs, f"agent-{me['n']:03d}.log"), "w"))
            agents.append(agent)
            threading.Thread(target=follow, args=(agent,), daemon=True).start()
            time.sleep(random.uniform(0.05, 0.2))

        while not stop.wait(8):
            with lock:
                c, latest = counts.copy(), list(recent)[-3:]
            alive = sum(a.poll() is None for a in agents)
            print(f"running {alive}/{args.agents} | registered {c['registered']} | grants {c['grant']} | "
                  f"allowed {c['allowed']} | refused {c['refused']} | replays {c['replay']} | "
                  f"wrong key {c['stolen']} | asked a person {c['escalated']}"
                  + (f" | ALARMS {c['alarm']}" if c["alarm"] else ""), flush=True)
            for text in latest:
                print("    " + text[:150])
            crashed = [i for i, a in enumerate(agents) if a.poll() not in (None, 0)]
            if crashed:
                with open(os.path.join(logs, f"agent-{crashed[0]:03d}.log"), errors="replace") as fh:
                    print(f"    {len(crashed)} agent(s) failed, the first says: {fh.read()[-400:]}")
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        print("\nStopping...", flush=True)
        for p in agents + procs[::-1]:
            if p.poll() is None:
                p.terminate()
        for p in agents + procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        if api:
            api.shutdown()
        if args.keep:
            print("Kept " + root)
        else:
            delete_folder(root)


if __name__ == "__main__":
    main()
