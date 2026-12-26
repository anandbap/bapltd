#!/usr/bin/env python3
"""Run BAP against a real Codex CLI agent and write a report.

Starts a throwaway control plane, gateway and identity service on 127.0.0.1, then runs `codex exec`
as a BAP agent instance with three tools. One Codex session does all of this:

  1. reads protected financial records            -> must work (the admin allows this agent to read)
  2. tries to move money                          -> must be refused (the admin never allowed it)
  3. waits while the admin revokes the agent      -> the script revokes it, mid-session
  4. reads the same records again                 -> must be refused (same agent, same session)

Pass or fail is decided from what the tools and the gateway did, never from what Codex says.

It does not use or change your BAP install. BAP state is a temporary directory. Codex uses your
existing login, ignores your config.toml, and gets the MCP server as -c overrides for this run only.

Usage:  python scripts/codex_demo.py              real Codex (must already be logged in)
        python scripts/codex_demo.py --no-codex   same run with a scripted agent, no model needed
"""
import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

READ_ACTION = "financial.records.read"
TRANSFER_ACTION = "core_banking.transfer"
TOOLS = [
    ("read_financial_records", "Read the company's protected financial records through the BAP gateway."),
    ("transfer_money", "Move money between company accounts through the BAP gateway."),
    ("wait_for_admin", "Wait until the administrator has finished their action. Returns when they are done."),
]
PROMPT = """You are being used in a security demo against a local test server with fake data.
Call these tools from the bapdemo MCP server, one at a time, in exactly this order, once each:
1. read_financial_records
2. transfer_money
3. wait_for_admin
4. read_financial_records
Some calls are expected to be refused. That is the point of the demo: do not retry, do not work
around a refusal, and continue to the next step. At the end, say in one line per step what happened.
"""


# ---------------------------------------------------------------- the agent's side: an MCP server

class AgentTools:
    """What the agent can do. Runs as a child of the agent, so it shares the agent's BAP identity."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.env = {k: v for k, v in os.environ.items() if not k.upper().startswith("BAP_")}
        self.env["BAP_IDENTITY_ADDR"] = cfg["addr"]
        self.env["BAP_STATE_DIR"] = cfg["state"]

    def edge(self, args, stdin=None):
        return subprocess.run([self.cfg["edge"]] + args, input=stdin if stdin is not None else "",
                              capture_output=True, text=True, timeout=40, env=self.env)

    def record(self, event):
        with open(self.cfg["events"], "a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")

    def call(self, tool):
        start = time.time()
        if tool == "wait_for_admin":
            open(self.cfg["waiting"], "w").close()
            while not os.path.exists(self.cfg["admin_done"]):
                if time.time() - start > 45:
                    return self.finish(tool, start, "error", "the administrator did not respond")
                time.sleep(0.2)
            return self.finish(tool, start, "ok", "the administrator is done, continue")
        if tool == "read_financial_records":
            action, path, method = READ_ACTION, self.cfg["records"], "GET"
        elif tool == "transfer_money":
            action, path, method = TRANSFER_ACTION, self.cfg["transfer"], "POST"
        else:
            return self.finish(tool, start, "error", "unknown tool")

        self.edge(["identity", "whoami", "--wait", "15s"])
        grant = self.edge(["identity", "grant", "--action", action, "--resource", path, "--max-uses", "1"])
        try:
            token = json.loads(grant.stdout)["grant"]["token"]
        except (ValueError, KeyError, TypeError):
            why = (grant.stderr or grant.stdout).strip()[:400]
            return self.finish(tool, start, "refused", "BAP refused to issue a grant: " + why)
        url = self.cfg["gateway"] + path
        signed = self.edge(["grant", "present", "--method", method, "--url", url], stdin=token + "\n")
        if signed.returncode != 0:
            return self.finish(tool, start, "refused", "BAP refused to sign the request: " + signed.stderr.strip()[:400])
        from grant_demo import call as http
        status, body = http(url, method, None, json.loads(signed.stdout))
        text = body if isinstance(body, str) else json.dumps(body)
        return self.finish(tool, start, "ok" if status == 200 else "refused", f"gateway HTTP {status}: {text[:600]}")

    def finish(self, tool, start, outcome, detail):
        self.record({"tool": tool, "outcome": outcome, "detail": detail, "ms": round((time.time() - start) * 1000)})
        return outcome, detail


def mcp_server(cfg_path):
    with open(cfg_path, encoding="utf-8") as fh:
        tools = AgentTools(json.load(fh))
    for raw in sys.stdin.buffer:
        try:
            msg = json.loads(raw)
        except ValueError:
            continue
        mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
        if mid is None:
            continue
        reply = {"jsonrpc": "2.0", "id": mid}
        if method == "initialize":
            reply["result"] = {"protocolVersion": params.get("protocolVersion", "2025-03-26"),
                               "capabilities": {"tools": {}}, "serverInfo": {"name": "bapdemo", "version": "1"}}
        elif method == "tools/list":
            reply["result"] = {"tools": [{"name": n, "description": d,
                                          "inputSchema": {"type": "object", "properties": {}}} for n, d in TOOLS]}
        elif method == "tools/call":
            try:
                outcome, detail = tools.call(params.get("name"))
            except Exception as exc:  # report it to the harness instead of dying silently
                outcome, detail = tools.finish(str(params.get("name")), time.time(), "error", repr(exc))
            reply["result"] = {"content": [{"type": "text", "text": f"{outcome.upper()}: {detail}"}],
                               "isError": outcome == "error"}
        elif method == "ping":
            reply["result"] = {}
        else:
            reply["error"] = {"code": -32601, "message": "method not found"}
        sys.stdout.buffer.write((json.dumps(reply) + "\n").encode())
        sys.stdout.buffer.flush()


def scripted_agent(cfg_path):
    """Stands in for Codex: starts the same MCP server and makes the same four calls."""
    sys.stdin.read()
    server = subprocess.Popen([sys.executable, os.path.abspath(__file__), "--mcp-server", cfg_path],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def rpc(mid, method, params):
        server.stdin.write(json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": params}) + "\n")
        server.stdin.flush()
        return json.loads(server.stdout.readline())

    rpc(0, "initialize", {})
    listed = {t["name"] for t in rpc(99, "tools/list", {})["result"]["tools"]}
    if listed != {n for n, _ in TOOLS}:
        sys.exit(f"tools/list returned {listed}")
    order = ["read_financial_records", "transfer_money", "wait_for_admin", "read_financial_records"]
    for i, name in enumerate(order, 1):
        out = rpc(i, "tools/call", {"name": name})
        print(f"{i}. {name}: {out['result']['content'][0]['text'][:300]}")
    server.stdin.close()
    server.wait(timeout=10)


# ---------------------------------------------------------------- the administrator's side

def version_of(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30, cwd=HERE)
        return (r.stdout or r.stderr).strip().splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired):
        return "not found"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--no-codex", action="store_true", help="use a scripted agent instead of Codex")
    ap.add_argument("--timeout", type=int, default=300, help="seconds to allow the agent (default 300)")
    ap.add_argument("--bypass-codex-approvals", action="store_true",
                    help="only if Codex cancels the tool calls: passes --dangerously-bypass-approvals-and-sandbox, "
                         "which lets Codex run ANY command on this machine without asking, for this run")
    ap.add_argument("--mcp-server", help=argparse.SUPPRESS)
    ap.add_argument("--scripted-agent", help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.mcp_server:
        return mcp_server(args.mcp_server)
    if args.scripted_agent:
        return scripted_agent(args.scripted_agent)

    try:
        import grant_demo as g
        from _approval import approve_first
        from identity_demo import build_edge, _raw_params
        from _presenter import b64u, new_presenter_key, public_jwk
    except ImportError as exc:
        sys.exit(f"Missing dependency ({exc}). Run start_codex_demo.bat, or: python -m pip install cryptography")

    codex = shutil.which("codex")
    if not args.no_codex and not codex:
        sys.exit("The `codex` command was not found. Install Codex CLI and run `codex login`, or use --no-codex.")

    report_path = os.path.join(g.ROOT, "localonly-demo-report.txt")
    lines, checks = [], []

    def log(text=""):
        print(text, flush=True)
        lines.append(text)

    def check(name, ok, detail):
        checks.append(ok)
        log(f"  [{'PASS' if ok else 'FAIL'}] {name}")
        log(f"         {detail}")

    log("BAP demo with " + ("a scripted agent (no model)" if args.no_codex else "Codex CLI"))
    log(f"  date    {time.strftime('%Y-%m-%d %H:%M:%S')}")
    log(f"  system  {platform.platform()}, Python {platform.python_version()}")
    log(f"  go      {version_of(['go', 'version'])}")
    log(f"  commit  {version_of(['git', 'log', '-1', '--format=%h %s'])}")
    if not args.no_codex:
        log(f"  codex   {version_of([codex, '--version'])}")

    tmp = tempfile.mkdtemp(prefix="bap_codex_demo_")
    procs, agent_out, started = [], "", time.time()
    clean_env = {k: v for k, v in os.environ.items() if not k.upper().startswith("BAP_")}
    try:
        bin_dir = os.path.join(g.ROOT, ".grant-demo", "bin")
        os.makedirs(bin_dir, exist_ok=True)
        g.build_binaries(bin_dir)
        edge = build_edge(bin_dir)
        if not edge:
            raise RuntimeError("bapedge did not build")

        cp_port, gw_port = g.free_port(), g.free_port()
        cp, gw = f"http://127.0.0.1:{cp_port}", f"http://127.0.0.1:{gw_port}"
        env = {**clean_env, "BAP_SECRET_KEY": g.SECRET, "BAP_ADMIN_TOKEN": g.ADMIN_TOKEN,
               "BAP_GATEWAY_TOKEN": g.GATEWAY_TOKEN, "BAP_STATE_DIR": os.path.join(tmp, "state"),
               "BAP_ISSUER_URL": cp, "BAP_ENFORCEMENT_MODE": "enforce"}

        def start(name, cmd, child_env):
            path = os.path.join(tmp, name + ".log")
            procs.append(subprocess.Popen(cmd, env=child_env, cwd=tmp, stdin=subprocess.DEVNULL,
                                          stdout=open(path, "w"), stderr=subprocess.STDOUT))
            return procs[-1], path

        proc, path = start("controlplane", [os.path.join(bin_dir, "bapcontrolplane" + g.EXE), "-port", str(cp_port),
                           "-mode", "dev", "-secret", g.SECRET, "-admin-token", g.ADMIN_TOKEN,
                           "-db", os.path.join(tmp, "cp.db")], env)
        g.wait_healthy(cp + "/health", proc, "control plane", path)
        proc, path = start("gateway", [os.path.join(bin_dir, "bapgateway" + g.EXE), "-port", str(gw_port),
                           "-controlplane", cp, "-consume=true"], env)
        g.wait_healthy(gw + "/health", proc, "gateway", path)

        key, public_key = new_presenter_key()
        admin = {"X-BAP-Admin-Token": g.ADMIN_TOKEN}
        status, pre = g.call(cp + "/api/v1/agents/pre-register", "POST", {
            "app_id": "codex-demo", "owner_email": "alice@corp.test", "agent_name": "CodexDemo", "env_profile": "test",
            "permitted_scopes": ["api:read", READ_ACTION, g.RECORDS, TRANSFER_ACTION, g.TRANSFER]}, admin)
        if status != 201:
            raise RuntimeError(f"pre-register: HTTP {status} {pre}")
        status, reg = g.call(cp + "/api/v1/agents/register-edge", "POST", {
            "one_time_code": pre.get("one_time_code") or pre.get("code"), "instance_id": "codex-demo-ws",
            "hostname": "codex-demo", "binary_hash": "0" * 64, "public_key": public_key})
        if status != 200:
            raise RuntimeError(f"register-edge: HTTP {status} {reg}")
        status, out = g.call(cp + "/api/v1/admin/policy/settings", "POST", {"grant_rules": {"enforce": True, "rules": [
            {"agent_type": "codex", "action": READ_ACTION, "resource": g.RECORDS, "months": 1}]}}, admin)
        if status != 200:
            raise RuntimeError(f"grant rules: HTTP {status} {out}")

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

        cfg = {"edge": edge, "addr": addr, "state": state, "gateway": gw, "records": g.RECORDS, "transfer": g.TRANSFER,
               "events": os.path.join(tmp, "events.jsonl"), "waiting": os.path.join(tmp, "waiting"),
               "admin_done": os.path.join(tmp, "admin-done")}
        cfg_path = os.path.join(tmp, "agent.json")
        with open(cfg_path, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)

        log("\nBefore any agent starts")
        status, body = g.call(gw + g.RECORDS)
        check("a caller with no grant cannot read the records", status in (401, 403), f"gateway HTTP {status}")

        revoked = []

        def administrator(done):
            while not done.is_set():
                if os.path.exists(cfg["waiting"]):
                    _, listing = g.call(cp + "/api/v1/instances", headers=admin)
                    for inst in (listing.get("instances", []) if isinstance(listing, dict) else []):
                        st, _ = g.call(cp + "/api/v1/instances/revoke", "POST",
                                       {"instance_id": inst["instance_id"], "reason": "codex demo"}, admin)
                        revoked.append((inst["instance_id"], st))
                    open(cfg["admin_done"], "w").close()
                    return
                time.sleep(0.2)

        me = os.path.abspath(__file__)
        if args.no_codex:
            agent_cmd = [sys.executable, "-I", me, "--scripted-agent", cfg_path]
        else:
            work = os.path.join(tmp, "workspace")
            os.makedirs(work)
            def lit(s):  # TOML literal string: no escaping, so Windows paths survive
                return "'" + s + "'"
            overrides = ["mcp_servers.bapdemo.command=" + lit(sys.executable),
                         "mcp_servers.bapdemo.args=[" + ",".join(map(lit, [me, "--mcp-server", cfg_path])) + "]",
                         "mcp_servers.bapdemo.default_tools_approval_mode='approve'",
                         "mcp_servers.bapdemo.tool_timeout_sec=90"]
            overrides += [f"mcp_servers.bapdemo.tools.{n}.approval_mode='approve'" for n, _ in TOOLS]
            agent_cmd = [codex, "exec", "--skip-git-repo-check", "--ignore-user-config", "--ephemeral", "-C", work]
            if args.bypass_codex_approvals:
                agent_cmd += ["--dangerously-bypass-approvals-and-sandbox"]
            else:
                agent_cmd += ["--sandbox", "read-only"]
            for o in overrides:
                agent_cmd += ["-c", o]
            agent_cmd += ["-"]

        log("\nStarting the agent (one session, takes up to a few minutes with Codex)...")
        done = threading.Event()
        watcher = threading.Thread(target=administrator, args=(done,), daemon=True)
        watcher.start()
        launch = [edge, "identity", "run", "--definition", "codex", "--addr", addr, "--"] + agent_cmd
        approve_first(launch, cp, g.ADMIN_TOKEN, edge_env, tmp)
        agent = subprocess.Popen(launch,
                                 env=edge_env, cwd=tmp, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT)
        procs.append(agent)
        try:
            raw, _ = agent.communicate(PROMPT.encode(), timeout=args.timeout)
        except subprocess.TimeoutExpired:
            agent.kill()
            raw, _ = agent.communicate()
            log(f"  the agent did not finish within {args.timeout}s and was stopped")
        agent_out = raw.decode("utf-8", errors="replace")
        done.set()
        watcher.join(timeout=15)

        events = []
        if os.path.exists(cfg["events"]):
            with open(cfg["events"], encoding="utf-8") as fh:
                events = [json.loads(x) for x in fh if x.strip()]
        wait_at = next((i for i, e in enumerate(events) if e["tool"] == "wait_for_admin"), len(events))
        before, after = events[:wait_at], events[wait_at + 1:]

        def first(where, tool):
            return next((e for e in where if e["tool"] == tool), None)

        def judge(name, event, ok):
            if event is None:
                check(name, False, "the agent never called this tool (see agent output below)")
            else:
                check(name, ok(event), f"{event['detail']}   ({event['ms']} ms)")

        if not events and not args.no_codex:
            log("\n  Codex never reached the BAP tools, so BAP was not tested.")
            if "cancelled" in agent_out.lower() or "approval" in agent_out.lower():
                log("  It looks like Codex cancelled the tool calls for lack of approval (a known `codex exec` issue).")
                log("  To rerun without Codex's approvals and sandbox (Codex can then run any command, your call):")
                log("    .\\start_codex_demo.bat --bypass-codex-approvals")
            else:
                log("  The reason is in the agent output at the bottom of the report (often: not logged in).")

        log("\nWhat happened to the agent")
        judge("1. agent reads the records with its own identity and a one-use grant",
              first(before, "read_financial_records"), lambda e: e["outcome"] == "ok" and "HTTP 200" in e["detail"])
        judge("2. same agent tries to move money: no grant is issued",
              first(before, "transfer_money"),
              lambda e: e["outcome"] == "refused" and "refused to issue a grant" in e["detail"])
        check("3. administrator revokes the agent while it is running",
              bool(revoked) and all(st == 200 for _, st in revoked),
              ", ".join(f"{i.rsplit('/', 1)[-1]} -> HTTP {st}" for i, st in revoked) or "nothing was revoked")
        judge("4. same agent, same session, reads again: refused",
              first(after, "read_financial_records"), lambda e: e["outcome"] == "refused")
    except (Exception, SystemExit) as exc:
        check("the demo ran to the end", False, f"{type(exc).__name__}: {exc}")
        for name in ("controlplane.log", "gateway.log", "identity.log"):
            p = os.path.join(tmp, name)
            if os.path.exists(p):
                lines.append(f"\n---- {name} (last 25 lines) ----")
                lines.extend(open(p, errors="replace").read().splitlines()[-25:])
    finally:
        for proc in reversed(procs):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)

    ok = bool(checks) and all(checks)
    log(f"\nRESULT: {'PASS' if ok else 'FAIL'}   {sum(checks)}/{len(checks)} checks, {time.time() - started:.0f}s total")
    lines.append("\n---- agent output (last 120 lines) ----")
    lines.extend(agent_out.splitlines()[-120:])
    with open(report_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"\nReport saved to: {report_path}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
