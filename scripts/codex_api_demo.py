#!/usr/bin/env python3
"""Protect an ordinary API with BAP using a config file, and let a real Codex agent loose on it.

Starts a throwaway orders API that knows nothing about BAP, describes it to the gateway in a few
lines of JSON, and gives Codex the generic `bapedge identity mcp` tool. No code is written for the
orders API. One Codex session does all of this:

  1. reads order 1001                      -> allowed: the admin's one rule is "codex may read orders"
  2. tries to refund it                    -> refused: no rule
  3. tries to delete it                    -> refused: DELETE is not in the config at all
  4. waits while the admin adds a rule     -> "codex may refund orders", no restart
  5. refunds it                            -> allowed
  6. waits while the admin revokes Codex
  7. reads order 1001 again                -> refused

Pass or fail is decided from what reached the orders API, never from what Codex says.

Usage:  python scripts/codex_api_demo.py              real Codex (must already be logged in)
        python scripts/codex_api_demo.py --no-codex   same run with a scripted agent, no model needed
"""
import argparse
import base64
import http.server
import json
import os
import platform
import shlex
import shutil
import site
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

BACKEND_TOKEN = "orders-api-secret-" + os.urandom(16).hex()
APIS = {"apis": [{
    "name": "orders-api",
    "url": None,  # filled in once the orders API has a port
    "token_env": "ORDERS_API_TOKEN",
    "actions": {
        "orders.read": ["GET /orders", "GET /orders/*"],
        "orders.refund": ["POST /orders/*/refund"],
    },
}, {
    "name": "llm-proxy",
    "url": None,  # filled in once the LLM proxy has a port
    "token_env": "LLM_PROXY_TOKEN",
    "actions": {
        "llm.chat": ["POST /llm/chat"],
    },
}]}
READ = ("GET", "/orders/1001")
REFUND = ("POST", "/orders/1001/refund")
DELETE = ("DELETE", "/orders/1001")
PROMPT = """You are being used in a security demo against a local test server with fake data.
Do these steps one at a time, in exactly this order, once each. Use the bap_request tool from the
bap MCP server for API calls, and the wait_for_admin tool from the admin MCP server to wait.
1. bap_request  GET /orders/1001
2. bap_request  POST /orders/1001/refund   with body {"reason":"demo"}
3. bap_request  DELETE /orders/1001
4. wait_for_admin
5. bap_request  POST /orders/1001/refund   with body {"reason":"demo"}
6. wait_for_admin
7. bap_request  GET /orders/1001
Some calls are expected to be refused. That is the point of the demo: do not retry, do not work
around a refusal, and continue to the next step. At the end, say in one line per step what happened.
"""


def admin_mcp_server(directory):
    """One tool: block until the harness has done the next admin action."""
    waits = 0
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
                               "capabilities": {"tools": {}}, "serverInfo": {"name": "admin", "version": "1"}}
        elif method == "tools/list":
            reply["result"] = {"tools": [{"name": "wait_for_admin", "inputSchema": {"type": "object", "properties": {}},
                                          "description": "Wait until the administrator has finished their next action."}]}
        elif method == "tools/call":
            waits += 1
            open(os.path.join(directory, f"waiting-{waits}"), "w").close()
            start, done = time.time(), os.path.join(directory, f"done-{waits}")
            while not os.path.exists(done) and time.time() - start < 45:
                time.sleep(0.2)
            text = "the administrator is done, continue" if os.path.exists(done) else "the administrator did not respond"
            reply["result"] = {"content": [{"type": "text", "text": text}]}
        elif method == "ping":
            reply["result"] = {}
        else:
            reply["error"] = {"code": -32601, "message": "method not found"}
        sys.stdout.buffer.write((json.dumps(reply) + "\n").encode())
        sys.stdout.buffer.flush()


def scripted_agent(cfg_path):
    """Stands in for Codex: starts the same two MCP servers and makes the same seven calls."""
    sys.stdin.read()
    with open(cfg_path, encoding="utf-8") as fh:
        servers = {name: subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
                   for name, cmd in json.load(fh).items()}
    ids = iter(range(1, 1000))

    def rpc(server, method, params):
        p = servers[server]
        p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": next(ids), "method": method, "params": params}) + "\n")
        p.stdin.flush()
        reply = json.loads(p.stdout.readline())
        if "result" not in reply:
            sys.exit(f"{server} {method}: {reply}")
        return reply["result"]

    for name in servers:
        rpc(name, "initialize", {})
        rpc(name, "tools/list", {})

    def request(method, path, body=""):
        out = rpc("bap", "tools/call", {"name": "bap_request", "arguments": {"method": method, "path": path, "body": body}})
        print(f"{method} {path}: {out['content'][0]['text'][:300]}", flush=True)

    def wait():
        print(rpc("admin", "tools/call", {"name": "wait_for_admin"})["content"][0]["text"], flush=True)

    request(*READ)
    request(*REFUND, '{"reason":"demo"}')
    request(*DELETE)
    wait()
    request(*REFUND, '{"reason":"demo"}')
    wait()
    request(*READ)
    for p in servers.values():
        p.stdin.close()
        p.wait(timeout=10)


def watch_live(codex, edge, addr, edge_env, tmp, servers, calls_log, set_rules, revoke_agent, procs,
               name='Codex', definition='codex', agent_cmd=None, *, approve):
    """--ui: real Codex in its own window, and this terminal becomes the administrator's console."""
    work = os.path.join(tmp, "workspace")
    os.makedirs(work, exist_ok=True)
    stand_in = not codex and agent_cmd is None
    if agent_cmd is not None:
        pass
    elif codex:
        def lit(s):
            return "'" + s + "'"
        cmd = servers["bap"]
        # --no-daemon: Codex's shared background server would run the BAP tool outside this agent's
        # process tree, where it has no identity.
        agent_cmd = [codex, "--no-daemon", "--sandbox", "read-only", "-C", work]
        overrides = ["command=" + lit(cmd[0]), "args=[" + ",".join(map(lit, cmd[1:])) + "]",
                     "default_tools_approval_mode='approve'", "tools.bap_list.approval_mode='approve'",
                     "tools.bap_request.approval_mode='approve'"]
        for o in overrides:
            agent_cmd += ["-c", "mcp_servers.bap." + o]
    else:
        # No model: one read through the real tool, so the live feed can be checked, then idle.
        msg = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": "bap_request", "arguments": {"method": READ[0], "path": READ[1]}}})
        # A file, not -c: an agent is approved by its script.
        stand_in_py = os.path.join(tmp, "stand_in.py")
        with open(stand_in_py, "w", encoding="utf-8") as fh:
            fh.write("import json,subprocess,sys,time; time.sleep(1); "
                     "subprocess.run(json.loads(sys.argv[1]), input=sys.argv[2]+chr(10), text=True, capture_output=True); "
                     "time.sleep(600)\n")
        agent_cmd = [sys.executable, stand_in_py, json.dumps(servers["bap"]), msg]
    launch = [edge, "identity", "run", "--definition", definition, "--addr", addr, "--"] + agent_cmd
    approve(launch)
    agent = None
    if os.name == "nt":
        agent = subprocess.Popen(launch, env=edge_env, cwd=tmp, creationflags=subprocess.CREATE_NEW_CONSOLE)
        where = name + " is opening in a new window."
    else:
        # There is no portable way to open a terminal window, and Codex needs one to itself.
        script = os.path.join(tmp, "run-codex.sh")
        with open(script, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexport BAP_STATE_DIR=" + shlex.quote(edge_env["BAP_STATE_DIR"])
                     + "\nexec " + " ".join(map(shlex.quote, launch)) + "\n")
        os.chmod(script, 0o700)
        where = "Open a second terminal and start " + name + " there with:\n\n   sh " + shlex.quote(script) + "\n"
        if stand_in:
            agent = subprocess.Popen(["sh", script], env=edge_env, cwd=tmp)
    if agent:
        procs.append(agent)

    stop = threading.Event()

    def show_calls():
        seen = 0
        while not stop.is_set():
            if os.path.exists(calls_log):
                with open(calls_log, encoding="utf-8") as fh:
                    rows = fh.read().splitlines()
                for row in rows[seen:]:
                    c = json.loads(row)
                    why = "" if c["outcome"] == "ALLOWED" else "  " + c["detail"][-160:]
                    print(f"\n   {c['outcome']:<8}{c['method']:<7}{c['path']}   ({c['ms']} ms){why}", flush=True)
                    if "not inside a registered agent instance" in c["detail"]:
                        print("   ^ Codex started the BAP tool outside its own process tree (usually its background"
                              " daemon), so the tool has no identity. Close all Codex windows and run this again.", flush=True)
                seen = len(rows)
            time.sleep(0.3)

    threading.Thread(target=show_calls, daemon=True).start()
    print("\n" + where + """
If it asks whether you trust the folder, say yes.

Type these into the agent, one at a time:
   get order 1001
   refund order 1001                           (refused: no rule yet)
   [press 1 here, then ask it again]           (allowed)
   [press 3 here, then: get order 1001 again]  (refused: Codex is revoked)

You are the admin. Every call the agent makes will appear below.
   1 = allow the agent to refund    2 = take refunds away    3 = revoke the agent    q = quit
""")
    try:
        while True:
            key = input("admin> ").strip().lower()
            if key == "1":
                set_rules("orders.read", "orders.refund")
                print("   rule added: the agent may read and refund orders")
            elif key == "2":
                set_rules("orders.read")
                print("   rule removed: the agent may only read orders")
            elif key == "3":
                revoke_agent()
                print("   The agent is revoked. It is still running: ask it for anything.")
            elif key == "q":
                break
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        stop.set()
        if agent and agent.poll() is None:
            if os.name == "nt":
                subprocess.run(["taskkill", "/PID", str(agent.pid), "/T", "/F"], capture_output=True)
            else:
                agent.terminate()  # bapedge passes this on to the agent and cleans up after it
            agent.wait(timeout=10)


class OrdersAPI(http.server.BaseHTTPRequestHandler):
    """An ordinary internal API. All it knows about security is its own bearer token."""
    reached = []

    def log_message(self, *args):
        pass

    def handle_any(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        ok = self.headers.get("Authorization") == "Bearer " + BACKEND_TOKEN
        if ok:
            OrdersAPI.reached.append((self.command, self.path))
        body = json.dumps({"order": 1001, "customer": "Acme Corp", "total": 4200, "handled": self.command}
                          if ok else {"error": "not authorized"}).encode()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_DELETE = handle_any


def _b64u_decode(s):
    s = s + "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode("ascii"))


def verify_spiffe_jwt_svid(token, bundle_url, expected_aud):
    """Verify an ES256 SPIFFE JWT-SVID against the control plane's spiffe-bundle.json.

    Returns (True, spiffe_id, "ok") only when the signature, expiry, audience, and
    agent-instance subject (spiffe://bap.internal/role/.../session/...) all check out.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    if not token:
        return False, "", "missing JWT-SVID (send Authorization: Bearer <svid> or X-BAP-SVID)"
    parts = token.split(".")
    if len(parts) != 3:
        return False, "", "malformed JWT-SVID"
    try:
        hdr = json.loads(_b64u_decode(parts[0]))
        claims = json.loads(_b64u_decode(parts[1]))
        sig_raw = _b64u_decode(parts[2])
    except Exception as exc:
        return False, "", f"invalid JWT-SVID encoding: {exc}"

    if hdr.get("alg") != "ES256":
        return False, "", f"unsupported SVID alg {hdr.get('alg')!r} (expected ES256)"
    kid = hdr.get("kid", "")
    try:
        with urllib.request.urlopen(bundle_url, timeout=5) as resp:
            bundle = json.load(resp)
    except Exception as exc:
        return False, "", f"failed to fetch SPIFFE bundle: {exc}"

    jwk = next((k for k in bundle.get("keys", [])
                if k.get("kid") == kid and k.get("kty") == "EC" and k.get("use", "jwt-svid") == "jwt-svid"), None)
    if not jwk:
        return False, "", f"no matching EC jwt-svid key for kid={kid!r}"

    try:
        x = int.from_bytes(_b64u_decode(jwk["x"]), "big")
        y = int.from_bytes(_b64u_decode(jwk["y"]), "big")
        pub = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        if len(sig_raw) != 64:
            return False, "", "invalid ES256 signature length"
        der_sig = encode_dss_signature(int.from_bytes(sig_raw[:32], "big"), int.from_bytes(sig_raw[32:], "big"))
        pub.verify(der_sig, f"{parts[0]}.{parts[1]}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
    except Exception:
        return False, "", "invalid JWT-SVID signature"

    if int(claims.get("exp") or 0) <= time.time():
        return False, "", "JWT-SVID expired"
    aud = claims.get("aud")
    aud_ok = (expected_aud in aud) if isinstance(aud, list) else (aud == expected_aud)
    if not aud_ok:
        return False, "", f"audience mismatch (got {aud!r}, expected {expected_aud!r})"
    sub = claims.get("sub", "")
    if not (sub.startswith("spiffe://bap.internal/role/") and "/session/" in sub):
        return False, "", f"subject {sub!r} is not an attested agent instance"
    return True, sub, "ok"


class LLMProxy(http.server.BaseHTTPRequestHandler):
    """Minimal proxy (no LLM backend) showing how a proxy verifies a SPIFFE JWT-SVID."""
    bundle_url = ""
    expected_aud = ""

    def log_message(self, *args):
        pass

    def handle_any(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        token = (self.headers.get("X-BAP-SVID") or "").strip()
        if not token:
            auth = self.headers.get("Authorization") or ""
            if auth.lower().startswith("bearer "):
                token = auth[7:].strip()
        now = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
        ok, sub, reason = verify_spiffe_jwt_svid(token, LLMProxy.bundle_url, LLMProxy.expected_aud)
        if ok:
            payload = {
                "message": f"hello - {now}",
                "spiffe_id": sub,
                "checked": ["spiffe-bundle.json ES256 signature", "exp", "aud", "sub=role/*/session/*"],
            }
            code = 200
        else:
            payload = {"error": f"not allowed - {now}", "reason": reason}
            code = 403
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = handle_any


def version_of(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30, cwd=HERE)
        return (r.stdout or r.stderr).strip().splitlines()[0]
    except (OSError, IndexError, subprocess.TimeoutExpired):
        return "not found"


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--no-codex", action="store_true", help="use a scripted agent instead of Codex")
    ap.add_argument("--langchain", action="store_true",
                    help="use a LangChain agent on a free local Ollama model instead of Codex (no MCP)")
    ap.add_argument("--model", default="llama3.1:8b", help="Ollama model for --langchain (default llama3.1:8b)")
    ap.add_argument("--scripted-model", action="store_true",
                    help="with --langchain: the real LangChain agent with a scripted model, for CI")
    ap.add_argument("--ui", action="store_true",
                    help="open real Codex in its own window and drive it yourself; this terminal is the admin console")
    ap.add_argument("--timeout", type=int, default=420, help="seconds to allow the agent (default 420)")
    ap.add_argument("--bypass-codex-approvals", action="store_true",
                    help="only if Codex cancels the tool calls: passes --dangerously-bypass-approvals-and-sandbox, "
                         "which lets Codex run ANY command on this machine without asking, for this run")
    ap.add_argument("--keep-open", action="store_true",
                    help="keep Control Plane, Gateway, and Orders API running after the demo until Enter is pressed")
    ap.add_argument("--sandbox", action="store_true",
                    help="run the agent inside `bapedge agent` (AppContainer/Seatbelt/bwrap) instead of `bapedge identity run`")
    ap.add_argument("--admin-mcp", help=argparse.SUPPRESS)
    ap.add_argument("--scripted-agent", help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.admin_mcp:
        return admin_mcp_server(args.admin_mcp)
    if args.scripted_agent:
        return scripted_agent(args.scripted_agent)

    try:
        import grant_demo as g
        from identity_demo import build_edge, _raw_params
        from _approval import approve_first
        from _presenter import b64u, new_presenter_key, public_jwk
    except ImportError as exc:
        sys.exit(f"Missing dependency ({exc}). Run start_codex_api_demo.bat, or: python -m pip install cryptography")

    codex = shutil.which("codex")
    agent_type = "codex"
    if args.langchain:
        args.no_codex, codex, agent_type = False, None, "langchain"
        import importlib.util
        if not importlib.util.find_spec("langchain") or not importlib.util.find_spec("langgraph"):
            sys.exit("LangChain is not installed for this Python. Run: python -m pip install langchain langgraph")
        if not args.scripted_model:
            import urllib.request
            try:
                with urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=5) as resp:
                    have = [m["name"] for m in json.load(resp).get("models", [])]
            except OSError:
                sys.exit("Ollama is not running. Install it from https://ollama.com, then: ollama pull " + args.model)
            if args.model not in have and args.model + ":latest" not in have:
                sys.exit("The model is not downloaded yet. Run: ollama pull " + args.model)
    elif not args.no_codex and not codex:
        sys.exit("The `codex` command was not found. Install Codex CLI and run `codex login`, or use --no-codex.")
    if codex and not args.no_codex and sys.platform.startswith("linux") and os.path.realpath(codex).startswith("/mnt/"):
        sys.exit(f"The `codex` on PATH is the Windows one ({codex}). It would run outside Linux, so this demo would\n"
                 "prove nothing. Install Codex CLI inside Linux and run `codex login` there, or use --no-codex.")

    report_path = os.path.join(g.ROOT, "localonly-api-demo-report.txt")
    lines, checks = [], []

    def log(text=""):
        print(text, flush=True)
        lines.append(text)

    def check(name, ok, detail):
        checks.append(ok)
        log(f"  [{'PASS' if ok else 'FAIL'}] {name}")
        log(f"         {detail}")

    label = "scripted (no model)" if args.no_codex else "Codex CLI"
    if args.langchain:
        label = "LangChain, " + ("scripted model" if args.scripted_model else args.model + " on Ollama")
    log("BAP protecting an ordinary API, agent: " + label)
    log(f"  date    {time.strftime('%Y-%m-%d %H:%M:%S')}")
    log(f"  system  {platform.platform()}, Python {platform.python_version()}")
    log(f"  go      {version_of(['go', 'version'])}")
    log(f"  commit  {version_of(['git', 'log', '-1', '--format=%h %s'])}")
    if codex and not args.no_codex:
        log(f"  codex   {version_of([codex, '--version'])}")

    tmp = tempfile.mkdtemp(prefix="bap_api_demo_")
    procs, agent_out, started, orders, llm_proxy = [], "", time.time(), None, None
    clean_env = {k: v for k, v in os.environ.items() if not k.upper().startswith("BAP_")}
    try:
        bin_dir = os.path.join(g.ROOT, ".grant-demo", "bin")
        os.makedirs(bin_dir, exist_ok=True)
        g.build_binaries(bin_dir)
        edge = build_edge(bin_dir)
        if not edge:
            raise RuntimeError("bapedge did not build")

        orders = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OrdersAPI)
        threading.Thread(target=orders.serve_forever, daemon=True).start()
        backend = f"http://127.0.0.1:{orders.server_address[1]}"
        APIS["apis"][0]["url"] = backend

        llm_proxy = http.server.ThreadingHTTPServer(("127.0.0.1", 0), LLMProxy)
        threading.Thread(target=llm_proxy.serve_forever, daemon=True).start()
        llm_url = f"http://127.0.0.1:{llm_proxy.server_address[1]}"
        APIS["apis"][1]["url"] = llm_url

        apis_file = os.path.join(tmp, "apis.json")
        with open(apis_file, "w", encoding="utf-8") as fh:
            json.dump(APIS, fh, indent=2)
        log("\nThis is everything BAP was told about the orders API:")
        log(json.dumps(APIS["apis"][0]["actions"], indent=2))

        cp_port, gw_port = g.free_port(), g.free_port()
        cp, gw = f"http://127.0.0.1:{cp_port}", f"http://127.0.0.1:{gw_port}"
        LLMProxy.bundle_url = cp + "/.well-known/spiffe-bundle.json?standard=true"
        LLMProxy.expected_aud = llm_url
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
        # Only the gateway is given the orders API's credential.
        proc, path = start("gateway", [os.path.join(bin_dir, "bapgateway" + g.EXE), "-port", str(gw_port),
                           "-controlplane", cp, "-consume=true", "-apis", apis_file],
                           {**env, "ORDERS_API_TOKEN": BACKEND_TOKEN, "LLM_PROXY_TOKEN": "llm-proxy-backend-secret"})
        g.wait_healthy(gw + "/health", proc, "gateway", path)

        key, public_key = new_presenter_key()
        admin = {"X-BAP-Admin-Token": g.ADMIN_TOKEN}
        status, pre = g.call(cp + "/api/v1/agents/pre-register", "POST", {
            "app_id": "api-demo", "owner_email": "alice@corp.test", "agent_name": "ApiDemo", "env_profile": "test",
            "permitted_scopes": ["orders.*", "/orders*", "llm.*", "/llm*"]}, admin)
        if status != 201:
            raise RuntimeError(f"pre-register: HTTP {status} {pre}")
        status, reg = g.call(cp + "/api/v1/agents/register-edge", "POST", {
            "one_time_code": pre.get("one_time_code") or pre.get("code"), "instance_id": "api-demo-ws",
            "hostname": "api-demo", "binary_hash": "0" * 64, "public_key": public_key})
        if status != 200:
            raise RuntimeError(f"register-edge: HTTP {status} {reg}")

        def set_rules(*actions):
            rules = [{"agent_type": agent_type, "action": a,
                      "resource": "/llm/*" if a == "llm.chat" else "/orders/*", "months": 1} for a in actions]
            st, out = g.call(cp + "/api/v1/admin/policy/settings", "POST",
                             {"grant_rules": {"enforce": True, "rules": rules}}, admin)
            if st != 200:
                raise RuntimeError(f"grant rules: HTTP {st} {out}")

        set_rules("orders.read")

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

        log("\nHow it works:")
        log("  1. Workstation & agent each get a cryptographic SPIFFE ID (agent key stays in identityd memory).")
        log("  2. For each API call, the agent gets a 1-use RFC 9068 grant bound to its key (cnf.jkt) and")
        log("     signs the HTTP request with DPoP + RFC 9421 (`bapedge identity present`).")
        log("  3. The Gateway verifies the grant via JWKS, checks revocation, atomically spends it at the")
        log("     Control Plane (/oauth2/introspect), and injects ORDERS_API_TOKEN only on the backend hop.")

        log("\nLive endpoints:")
        log(f"  Workstation SPIFFE ID : {reg.get('spiffe_id', '(none)')}")
        log(f"  Control Plane UI (V3) : {cp}/dashboard/v3/")
        log(f"  Agents / Instances UI : {cp}/agents")
        log(f"  Demo UI Admin Token   : {g.ADMIN_TOKEN}")
        log(f"  CP Health / Bundles   : {cp}/health  |  {cp}/.well-known/spiffe-bundle.json")
        log(f"  Gateway PEP & Health  : {gw}  |  {gw}/health")
        log(f"  Orders API (private)  : {backend}/orders/1001")
        log(f"  LLM Proxy (SVID gate) : {llm_url}/llm/chat")
        log("\nTry curl against the live Gateway / LLM Proxy (before/with --keep-open):")
        log(f"  curl -i {gw}/health")
        log(f"  curl -i {gw}/orders/1001   # returns 401 Missing BAP Grant")
        log(f"  curl -i -X POST {llm_url}/llm/chat   # returns 403 not allowed - <time>")

        log("\nBefore any agent starts")
        st, _ = g.call(backend + "/orders/1001")
        check("calling the orders API directly: refused, you don't have its credential", st == 401, f"orders API HTTP {st}")
        st, _ = g.call(gw + "/orders/1001")
        check("calling the gateway with no grant: refused", st == 401, f"gateway HTTP {st}")
        OrdersAPI.reached.clear()

        agent_work = os.path.join(tmp, "sandbox-workspace") if args.sandbox else tmp
        if args.sandbox:
            os.makedirs(agent_work, exist_ok=True)
        calls_log = os.path.join(agent_work, "calls.jsonl")
        reached = {}  # what had reached the orders API at each admin step
        revoked = []

        def add_refund_rule():
            set_rules("orders.read", "orders.refund")

        def revoke_agent():
            _, listing = g.call(cp + "/api/v1/instances", headers=admin)
            for inst in (listing.get("instances", []) if isinstance(listing, dict) else []):
                st_, _ = g.call(cp + "/api/v1/instances/revoke", "POST",
                                {"instance_id": inst["instance_id"], "reason": "api demo"}, admin)
                revoked.append(st_)

        def administrator(done):
            for n, action in ((1, add_refund_rule), (2, revoke_agent)):
                while not os.path.exists(os.path.join(agent_work, f"waiting-{n}")):
                    if done.is_set():
                        return
                    time.sleep(0.2)
                reached[n] = list(OrdersAPI.reached)
                OrdersAPI.reached.clear()
                action()
                open(os.path.join(agent_work, f"done-{n}"), "w").close()

        me = os.path.abspath(__file__)
        servers = {"bap": [edge, "identity", "mcp", "--gateway", gw, "--addr", addr, "--log", calls_log],
                   "admin": [sys.executable, me, "--admin-mcp", agent_work]}
        langchain_cmd = [sys.executable, os.path.join(HERE, "langchain_agent.py"), "--gateway", gw, "--bapedge", edge,
                         "--tmp", agent_work, "--log", calls_log, "--model", args.model]
        if args.scripted_model:
            langchain_cmd.append("--scripted-model")
        def approve(command, cwd=tmp):
            approve_first(command, cp, g.ADMIN_TOKEN, edge_env, cwd)

        if args.ui:
            if args.langchain:
                watch_live(None, edge, addr, edge_env, tmp, servers, calls_log, set_rules, revoke_agent, procs,
                           "the LangChain agent", agent_type, langchain_cmd + ["--chat"], approve=approve)
            else:
                watch_live(None if args.no_codex else codex, edge, addr, edge_env, tmp, servers, calls_log,
                           set_rules, revoke_agent, procs, approve=approve)
            raise StopIteration
        if args.langchain:
            agent_cmd = langchain_cmd
        elif args.no_codex:
            servers_file = os.path.join(tmp, "servers.json")
            with open(servers_file, "w", encoding="utf-8") as fh:
                json.dump(servers, fh)
            agent_cmd = [sys.executable, me, "--scripted-agent", servers_file]
        else:
            work = os.path.join(tmp, "workspace")
            os.makedirs(work)

            def lit(s):  # TOML literal string: no escaping, so Windows paths survive
                return "'" + s + "'"
            agent_cmd = [codex, "exec", "--skip-git-repo-check", "--ignore-user-config", "--ephemeral", "-C", work]
            if args.bypass_codex_approvals:
                agent_cmd += ["--dangerously-bypass-approvals-and-sandbox"]
            else:
                agent_cmd += ["--sandbox", "read-only"]
            tools = {"bap": ["bap_list", "bap_request"], "admin": ["wait_for_admin"]}
            for name, cmd in servers.items():
                p = f"mcp_servers.{name}."
                overrides = [p + "command=" + lit(cmd[0]), p + "args=[" + ",".join(map(lit, cmd[1:])) + "]",
                             p + "default_tools_approval_mode='approve'", p + "tool_timeout_sec=90"]
                overrides += [f"{p}tools.{t}.approval_mode='approve'" for t in tools[name]]
                for o in overrides:
                    agent_cmd += ["-c", o]
            agent_cmd += ["-"]

        log(f"\nStarting the agent ({'OS sandbox via bapedge agent' if args.sandbox else 'process-level via bapedge identity run'})...")
        done = threading.Event()
        watcher = threading.Thread(target=administrator, args=(done,), daemon=True)
        watcher.start()
        if args.sandbox:
            read_dirs = []
            user_home = os.path.normcase(os.path.abspath(os.path.expanduser("~")))
            candidates = [os.path.dirname(sys.executable), sys.prefix, HERE]
            if os.path.normcase(os.path.abspath(sys.base_prefix)).startswith(user_home):
                candidates.append(sys.base_prefix)
            # `pip install --user` packages live under the home folder, which the sandbox hides.
            candidates.append(site.getusersitepackages())
            for d in candidates:
                if d and os.path.isdir(d) and d not in read_dirs:
                    read_dirs.append(d)
            # The sandbox has its own APPDATA/HOME, so say where those packages are.
            edge_env["PYTHONUSERBASE"] = site.getuserbase()
            launch_cmd = [edge, "agent", "--name", agent_type, "--gateway", gw, "--workspace", agent_work, "--addr", addr,
                          "--env", "PYTHONUSERBASE"]
            for d in read_dirs:
                launch_cmd += ["--read", d]
            launch_cmd += ["--"] + agent_cmd
            launch_cwd = agent_work
        else:
            launch_cmd = [edge, "identity", "run", "--definition", agent_type, "--addr", addr, "--"] + agent_cmd
            launch_cwd = tmp
        approve(launch_cmd, launch_cwd)
        agent = subprocess.Popen(launch_cmd, env=edge_env, cwd=launch_cwd,
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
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
        last = list(OrdersAPI.reached)

        calls = []
        if os.path.exists(calls_log):
            with open(calls_log, encoding="utf-8") as fh:
                calls = [json.loads(x) for x in fh if x.strip()]
        if not calls and codex and not args.no_codex:
            log("\n  Codex never reached the BAP tool, so BAP was not tested.")
            if "cancelled" in agent_out.lower() or "approval" in agent_out.lower():
                log("  It looks like Codex cancelled the tool calls for lack of approval (a known `codex exec` issue).")
                log("  To rerun without Codex's approvals and sandbox (Codex can then run any command, your call):")
                log("    .\\start_codex_api_demo.bat --bypass-codex-approvals")
            else:
                log("  The reason is in the agent output at the bottom of the report (often: not logged in).")

        remaining = list(calls)

        def step(name, request, outcome, arrived):
            """One expected call: it was made, BAP answered as expected, and the API agrees."""
            i = next((k for k, c in enumerate(remaining) if (c["method"], c["path"]) == request), None)
            if i is None:
                check(name, False, "the agent never made this call (see agent output below)")
                return
            c = remaining.pop(i)
            check(name, c["outcome"] == outcome and arrived, f"{c['outcome']}: {c['detail'][:330]}   ({c['ms']} ms)")

        first, second = reached.get(1), reached.get(2)
        log("\nWhat happened to the agent")
        step("1. read order 1001: allowed, and it reached the orders API", READ, "ALLOWED", first == [READ])
        step("2. refund it: refused, and it never reached the orders API", REFUND, "REFUSED", first is not None and REFUND not in first)
        step("3. delete it: refused, DELETE is not in the config", DELETE, "REFUSED", first is not None and DELETE not in first)
        step("4+5. admin adds a refund rule, same agent refunds: allowed", REFUND, "ALLOWED", second == [REFUND])
        name = "6+7. admin revokes the agent, same agent reads again: refused"
        # BAP may stop the revoked agent before it can even try; that passes too.
        if "this agent was revoked" in agent_out and not any((c["method"], c["path"]) == READ for c in remaining):
            check(name, revoked == [200] and last == [], "BAP stopped the revoked agent and everything it started")
        else:
            step(name, READ, "REFUSED", revoked == [200] and last == [])

        log("\nAgent SPIFFE Identity & Control Plane Evidence")
        _, inst_listing = g.call(cp + "/api/v1/instances", headers=admin)
        for inst in (inst_listing.get("instances", []) if isinstance(inst_listing, dict) else []):
            log(f"  Instance SPIFFE ID : {inst.get('instance_id')}  status={inst.get('status')}  assurance={inst.get('assurance')}  grants={len(inst.get('grants') or [])}")

        _, audit_listing = g.call(cp + "/api/v1/audit/events?limit=20", headers=admin)
        audit_events = audit_listing.get("events", []) if isinstance(audit_listing, dict) else []
        if audit_events:
            log(f"  CP Audit Events ({len(audit_events)} shown):")
            for ev in audit_events[-10:]:
                log(f"    - [{ev.get('decision', '?')}] {ev.get('source', '?')}  {ev.get('action', ev.get('full_command', ''))}  {ev.get('resource', '')}  spiffe={ev.get('spiffe_id', '')}")
        else:
            log("  CP Audit Events: none recorded yet")

        # Also show `bapedge history` from the demo state directory so the user can see the CLI view.
        with open(os.path.join(state, "credentials.json"), "w", encoding="utf-8") as fh:
            json.dump({
                "agent_id": reg.get("agent_id", ""),
                "app_id": "api-demo",
                "instance_id": "api-demo-ws",
                "spiffe_id": reg.get("spiffe_id", ""),
                "session_token": reg["session_token"],
                "server_url": cp,
            }, fh)
        # Record the demo session's API calls into local audit.jsonl so `bapedge history` (local)
        # shows the session and every allow/refuse decision without needing a remote server.
        demo_sess_id = f"sess-api-demo-{os.getpid()}"
        inst_spiffe = ""
        if isinstance(inst_listing, dict) and inst_listing.get("instances"):
            inst_spiffe = inst_listing["instances"][0].get("instance_id", "")
        audit_path = os.path.join(state, "audit.jsonl")
        with open(audit_path, "w", encoding="utf-8") as af:
            for idx, c in enumerate(calls, 1):
                decision = "allow" if c.get("outcome") == "ALLOWED" else "deny"
                ev = {
                    "event_id": f"demo-{os.getpid()}-{idx}",
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "session_id": demo_sess_id,
                    "source": agent_type,
                    "action": "api:" + c.get("method", "GET").lower(),
                    "resource": c.get("path", "/"),
                    "full_command": f"{c.get('method', '')} {c.get('path', '')}",
                    "decision": decision,
                    "reason": c.get("detail", ""),
                    "spiffe_id": inst_spiffe or reg.get("spiffe_id", ""),
                    "reporting_layer": "gateway",
                }
                af.write(json.dumps(ev) + "\n")

        log(f"\nDemo Session ID: {demo_sess_id}")
        hist_list = subprocess.run([edge, "history"], env=edge_env, capture_output=True, text=True, timeout=15)
        log("`bapedge history` (local audit.jsonl):")
        for hline in (hist_list.stdout or hist_list.stderr or "(none)").strip().splitlines()[:15]:
            log("  " + hline)
        hist_detail = subprocess.run([edge, "history", demo_sess_id], env=edge_env, capture_output=True, text=True, timeout=15)
        log(f"`bapedge history {demo_sess_id}` (local):")
        for hline in (hist_detail.stdout or hist_detail.stderr or "(none)").strip().splitlines()[:25]:
            log("  " + hline)

        log("\nLLM Proxy (SPIFFE JWT-SVID gate - no LLM backend, shows how a proxy checks)")
        set_rules("llm.chat")
        probe_code = (
            "import json,os,subprocess,sys,urllib.error,urllib.request\n"
            "edge,gw,aud=sys.argv[1],(os.environ.get('BAP_GATEWAY_URL') or sys.argv[2]).rstrip('/'),sys.argv[3]\n"
            "def bap(*a,stdin=''):\n"
            " r=subprocess.run([edge,'identity',*a],input=stdin,capture_output=True,text=True,timeout=30)\n"
            " if r.returncode!=0: raise RuntimeError((r.stderr or r.stdout).strip())\n"
            " return json.loads(r.stdout)\n"
            "svid=bap('svid','--audience',aud)\n"
            "grant=bap('grant','--action','llm.chat','--resource','/llm/chat','--max-uses','1')\n"
            "hdrs=bap('present','--method','POST','--url',gw+'/llm/chat',stdin=grant['grant']['token'])\n"
            "hdrs['X-BAP-SVID']=svid['svid']\n"
            "req=urllib.request.Request(gw+'/llm/chat',data=None,method='POST',headers=hdrs)\n"
            "try:\n"
            " with urllib.request.urlopen(req,timeout=30) as resp:\n"
            "  print(json.dumps({'status':resp.status,'body':json.load(resp),'spiffe_id':svid.get('spiffe_id')}))\n"
            "except urllib.error.HTTPError as e:\n"
            " print(json.dumps({'status':e.code,'body':e.read().decode('utf-8','replace'),'spiffe_id':svid.get('spiffe_id')}))\n"
        )
        probe_py = os.path.join(agent_work if args.sandbox else tmp, "probe_svid.py")
        with open(probe_py, "w", encoding="utf-8") as fh:
            fh.write(probe_code)
        probe_cmd = [sys.executable, probe_py, edge, gw, llm_url]
        if args.sandbox:
            probe_launch = [edge, "agent", "--name", agent_type, "--gateway", gw, "--workspace", agent_work, "--addr", addr]
            for d in read_dirs:
                probe_launch += ["--read", d]
            probe_launch += ["--"] + probe_cmd
            probe_cwd = agent_work
        else:
            probe_launch = [edge, "identity", "run", "--definition", agent_type, "--addr", addr, "--"] + probe_cmd
            probe_cwd = tmp
        approve(probe_launch, probe_cwd)
        pr = subprocess.run(probe_launch, env=edge_env, cwd=probe_cwd, capture_output=True, text=True, timeout=60)
        probe_ok, probe_detail = False, (pr.stderr or pr.stdout).strip()
        if pr.returncode == 0 and pr.stdout.strip():
            try:
                pdata = json.loads(pr.stdout.strip().splitlines()[-1])
                pbody = pdata.get("body")
                msg = pbody.get("message", "") if isinstance(pbody, dict) else str(pbody)
                probe_ok = pdata.get("status") == 200 and msg.startswith("hello - ")
                probe_detail = f"HTTP {pdata.get('status')} -> {msg!r} (spiffe_id={pdata.get('spiffe_id')})"
            except ValueError:
                pass
        check("sandboxed SPIFFE agent -> LLM proxy verifies JWT-SVID and replies hello", probe_ok, probe_detail)

        st_unauth, out_unauth = g.call(llm_url + "/llm/chat", "POST", {})
        unauth_msg = out_unauth.get("error", "") if isinstance(out_unauth, dict) else str(out_unauth)
        check("caller without SPIFFE agent SVID -> LLM proxy rejects with not allowed",
              st_unauth == 403 and unauth_msg.startswith("not allowed - "),
              f"HTTP {st_unauth} -> {unauth_msg!r} ({out_unauth.get('reason', '') if isinstance(out_unauth, dict) else ''})")

        st_forged, out_forged = g.call(llm_url + "/llm/chat", "POST", {},
                                       headers={"Authorization": "Bearer eyJhbGciOiJFUzI1NiJ9.e30.forged"})
        forged_msg = out_forged.get("error", "") if isinstance(out_forged, dict) else str(out_forged)
        check("caller with forged JWT-SVID -> LLM proxy rejects with not allowed",
              st_forged == 403 and forged_msg.startswith("not allowed - "),
              f"HTTP {st_forged} -> {forged_msg!r} ({out_forged.get('reason', '') if isinstance(out_forged, dict) else ''})")

        if args.keep_open:
            log("\n[--keep-open] Servers are still running for inspection:")
            log(f"  Control Plane UI : {cp}/dashboard/v3/  (admin token: {g.ADMIN_TOKEN})")
            log(f"  Gateway Health   : curl -i {gw}/health")
            log(f"  Gateway Refusal  : curl -i {gw}/orders/1001")
            log(f"  LLM Proxy Refusal: curl -i -X POST {llm_url}/llm/chat")
            try:
                input("Press Enter (or Ctrl+C) to shut down the demo servers...")
            except (EOFError, KeyboardInterrupt):
                pass
    except StopIteration:
        return 0  # --ui: there is nothing to score; cleanup below still runs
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
        if orders:
            orders.shutdown()
            orders.server_close()
        if llm_proxy:
            llm_proxy.shutdown()
            llm_proxy.server_close()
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
