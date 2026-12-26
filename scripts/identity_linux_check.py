#!/usr/bin/env python3
"""End-to-end check of agent process tracking on Linux, against real processes.

Builds bapedge and the control plane with Go when Go is available, otherwise uses the Linux binaries
already in .grant-demo/bin. Exits non-zero if any check fails.

Usage:  python3 scripts/identity_linux_check.py
"""
import ctypes
import http.server
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

if not sys.platform.startswith("linux"):
    sys.exit("This check runs on Linux.")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import grant_demo as g
from _approval import approve_first
from identity_demo import _raw_params, build_edge
from _presenter import b64u, new_presenter_key, public_jwk

AGENT = r'''
import os, signal, subprocess, sys, time
edge, addr, out, mode = sys.argv[1:5]

def bap(*a):
    r = subprocess.run([edge, "identity", *a], capture_output=True, text=True, timeout=30)
    return r.returncode, (r.stdout + r.stderr).strip().replace("\n", " ")

def save(name, text):
    with open(f"{out}/{name}.tmp", "w") as f:
        f.write(text)
    os.rename(f"{out}/{name}.tmp", f"{out}/{name}")

for _ in range(20):
    code, text = bap("whoami", "--addr", addr)
    if code == 0:
        break
    time.sleep(0.3)
save("root", f"{code} {text}")
if mode == "kill":
    try:
        os.kill(os.getppid(), signal.SIGKILL)
        save("kill", "killed")
    except PermissionError:
        save("kill", "denied")
    raise SystemExit(0)
if os.fork() == 0:
    os.setsid()
    if os.fork() != 0:
        os._exit(0)
    time.sleep(1.5)
    code, text = bap("whoami", "--addr", addr)
    save("orphan-whoami", f"{code} {text}")
    code, text = bap("run", "--definition", "codex", "--addr", addr, "--", "true")
    save("orphan-newagent", f"{code} {text}")
    if mode == "leftover":
        time.sleep(4)
        save("survived", "yes")
    os._exit(0)
if mode == "detach":
    for _ in range(100):
        if os.path.exists(f"{out}/orphan-newagent"):
            break
        time.sleep(0.3)
else:
    time.sleep(3)
'''

BIN = ROOT + "/.grant-demo/bin"
EDGE = BIN + "/bapedge"
tmp = tempfile.mkdtemp(prefix="bap_linux_check_")
procs, failures = [], 0


def check(name, ok, detail):
    global failures
    failures += not ok
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}\n         {detail[:400]}", flush=True)


def read(path):
    return open(path).read() if os.path.exists(path) else "(nothing)"


def start(cmd, env, name):
    p = subprocess.Popen(cmd, env=env, cwd=tmp, stdin=subprocess.DEVNULL,
                         stdout=open(f"{tmp}/{name}.log", "w"), stderr=subprocess.STDOUT)
    procs.append(p)
    return p


def serve(cp_url, creds, env, name):
    addr_file = f"{tmp}/{name}.addr"
    start([EDGE, "identity", "serve", "--controlplane", cp_url, "--credentials", creds,
           "--binary-hash", "0" * 64, "--addr-file", addr_file], env, name)
    for _ in range(100):
        if os.path.exists(addr_file) and open(addr_file).read().strip():
            return open(addr_file).read().strip()
        time.sleep(0.2)
    sys.exit("identity service did not start: " + read(f"{tmp}/{name}.log"))


def agent(addr, env, mode, command=None):
    out = f"{tmp}/{mode}"
    os.makedirs(out)
    command = command or [sys.executable, "-I", f"{tmp}/agent.py", EDGE, addr, out, mode]
    r = subprocess.run([EDGE, "identity", "run", "--definition", "codex", "--addr", addr, "--"] + command,
                       env=env, cwd=tmp, capture_output=True, text=True, timeout=120)
    return out, r


class SlowRefusal(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        time.sleep(2)
        self.send_response(500)
        self.send_header("Content-Length", "0")
        self.end_headers()


try:
    os.makedirs(BIN, exist_ok=True)
    if shutil.which("go"):
        g.build_binaries(BIN)
        if not build_edge(BIN):
            sys.exit("bapedge did not build")
    open(f"{tmp}/agent.py", "w").write(AGENT)
    port = g.free_port()
    cp = f"http://127.0.0.1:{port}"
    env = {**os.environ, "BAP_SECRET_KEY": g.SECRET, "BAP_ADMIN_TOKEN": g.ADMIN_TOKEN,
           "BAP_GATEWAY_TOKEN": g.GATEWAY_TOKEN, "BAP_STATE_DIR": tmp + "/state",
           "BAP_ISSUER_URL": cp, "BAP_ENFORCEMENT_MODE": "enforce"}
    p = start([BIN + "/bapcontrolplane", "-port", str(port), "-mode", "dev", "-secret", g.SECRET,
               "-admin-token", g.ADMIN_TOKEN, "-db", tmp + "/cp.db"], env, "cp")
    g.wait_healthy(cp + "/health", p, "control plane", tmp + "/cp.log")
    key, public_key = new_presenter_key()
    st, pre = g.call(cp + "/api/v1/agents/pre-register", "POST", {
        "app_id": "linux-check", "owner_email": "alice@corp.test", "agent_name": "LinuxCheck", "env_profile": "test",
        "permitted_scopes": ["orders.*"]}, {"X-BAP-Admin-Token": g.ADMIN_TOKEN})
    st, reg = g.call(cp + "/api/v1/agents/register-edge", "POST", {
        "one_time_code": pre.get("one_time_code") or pre.get("code"), "instance_id": "linux-check",
        "hostname": "linux-check", "binary_hash": "0" * 64, "public_key": public_key})
    os.makedirs(tmp + "/edge-state")
    json.dump({"kty": "OKP", "crv": "Ed25519", "x": public_jwk(key)["x"],
               "d": b64u(key.private_bytes(*_raw_params())), "created": "2026-01-01T00:00:00Z"},
              open(tmp + "/edge-state/proof_key.json", "w"))
    creds = tmp + "/creds.json"
    json.dump({"session_token": reg["session_token"]}, open(creds, "w"))
    edge_env = {**os.environ, "BAP_STATE_DIR": tmp + "/edge-state"}
    addr = serve(cp, creds, edge_env, "identity")

    # Every program an agent is started as needs an admin's approval: each is refused once, then approved.
    open(f"{tmp}/marker.py", "w").write(f"open({tmp + '/agent-ran'!r}, 'w').write('ran')\n")
    open(f"{tmp}/exit.py", "w").write("print('hello')\nraise SystemExit(7)\n")
    for command in ([sys.executable, "-I", f"{tmp}/agent.py"], ["true"], [sys.executable, "-I", f"{tmp}/exit.py"]):
        approve_first([EDGE, "identity", "run", "--definition", "codex", "--addr", addr, "--"] + command,
                      cp, g.ADMIN_TOKEN, edge_env, tmp)

    print("1. an agent orphans a child process (double fork + setsid)")
    out, r = agent(addr, edge_env, "detach")
    root = read(out + "/root")
    check("the agent itself has an identity", root.startswith("0 "), root + r.stderr[-300:])
    who = read(out + "/orphan-whoami")
    check("the orphan is still that same agent", who.startswith("0 ") and "instance_id" in who, who)
    new = read(out + "/orphan-newagent")
    check("the orphan cannot register itself as a new agent", not new.startswith("0 ") and new != "(nothing)", new)

    print("2. an agent kills the BAP process that is watching it")
    landlock = ctypes.CDLL(None).syscall(444, None, 0, 1)
    if landlock >= 6:
        out, r = agent(addr, edge_env, "kill")
        check("the kill is denied", read(out + "/kill") == "denied", read(out + "/kill"))
    else:
        print(f"  [SKIP] needs Landlock ABI 6 (Linux 6.12); this kernel reports {landlock}")

    print("3. an agent exits and leaves a process running")
    out, r = agent(addr, edge_env, "leftover")
    time.sleep(8)
    check("the leftover process was stopped with the agent", not os.path.exists(out + "/survived"), read(out + "/survived"))

    print("4. registration fails (control plane takes 2s, then refuses)")
    slow = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowRefusal)
    threading.Thread(target=slow.serve_forever, daemon=True).start()
    addr2 = serve(f"http://127.0.0.1:{slow.server_address[1]}", creds, edge_env, "identity2")
    marker = tmp + "/agent-ran"
    out, r = agent(addr2, edge_env, "unregistered", [sys.executable, "-I", f"{tmp}/marker.py"])
    check("the run is refused", r.returncode != 0, r.stderr.strip()[-300:])
    check("the agent never executed", not os.path.exists(marker), read(marker))

    print("5. ordinary things still work")
    out, r = agent(addr, edge_env, "exitcode", [sys.executable, "-I", f"{tmp}/exit.py"])
    check("output and exit code come through", r.returncode == 7 and "hello" in r.stdout, f"exit={r.returncode} out={r.stdout!r} err={r.stderr[-300:]!r}")
finally:
    for p in procs:
        p.kill()
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{'ALL PASSED' if not failures else str(failures) + ' FAILED'}")
