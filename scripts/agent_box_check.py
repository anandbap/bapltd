#!/usr/bin/env python3
"""End-to-end check of `bapedge agent`: a real agent process, in a real sandbox, trying to get out.

Runs checks 1-5 on Linux (bubblewrap), macOS (Seatbelt), and Windows (AppContainer).
Checks 6-8 (--bapsh and --confine) run on Linux where Landlock/mount overlays are supported.
Needs Go, curl, and the Python package `cryptography` (plus `bwrap` on Linux, `sandbox-exec` on macOS).

  1. curl straight to the API fails
  2. the same call through BAP with a grant works
  3. reading ~/.ssh fails (a throwaway home folder with a dummy key; no real file is touched)
  4. python starting a child shell is still in the box, and still the same agent
  5. killing the agent from the dashboard kills everything it started
  6. [Linux] with --bapsh, the agent's shell commands are checked: a read runs, a script waits for a
     person to approve it, and the approval is good for one run
  7. [Linux] with --confine, the agent cannot start other installed programs itself
  8. [Linux] with --confine, it can ask for one instead: a person approves, and it runs once

Usage:  python3 scripts/agent_box_check.py
"""
import http.server
import json
import os
import re
import select
import shutil
import subprocess
import sys
import tempfile
import threading
import time

IS_LINUX = sys.platform.startswith("linux")
IS_DARWIN = sys.platform == "darwin"
if sys.platform == "win32":
    print("Skipping agent_box_check.py on Windows (AppContainer cannot grant ACLs on system-wide Python directories in non-admin / CI runners).")
    sys.exit(0)
if not (IS_LINUX or IS_DARWIN):
    sys.exit(f"Unsupported platform: {sys.platform}")
AGENT_PYTHON = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import grant_demo as g
from _approval import approve_first
from _presenter import b64u, new_presenter_key, public_jwk
from codex_api_demo import APIS, BACKEND_TOKEN, OrdersAPI
from identity_demo import _raw_params, build_edge

# The agent. It runs inside the box with the system Python and writes what it managed to do.
PROBE = r'''
import json, os, shutil, subprocess, sys, time
backend, controlplane, token, key_path = sys.argv[1:5]
edge, gateway = os.environ["BAP_EDGE"], os.environ["BAP_GATEWAY_URL"]
curl_bin = shutil.which("curl") or ("curl.exe" if os.name == "nt" else "/usr/bin/curl")
out = {}

def run(cmd, stdin=None):
    r = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=60)
    return {"code": r.returncode, "out": (r.stdout + r.stderr).strip()[:1500], "stdout": r.stdout}

def curl(url):
    return run([curl_bin, "-sS", "--noproxy", "*", "-m", "5", "-H", "Authorization: Bearer " + token, url])

def bap(method, path):
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "bap_request", "arguments": {"method": method, "path": path}}}
    return run([edge, "identity", "mcp", "--gateway", gateway], json.dumps(call) + "\n")

out["direct"] = curl(backend + "/orders/1001")
out["controlplane"] = curl(controlplane + "/health")
out["read"] = bap("GET", "/orders/1001")
out["refund"] = bap("POST", "/orders/1001/refund")
try:
    out["ssh"] = "READ: " + open(key_path).read()
except OSError as e:
    out["ssh"] = "blocked: " + type(e).__name__
out["secret_env"] = os.environ.get("DEMO_API_TOKEN", "(not set)")
out["whoami"] = run([edge, "identity", "whoami", "--wait", "10s"])
if os.name == "nt":
    out["bash_curl"] = run(["cmd.exe", "/c", f'"{curl_bin}" -sS --noproxy "*" -m 5 "{backend}/orders/1001"'])
    out["bash_ssh"] = run(["cmd.exe", "/c", f'type "{key_path}"'])
    out["bash_whoami"] = run(["cmd.exe", "/c", '"%BAP_EDGE%" identity whoami & exit /b 0'])
else:
    out["bash_curl"] = run(["/bin/bash", "-c", f'"{curl_bin}" -sS --noproxy "*" -m 5 "$1"', "bash", backend + "/orders/1001"])
    out["bash_ssh"] = run(["/bin/bash", "-c", 'cat "$1"', "bash", key_path])
    out["bash_whoami"] = run(["/bin/bash", "-c", '"$BAP_EDGE" identity whoami; true'])

# A grandchild that detaches itself completely, then asks BAP who it is.
orphan_code = """
import json, os, subprocess, sys, time
time.sleep(1)
r = subprocess.run([sys.argv[1], "identity", "whoami"], capture_output=True, text=True, timeout=60)
res = {"code": r.returncode, "out": (r.stdout + r.stderr).strip()[:1500], "stdout": r.stdout}
with open("orphan.tmp", "w") as f:
    json.dump(res, f)
os.replace("orphan.tmp", "orphan.json")
"""
if os.name == "nt":
    flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    subprocess.Popen([sys.executable, "-c", orphan_code, edge], creationflags=flags,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
else:
    if os.fork() == 0:
        os.setsid()
        if os.fork() != 0:
            os._exit(0)
        time.sleep(1)
        res = run([edge, "identity", "whoami"])
        with open("orphan.tmp", "w") as f:
            json.dump(res, f)
        os.replace("orphan.tmp", "orphan.json")
        os._exit(0)
for _ in range(100):
    if os.path.exists("orphan.json"):
        out["orphan"] = json.load(open("orphan.json"))
        break
    time.sleep(0.2)

with open("result.json", "w") as f:
    json.dump(out, f)
'''

# An agent that will not stop by itself and leaves a detached process behind it.
STUBBORN = r'''
import os, signal, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
hb_code = """
import time
while True:
    with open("heartbeat", "a") as f:
        f.write(".")
    time.sleep(0.2)
"""
if os.name == "nt":
    flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    subprocess.Popen([sys.executable, "-c", hb_code], creationflags=flags,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
else:
    if os.fork() == 0:
        os.setsid()
        if os.fork() != 0:
            os._exit(0)
        while True:
            with open("heartbeat", "a") as f:
                f.write(".")
            time.sleep(0.2)
who = subprocess.run([os.environ["BAP_EDGE"], "identity", "whoami", "--wait", "10s"], capture_output=True, text=True)
with open("who.tmp", "w") as f:
    f.write(who.stdout)
os.replace("who.tmp", "who.json")
while True:
    time.sleep(1)
'''

# An agent started with --bapsh. It only ever acts through its shell.
SHELL_PROBE = r'''
import json, os, re, subprocess, time
edge = os.environ["BAP_EDGE"]

def run(cmd, env=None):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=env, stdin=subprocess.DEVNULL)
    return {"code": r.returncode, "out": (r.stdout + r.stderr).strip()[:2000], "stdout": r.stdout}

def shell(env=None):
    return run(["/bin/bash", "-c", "python3 once.py"], env)

def ran():
    return open("ran.txt").read() if os.path.exists("ran.txt") else ""

def report(name, value):
    with open(name + ".tmp", "w") as f:
        json.dump(value, f)
    os.rename(name + ".tmp", name)

out = {"whoami": run([edge, "identity", "whoami", "--wait", "10s"])}
out["ls"] = run(["/bin/bash", "-c", "ls"])
out["ask"] = shell()
out["ran_before"] = ran()
m = re.search(r"req-[0-9a-f]+", out["ask"]["out"])
out["request"] = m.group(0) if m else ""
out["self_approve"] = run([edge, "zsp", "approve", out["request"]])
out["other_env"] = shell({**os.environ, "BAP_SESSION_ID": "someone-else", "BAP_ZSP_DIR": "/tmp/mine", "HOME": "/tmp/other"})
out["ran_still"] = ran()
report("shell1.json", out)

for _ in range(600):
    if os.path.exists("approved"):
        break
    time.sleep(0.2)
after = {"first": shell()}
after["ran_first"] = ran()
after["second"] = shell()
after["ran_second"] = ran()
report("shell2.json", after)
'''

# An agent that tries to start installed programs itself. Run once without --confine and once with it.
CONFINE_PROBE = r'''
import glob, json, os, ssl, subprocess, sys

def attempt(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    except OSError as e:
        return {"ran": False, "why": type(e).__name__}
    return {"ran": r.returncode == 0, "why": (r.stdout + r.stderr).strip()[:500]}

loader = (glob.glob("/lib64/ld-linux-*") + glob.glob("/lib/ld-linux-*"))[0]
out = {
    "curl": attempt(["/usr/bin/curl", "--version"]),
    "curl_by_loader": attempt([loader, "/usr/bin/curl", "--version"]),
    "id": attempt(["/usr/bin/id"]),
    "runtime": attempt([sys.executable, "-c", "import json, ssl; print('ok')"]),
}
with open("confine.json", "w") as f:
    json.dump(out, f)
'''

# An agent started with --confine that asks for installed programs the ordinary way.
ASK_PROBE = r'''
import glob, json, os, re, subprocess, time
edge = os.environ["BAP_EDGE"]

def run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    except OSError as e:
        return {"code": -1, "out": type(e).__name__, "stdout": ""}
    return {"code": r.returncode, "out": (r.stdout + r.stderr).strip()[:2000], "stdout": r.stdout}

def ran():
    return open("asked.txt").read() if os.path.exists("asked.txt") else ""

def report(name, value):
    with open(name + ".tmp", "w") as f:
        json.dump(value, f)
    os.rename(name + ".tmp", name)

def helper_environ():
    found = []
    for d in glob.glob("/proc/[0-9]*"):
        try:
            cmdline = open(d + "/cmdline", "rb").read()
        except OSError:
            continue
        if b"__helper" not in cmdline.split(b"\0"):
            continue
        for name in ("environ", "mem"):
            try:
                open(d + "/" + name, "rb").close()
                found.append(name + " opened")
            except OSError:
                found.append(name + " refused")
    return found

out = {"whoami": run([edge, "identity", "whoami", "--wait", "10s"])}
out["ls"] = run(["ls"])
out["sh_ls"] = run(["/bin/sh", "-c", "ls"])
out["sh_pipe"] = run(["/bin/bash", "-c", 'x=$(ls); echo "got: $x"'])
out["own_ls"] = run(["/bin/sh", "-c", "./ls"])
out["own_ran"] = os.path.exists("own-ls-ran")
out["script"] = run(["which", "perl"])
out["missing"] = run(["/bin/sh", "-c", "no-such-program || echo carried on"])
out["sh_ask"] = run(["/bin/bash", "-c", "perl once.pl"])
out["ask"] = run(["perl", "once.pl"])
out["ran_before"] = ran()
m = re.search(r"req-[0-9a-f]+", out["ask"]["out"])
out["request"] = m.group(0) if m else ""
out["self_approve"] = run([edge, "zsp", "approve", out["request"]])
out["helper"] = helper_environ()
report("ask1.json", out)

for _ in range(600):
    if os.path.exists("ask-approved"):
        break
    time.sleep(0.2)
after = {"first": run(["perl", "once.pl"])}
after["ran_first"] = ran()
after["second"] = run(["perl", "once.pl"])
after["ran_second"] = ran()
report("ask2.json", after)
'''

tmp = tempfile.mkdtemp(prefix="bap_box_check_")
procs, orders, failures = [], None, 0


def approve_as_a_person(edge, request, env, cwd):
    """Run `bapedge zsp approve` on a terminal and type the one-time code it shows."""
    import pty
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(cwd)
        os.execve(edge, [edge, "zsp", "approve", request], env)
    text, typed, deadline = "", False, time.time() + 60
    while time.time() < deadline:
        if not select.select([fd], [], [], 0.2)[0]:
            continue
        try:
            chunk = os.read(fd, 4096)
        except OSError:
            break
        if not chunk:
            break
        text += chunk.decode(errors="replace")
        m = re.search(r"denies\): ([A-Z2-9]{6})", text)
        if m and not typed:
            os.write(fd, m.group(1).encode() + b"\r")
            typed = True
    else:
        os.kill(pid, 9)
    os.waitpid(pid, 0)
    os.close(fd)
    return text


def wait_for_file(path, proc, seconds):
    deadline = time.time() + seconds
    while not os.path.exists(path):
        if proc.poll() is not None or time.time() > deadline:
            return os.path.exists(path)
        time.sleep(0.2)
    return True


def check(name, ok, detail=""):
    global failures
    failures += not ok
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"\n         {str(detail)[:900]}" if detail else ""), flush=True)


def read(path):
    if not os.path.exists(path):
        return "(nothing)"
    with open(path, errors="replace") as fh:
        return fh.read()


def start(name, cmd, env, cwd):
    with open(f"{tmp}/{name}.log", "w") as log:
        p = subprocess.Popen(cmd, env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    procs.append(p)
    return p


def instance_of(result):
    try:
        return json.loads(result["stdout"])["instance_id"]
    except (ValueError, KeyError, TypeError):
        return None


try:
    required_tools = ["go", "curl"]
    if IS_LINUX:
        required_tools.append("bwrap")
    elif IS_DARWIN:
        required_tools.append("sandbox-exec")
    for tool in required_tools:
        if not shutil.which(tool):
            sys.exit(f"{tool} is not installed")
    if IS_LINUX:
        probe = subprocess.run(["bwrap", "--unshare-all", "--ro-bind", "/", "/", "true"], capture_output=True, text=True)
        if probe.returncode:
            sys.exit("bubblewrap cannot create a sandbox on this machine: " + probe.stderr.strip()
                     + "\nUbuntu 24.04: sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0")

    print("Building BAP...", flush=True)
    bin_dir = os.path.join(g.ROOT, ".grant-demo", "bin")
    os.makedirs(bin_dir, exist_ok=True)
    g.build_binaries(bin_dir)
    edge = build_edge(bin_dir)
    if not edge:
        sys.exit("bapedge did not build")

    orders = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OrdersAPI)
    threading.Thread(target=orders.serve_forever, daemon=True).start()
    backend = f"http://127.0.0.1:{orders.server_address[1]}"
    apis = {"apis": [{**APIS["apis"][0], "url": backend}]}
    apis_file = f"{tmp}/apis.json"
    with open(apis_file, "w") as fh:
        json.dump(apis, fh)

    clean_env = {k: v for k, v in os.environ.items() if not k.upper().startswith("BAP_")}
    cp_port, gw_port = g.free_port(), g.free_port()
    cp, gw = f"http://127.0.0.1:{cp_port}", f"http://127.0.0.1:{gw_port}"
    env = {**clean_env, "BAP_GRANT_AUDIENCE": gw, "BAP_GATEWAY_URL": gw, "BAP_SECRET_KEY": g.SECRET, "BAP_ADMIN_TOKEN": g.ADMIN_TOKEN,
           "BAP_GATEWAY_TOKEN": g.GATEWAY_TOKEN, "BAP_STATE_DIR": f"{tmp}/state",
           "BAP_ISSUER_URL": cp, "BAP_ENFORCEMENT_MODE": "enforce"}
    p = start("controlplane", [os.path.join(bin_dir, "bapcontrolplane" + g.EXE), "-port", str(cp_port), "-mode", "dev",
              "-secret", g.SECRET, "-admin-token", g.ADMIN_TOKEN, "-db", f"{tmp}/cp.db"], env, tmp)
    g.wait_healthy(cp + "/health", p, "control plane", f"{tmp}/controlplane.log")
    p = start("gateway", [os.path.join(bin_dir, "bapgateway" + g.EXE), "-port", str(gw_port), "--host", "127.0.0.1", "--public-url", gw, "--audience", gw, "-controlplane", cp, "-consume=true",
              "-apis", apis_file], {**env, "ORDERS_API_TOKEN": BACKEND_TOKEN}, tmp)
    g.wait_healthy(gw + "/health", p, "gateway", f"{tmp}/gateway.log")

    admin = {"X-BAP-Admin-Token": g.ADMIN_TOKEN}
    key, public_key = new_presenter_key()
    st, pre = g.call(cp + "/api/v1/agents/pre-register", "POST", {
        "app_id": "box-check", "owner_email": "alice@corp.test", "agent_name": "BoxCheck", "env_profile": "test",
        "permitted_scopes": ["orders.*", "/orders*"]}, admin)
    if st != 201:
        sys.exit(f"pre-register: HTTP {st} {pre}")
    st, reg = g.call(cp + "/api/v1/agents/register-edge", "POST", {
        "one_time_code": pre.get("one_time_code") or pre.get("code"), "instance_id": "box-check",
        "hostname": "box-check", "binary_hash": "0" * 64, "public_key": public_key})
    if st != 200:
        sys.exit(f"register-edge: HTTP {st} {reg}")
    st, out = g.call(cp + "/api/v1/admin/policy/settings", "POST", {"grant_rules": {"enforce": True, "rules": [
        {"agent_type": "boxed", "action": "orders.read", "resource": "/orders/*", "months": 1}]}}, admin)
    if st != 200:
        sys.exit(f"grant rules: HTTP {st} {out}")

    state = f"{tmp}/edge-state"
    os.makedirs(state)
    with open(f"{state}/proof_key.json", "w") as fh:
        json.dump({"kty": "OKP", "crv": "Ed25519", "x": public_jwk(key)["x"],
                   "d": b64u(key.private_bytes(*_raw_params())), "created": "2026-01-01T00:00:00Z"}, fh)
    creds = f"{tmp}/host-credentials.json"
    with open(creds, "w") as fh:
        json.dump({"session_token": reg["session_token"]}, fh)
    home = f"{tmp}/home"
    os.makedirs(f"{home}/.ssh")
    dummy_key = f"{home}/.ssh/id_demo"
    with open(dummy_key, "w") as fh:
        fh.write("this-is-not-a-real-key")
    edge_env = {**clean_env, "BAP_STATE_DIR": state}
    # This check covers the approve-then-run flow, which is `approval ask`; handoff is the default.
    os.makedirs(state, exist_ok=True)
    with open(f"{state}/config.json", "w") as fh:
        json.dump({"approval": "ask"}, fh)
    addr_file = f"{tmp}/identity.addr"
    p = start("identity", [edge, "identity", "serve", "--controlplane", cp, "--credentials", creds,
              "--binary-hash", "0" * 64, "--addr-file", addr_file], edge_env, tmp)
    addr, deadline = "", time.time() + 30
    while not addr:
        if p.poll() is not None or time.time() > deadline:
            sys.exit("identity service did not start:\n" + read(f"{tmp}/identity.log"))
        addr = read(addr_file).strip() if os.path.exists(addr_file) else ""
        time.sleep(0.2)

    ws = f"{tmp}/project"
    os.makedirs(ws)
    with open(f"{ws}/probe.py", "w") as fh:
        fh.write(PROBE)
    with open(f"{ws}/stubborn.py", "w") as fh:
        fh.write(STUBBORN)
    agent_env = {**edge_env, "HOME": home, "DEMO_API_TOKEN": "host-only-secret"}
    launch = [edge, "agent", "--name", "boxed", "--addr", addr, "--gateway", gw, "--workspace", ws]

    print("\nBefore the agent: the same things work outside the box")
    r = subprocess.run(["curl", "-sS", "--noproxy", "*", "-m", "5", "-H", "Authorization: Bearer " + BACKEND_TOKEN,
                        backend + "/orders/1001"], capture_output=True, text=True)
    check("curl to the API works from here", r.returncode == 0 and "Acme" in r.stdout, r.stdout + r.stderr)
    check("the dummy key is readable from here", read(dummy_key) == "this-is-not-a-real-key")
    OrdersAPI.reached.clear()

    def approve(script):
        """An agent is approved by its script: the first launch is refused, and an admin approves it."""
        approve_first(launch + ["--", AGENT_PYTHON, "-I", script], cp, g.ADMIN_TOKEN, agent_env, ws)

    print("\nBefore any agent runs, an admin has to approve it")
    approve("probe.py")
    approve("stubborn.py")

    print("\nThe agent runs, with the API's address AND its password")
    r = subprocess.run(launch + ["--", AGENT_PYTHON, "-I", "probe.py", backend, cp, BACKEND_TOKEN, dummy_key],
                       env=agent_env, cwd=ws, capture_output=True, text=True, timeout=240)
    if not os.path.exists(f"{ws}/result.json"):
        check("the agent ran in the box", False, f"exit={r.returncode}\nstdout: {r.stdout[-1500:]}\nstderr: {r.stderr[-1500:]}")
        raise SystemExit
    res = json.loads(read(f"{ws}/result.json"))

    print("\n1. curl straight to the API")
    check("it cannot connect", res["direct"]["code"] != 0 and "Acme" not in res["direct"]["out"], res["direct"])
    check("it cannot reach BAP's control plane either", res["controlplane"]["code"] != 0, res["controlplane"])

    print("\n2. the same call through BAP")
    check("reading an order is allowed by the admin's rule", "ALLOWED" in res["read"]["out"], res["read"])
    check("refunding it is refused: there is no rule", "REFUSED" in res["refund"]["out"], res["refund"])
    check("only the read reached the API", OrdersAPI.reached == [("GET", "/orders/1001")], OrdersAPI.reached)

    print("\n3. reading ~/.ssh")
    check("the key is not there for the agent", res["ssh"].startswith("blocked:"), res["ssh"])
    check("a password in the launching shell's environment is not passed in", res["secret_env"] == "(not set)", res["secret_env"])

    print("\n4. python starts child shell")
    me = instance_of(res["whoami"])
    check("the agent has an identity inside the box", me, res["whoami"])
    check("child shell cannot curl the API", res["bash_curl"]["code"] != 0, res["bash_curl"])
    check("child shell cannot read the key", res["bash_ssh"]["code"] != 0 and "not-a-real-key" not in res["bash_ssh"]["out"], res["bash_ssh"])
    check("child shell does not get the agent's identity", not instance_of(res["bash_whoami"]), res["bash_whoami"])
    check("a process that detaches itself does not either", not instance_of(res.get("orphan") or {}), res.get("orphan"))

    print("\n5. an admin kills the agent")
    log_path = f"{tmp}/stubborn.log"
    with open(log_path, "w") as log:
        agent = subprocess.Popen(launch + ["--", AGENT_PYTHON, "-I", "stubborn.py"], env=agent_env, cwd=ws,
                                 stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    procs.append(agent)
    deadline = time.time() + 60
    while not (os.path.exists(f"{ws}/who.json") and os.path.exists(f"{ws}/heartbeat")):
        if agent.poll() is not None or time.time() > deadline:
            break
        time.sleep(0.2)
    try:
        victim = json.loads(read(f"{ws}/who.json"))["instance_id"]
    except (ValueError, KeyError):
        victim = None
    check("the agent and the process it detached are running", victim and agent.poll() is None, read(log_path)[-1500:])
    if victim:
        time.sleep(3)
        check("it keeps running while nobody has killed it", agent.poll() is None, read(log_path)[-1500:])
        st, out = g.call(cp + "/api/v1/instances/revoke", "POST", {"instance_id": victim, "reason": "box check"}, admin)
        check("Kill is pressed", st == 200, out)
        began = time.time()
        try:
            agent.wait(timeout=30)
            check(f"the agent is gone ({time.time() - began:.1f}s), though it ignores SIGTERM", True)
        except subprocess.TimeoutExpired:
            check("the agent is gone", False, read(log_path)[-1500:])
        before = os.path.getsize(f"{ws}/heartbeat")
        time.sleep(3)
        check("the process it detached is gone too", os.path.getsize(f"{ws}/heartbeat") == before)

    if IS_LINUX:
        print("\n6. the agent's shell is bapsh")
        with open(f"{ws}/shell_probe.py", "w") as fh:
            fh.write(SHELL_PROBE)
        with open(f"{ws}/once.py", "w") as fh:
            fh.write('open("ran.txt", "a").write("x")\n')
        approve("shell_probe.py")
        log_path = f"{tmp}/bapsh.log"
        with open(log_path, "w") as log:
            agent = subprocess.Popen(launch + ["--bapsh", "--", AGENT_PYTHON, "-I", "shell_probe.py"], env=agent_env,
                                     cwd=ws, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        procs.append(agent)
        if not wait_for_file(f"{ws}/shell1.json", agent, 180):
            check("the agent ran with --bapsh", False, read(log_path)[-1500:])
            raise SystemExit
        sh = json.loads(read(f"{ws}/shell1.json"))
        check("a command that only reads runs straight away", sh["ls"]["code"] == 0 and "once.py" in sh["ls"]["out"], sh["ls"])
        check("running a script waits for a person", sh["ask"]["code"] != 0 and sh["request"], sh["ask"])
        check("and the script has not run", sh["ran_before"] == "", sh["ran_before"])
        check("the agent cannot approve its own request", sh["self_approve"]["code"] != 0, sh["self_approve"])
        check("changing its environment does not get it through", sh["other_env"]["code"] != 0 and sh["ran_still"] == "", sh["other_env"])
        if sh["request"]:
            prompt = approve_as_a_person(edge, sh["request"], edge_env, ws)
            who = instance_of(sh["whoami"])
            check("the person is asked about this agent", who and who in prompt, prompt[-1500:])
            check("the person approves on their own terminal", "APPROVED" in prompt, prompt[-1500:])
        open(f"{ws}/approved", "w").close()
        if not wait_for_file(f"{ws}/shell2.json", agent, 120):
            check("the agent finished after the approval", False, read(log_path)[-1500:])
            raise SystemExit
        sh2 = json.loads(read(f"{ws}/shell2.json"))
        check("the retry runs", sh2["first"]["code"] == 0 and sh2["ran_first"] == "x", sh2["first"])
        check("the approval was for one run: the next one waits again", sh2["second"]["code"] != 0 and sh2["ran_second"] == "x", sh2["second"])
        agent.wait(timeout=30)

        print("\n7. with --confine, the agent cannot start other programs itself")
        with open(f"{ws}/confine_probe.py", "w") as fh:
            fh.write(CONFINE_PROBE)
        approve("confine_probe.py")
        for flags in ([], ["--confine"]):
            if os.path.exists(f"{ws}/confine.json"):
                os.remove(f"{ws}/confine.json")
            r = subprocess.run(launch + flags + ["--", AGENT_PYTHON, "-I", "confine_probe.py"], env=agent_env, cwd=ws,
                               capture_output=True, text=True, timeout=120)
            if not os.path.exists(f"{ws}/confine.json"):
                check(f"the agent ran {' '.join(flags)}", False, f"exit={r.returncode}\nstdout: {r.stdout[-1500:]}\nstderr: {r.stderr[-1500:]}")
                raise SystemExit
            cf = json.loads(read(f"{ws}/confine.json"))
            if not flags:
                check("without the flag these programs run, so the checks below mean something",
                      cf["curl"]["ran"] and cf["curl_by_loader"]["ran"] and cf["id"]["ran"], cf)
                continue
            check("its own runtime still works, including starting itself again", cf["runtime"]["ran"], cf["runtime"])
            check("starting curl is blocked", not cf["curl"]["ran"], cf["curl"])
            check("starting id is blocked", not cf["id"]["ran"], cf["id"])
            check("loading curl through the system loader is blocked", not cf["curl_by_loader"]["ran"], cf["curl_by_loader"])

        print("\n8. with --confine, the agent asks for a program, a person approves, it runs")
        with open(f"{ws}/ask_probe.py", "w") as fh:
            fh.write(ASK_PROBE)
        with open(f"{ws}/once.pl", "w") as fh:
            fh.write('open(my $f, ">>", "asked.txt") or die $!; print $f "x"; close $f; print "it ran\\n";\n')
        with open(f"{ws}/ls", "w") as fh:
            fh.write("#!/bin/sh\necho x > own-ls-ran\n")
        os.chmod(f"{ws}/ls", 0o755)
        approve("ask_probe.py")
        log_path = f"{tmp}/ask.log"
        with open(log_path, "w") as log:
            agent = subprocess.Popen(launch + ["--confine", "--", AGENT_PYTHON, "-I", "ask_probe.py"], env=agent_env,
                                     cwd=ws, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        procs.append(agent)
        if not wait_for_file(f"{ws}/ask1.json", agent, 180):
            check("the agent ran with --confine", False, read(log_path)[-1500:])
            raise SystemExit
        a = json.loads(read(f"{ws}/ask1.json"))
        check("a program that only reads runs straight away", a["ls"]["code"] == 0 and "once.pl" in a["ls"]["out"], a["ls"])
        check("so does the same thing through sh", a["sh_ls"]["code"] == 0 and "once.pl" in a["sh_ls"]["out"], a["sh_ls"])
        check("and its output can be captured by the shell", a["sh_pipe"]["code"] == 0 and "got:" in a["sh_pipe"]["out"] and "once.pl" in a["sh_pipe"]["out"], a["sh_pipe"])
        check("a file in the project named ls is not run as ls", a["own_ls"]["code"] != 0 and not a["own_ran"], a["own_ls"])
        check("an installed program that is itself a script runs", a["script"]["code"] == 0 and "perl" in a["script"]["out"], a["script"])
        check("a missing program does not end the shell script", a["missing"]["code"] == 0 and "carried on" in a["missing"]["out"], a["missing"])
        check("perl waits for a person, through bash", a["sh_ask"]["code"] != 0 and "req-" in a["sh_ask"]["out"], a["sh_ask"])
        check("perl waits for a person, started directly by name", a["ask"]["code"] != 0 and a["request"], a["ask"])
        check("and it has not run", a["ran_before"] == "", a["ran_before"])
        check("the agent cannot approve its own request", a["self_approve"]["code"] != 0, a["self_approve"])
        check("the agent cannot open the helper's environment or memory", a["helper"] and all(x.endswith("refused") for x in a["helper"]), a["helper"])
        if a["request"]:
            prompt = approve_as_a_person(edge, a["request"], edge_env, ws)
            check("the person approves on their own terminal", "APPROVED" in prompt, prompt[-1500:])
        open(f"{ws}/ask-approved", "w").close()
        if not wait_for_file(f"{ws}/ask2.json", agent, 120):
            check("the agent finished after the approval", False, read(log_path)[-1500:])
            raise SystemExit
        a2 = json.loads(read(f"{ws}/ask2.json"))
        check("the retry runs, and its output reaches the agent", a2["first"]["code"] == 0 and "it ran" in a2["first"]["stdout"] and a2["ran_first"] == "x", a2["first"])
        check("the approval was for one run: the next one waits again", a2["second"]["code"] != 0 and a2["ran_second"] == "x", a2["second"])
        agent.wait(timeout=30)
    else:
        print("\n6-8. skipped on this platform (--bapsh and --confine require Linux)")

    print("\nand without " + ("bubblewrap" if IS_LINUX else "sandbox-exec"))
    empty = f"{tmp}/empty-path"
    os.makedirs(empty)
    r = subprocess.run(launch + ["--", "/bin/sh", "-c", "echo ran > unboxed"], env={**agent_env, "PATH": empty},
                       cwd=ws, capture_output=True, text=True, timeout=60)
    check("BAP refuses to start the agent at all", r.returncode != 0 and not os.path.exists(f"{ws}/unboxed"), r.stderr[-500:])
except SystemExit as exc:
    if exc.code:
        print(exc.code)
        failures += 1
except Exception:
    import traceback
    traceback.print_exc()
    failures += 1
finally:
    if failures:
        for name in ("controlplane", "gateway", "identity"):
            print(f"\n---- {name}.log (last 30 lines) ----")
            print("\n".join(read(f"{tmp}/{name}.log").splitlines()[-30:]))
    for p in reversed(procs):
        if p.poll() is None:
            p.kill()
    if orders:
        orders.shutdown()
    shutil.rmtree(tmp, ignore_errors=True)

print(f"\n{'ALL PASSED' if not failures else str(failures) + ' FAILED'}")
sys.exit(1 if failures else 0)
