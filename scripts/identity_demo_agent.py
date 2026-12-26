"""A stand-in agent for scripts/identity_demo.py. It is started by `bapedge identity run`.

It does what a real agent does with its identity: asks who it is, gets a grant, and presents it. It
also tries to present its sibling's grant, which the identity service must refuse. Results go to
files in --dir for the harness to read.

    python identity_demo_agent.py --edge bapedge --dir D --name A --other B --gateway URL --resource PATH [--spawn]
"""
import argparse
import json
import os
import subprocess
import sys
import time


def run(edge, args, stdin=None, timeout=30):
    return subprocess.run([edge] + args, input=stdin, capture_output=True, text=True, timeout=timeout)


def put(directory, name, value):
    with open(os.path.join(directory, name), "w", encoding="utf-8") as fh:
        fh.write(value if isinstance(value, str) else json.dumps(value))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--edge", required=True)
    ap.add_argument("--dir", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--other", required=True)
    ap.add_argument("--gateway", required=True)
    ap.add_argument("--resource", required=True)
    ap.add_argument("--spawn", action="store_true", help="start a subagent and record who it is")
    a = ap.parse_args()

    who = run(a.edge, ["identity", "whoami", "--wait", "15s"])
    put(a.dir, a.name + ".who", who.stdout or who.stderr)

    grant = run(a.edge, ["identity", "grant", "--action", "financial.records.read",
                         "--resource", a.resource, "--max-uses", "5"])
    put(a.dir, a.name + ".grant", grant.stdout or grant.stderr)
    token = ""
    try:
        token = json.loads(grant.stdout)["grant"]["token"]
    except (ValueError, KeyError):
        pass

    # Wait for the sibling's grant, then try to present it. The service must say no.
    other_path = os.path.join(a.dir, a.other + ".grant")
    deadline = time.time() + 30
    other_token = ""
    while time.time() < deadline and not other_token:
        try:
            other_token = json.load(open(other_path, encoding="utf-8"))["grant"]["token"]
        except (OSError, ValueError, KeyError):
            time.sleep(0.2)
    cross = run(a.edge, ["identity", "present", "--method", "GET", "--url", a.gateway + a.resource],
                stdin=other_token + "\n")
    put(a.dir, a.name + ".cross", {"rc": cross.returncode, "err": (cross.stderr or "").strip(),
                                   "out": (cross.stdout or "").strip()[:200]})

    # Present our own grant through the ordinary `grant present` command: the identity service
    # signs because this process is inside an instance (BAP_IDENTITY_ADDR is inherited).
    own = run(a.edge, ["grant", "present", "--method", "GET", "--url", a.gateway + a.resource],
              stdin=token + "\n")
    put(a.dir, a.name + ".own", {"rc": own.returncode, "headers": own.stdout.strip(), "err": own.stderr.strip()})

    if a.spawn:
        # A file, not -c: a subagent is approved by its script. It is refused until an admin approves it.
        whoami = os.path.join(a.dir, "whoami.py")
        with open(whoami, "w", encoding="utf-8") as fh:
            fh.write("import subprocess,sys\n"
                     "r = subprocess.run([sys.argv[1], 'identity', 'whoami', '--wait', '15s'], capture_output=True, text=True)\n"
                     "print(r.stdout or r.stderr)\n")
        until = time.time() + 45
        while True:
            child = run(a.edge, ["identity", "spawn", "--definition", "subagent", "--", sys.executable, "-I", whoami, a.edge])
            if child.returncode == 0 or time.time() > until:
                break
            time.sleep(1)
        put(a.dir, a.name + ".sub", child.stdout.strip() or child.stderr.strip())

    # Stay alive until the harness is done reading, so the instance exists while it checks.
    stop = os.path.join(a.dir, "stop")
    until = time.time() + 60
    while time.time() < until and not os.path.exists(stop):
        time.sleep(0.2)


if __name__ == "__main__":
    main()
