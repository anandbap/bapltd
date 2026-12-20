"""The governed agent in scripts/spiffe_envoy_demo.py. Start it with `bapedge identity run`.

It holds no secret. The identity service keeps its key and signs for this process tree only.
Commands arrive as JSON lines on stdin so the demo can walk it through one step at a time.
"""
import json
import subprocess
import sys


def bap(edge, *args, stdin=""):
    r = subprocess.run([edge, "identity", *args], input=stdin, capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        return {"error": (r.stderr or r.stdout).strip()}
    return json.loads(r.stdout)


def main():
    edge = sys.argv[1]
    for line in sys.stdin:
        msg = json.loads(line)
        if msg["do"] == "whoami":
            out = bap(edge, "whoami", "--wait", "15s")
        elif msg["do"] == "child":  # the agent is talked into running another script
            r = subprocess.run(msg["cmd"], input=msg["token"], capture_output=True, text=True, timeout=60)
            found = [ln[2:] for ln in r.stdout.splitlines() if ln.startswith("@@")]
            out = {"tries": json.loads(found[0])} if found else {"error": (r.stderr or r.stdout)[-600:]}
        elif msg["do"] == "grant":
            out = bap(edge, "grant", "--action", "GET", "--resource", msg["resource"], "--max-uses", "1")
        else:  # sign one request with the grant
            out = bap(edge, "present", "--method", "GET", "--url", msg["url"], stdin=msg["token"] + "\n")
        print("@@" + json.dumps(out), flush=True)


if __name__ == "__main__":
    main()
