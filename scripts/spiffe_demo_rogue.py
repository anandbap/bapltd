"""The attacker in scripts/spiffe_envoy_demo.py: an ordinary Python script, not the agent.

  claim   send the agent's SPIFFE ID as a header, with no grant
  stolen  use the agent's grant (read from stdin), signing with its own key or not at all
  ask     ask the identity service for a grant, and to sign with a stolen one (read from stdin)
"""
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests"))


def send(url, headers):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=15) as r:
            return {"status": r.status, "body": r.read().decode(errors="replace")}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "body": e.read().decode(errors="replace")}


def main():
    mode, url = sys.argv[1], sys.argv[2]
    token = sys.stdin.read().strip()
    if mode == "claim":
        spiffe_id = sys.argv[3]
        out = [send(url, {"X-BAP-Spiffe-ID": spiffe_id, "X-BAP-Verified-Workload": spiffe_id})]
    elif mode == "stolen":
        from _presenter import new_presenter_key, presenter_headers
        key = new_presenter_key()[0]
        out = [send(url, presenter_headers(token, key, "GET", url)),
               send(url, {"Authorization": "Bearer " + token})]
    else:
        edge, out = sys.argv[3], []
        for args, stdin in ((["grant", "--action", "GET", "--resource", "/orders/1001"], ""),
                            (["present", "--method", "GET", "--url", url], token + "\n")):
            r = subprocess.run([edge, "identity", *args], input=stdin, capture_output=True, text=True, timeout=30)
            # Only the exit code and the refusal are reported: a success would print a grant.
            out.append({"rc": r.returncode, "command": "bapedge identity " + args[0],
                        "body": r.stderr.strip() if r.returncode else "succeeded"})
    print("@@" + json.dumps(out), flush=True)


if __name__ == "__main__":
    main()
