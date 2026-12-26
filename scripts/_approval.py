"""Only an approved program gets an identity. In a demo or a check, this plays the admin."""
import shutil
import subprocess

import grant_demo as g


def approve_pending(cp, admin_token):
    """Approves every waiting request, saying so. Returns how many there were."""
    admin = {"X-BAP-Admin-Token": admin_token}
    status, seen = g.call(cp + "/api/v1/admin/agents/overview", headers=admin)
    if status != 200:
        raise RuntimeError(f"overview: HTTP {status} {seen}")
    waiting = [r for r in seen["requests"] if r["status"] == "pending"]
    for request in waiting:
        status, out = g.call(cp + "/api/v1/admin/agent-approvals", "POST",
                             {"id": request["id"], "decision": "approve", "months": 1, "create_role": True}, admin)
        if status != 200:
            raise RuntimeError(f"approve: HTTP {status} {out}")
        print(f"  approval is required: the admin approves {request['program']} as \"{request['name']}\"", flush=True)
    return len(waiting)


def add_program(command, cp, admin_token, env, cwd):
    """A native program cannot ask: the admin adds it, from what `identity fingerprint` prints."""
    agent = command[command.index("--") + 1]
    r = subprocess.run([command[0], "identity", "fingerprint", shutil.which(agent) or agent], env=env, cwd=cwd,
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"cannot fingerprint {agent}: {r.stderr[-800:]}")
    printed = dict(line.split(None, 1) for line in r.stdout.splitlines())
    name = command[command.index("--definition") + 1]
    status, out = g.call(cp + "/api/v1/admin/agent-approvals", "POST",
                         {"decision": "add", "name": name, "program": printed["program:"].strip(),
                          "fingerprint": printed["fingerprint:"].strip(), "months": 1, "create_role": True},
                         {"X-BAP-Admin-Token": admin_token})
    if status != 200:
        raise RuntimeError(f"add program: HTTP {status} {out}")
    print(f"  native programs cannot ask: the admin adds {agent} as \"{name}\"", flush=True)


def approve_first(command, cp, admin_token, env, cwd):
    """Launches command once. BAP refuses it, so nothing runs, and the admin approves or adds it."""
    r = subprocess.run(command, env=env, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       timeout=180)
    if r.returncode != 0 and "no administrator has added" in r.stderr:
        add_program(command, cp, admin_token, env, cwd)
    elif r.returncode == 0 or not approve_pending(cp, admin_token):
        raise RuntimeError(f"expected a refusal and a request: exit {r.returncode}\n"
                           f"{r.stdout[-800:]}\n{r.stderr[-800:]}")
