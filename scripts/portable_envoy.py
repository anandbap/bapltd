"""Demos in front of a portable install: portable_envoy.py start|demo|stop|gateway <portable folder>.

start, demo and stop are Envoy and need Docker or Podman. gateway uses the sandbox's own gateway.
Both demos need the Python package `cryptography`.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
NAME = "bap-portable-envoy"
IMAGE = "docker.io/envoyproxy/envoy:v1.31-latest"
SERVER = "http://127.0.0.1:18080"
ENVOY = "http://127.0.0.1:19000"
GATEWAY = "http://127.0.0.1:19090"
RECORDS = "/api/v1/financial-records"


def read_token(root, name):
    with open(os.path.join(root, "server", name), encoding="utf-8") as stream:
        return stream.read().strip()


def read_admin_token(root):
    """The portable server keeps its admin token outside the folder, named after the folder (as enroll.py reads it)."""
    config = (os.environ["APPDATA"] if os.name == "nt" else
              os.path.expanduser("~/Library/Application Support") if sys.platform == "darwin" else
              os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"))
    instance = hashlib.sha256(os.path.join(os.path.abspath(root), "server").encode()).hexdigest()
    with open(os.path.join(config, "bap", "controlplane", "portable-" + instance, ".bap-admin-token"),
              encoding="utf-8") as stream:
        return stream.read().strip()


def render(root):
    """Writes the Envoy config with the folder's gateway token, inside the folder. Returns its path."""
    with open(os.path.join(REPO, "envoy", "portable.yaml"), encoding="utf-8") as stream:
        text = stream.read().replace("__BAP_GATEWAY_TOKEN__", read_token(root, ".bap-gateway-token"))
    path = os.path.join(root, "server", "envoy.yaml")
    with open(path, "w", encoding="utf-8") as stream:
        stream.write(text)
    os.chmod(path, 0o644)  # the container's user reads it; the folder above stays private
    return path


def engine():
    # Docker first: its containers reach a server that listens on this machine only.
    found = shutil.which("docker") or shutil.which("podman")
    if not found:
        sys.exit("Neither docker nor podman was found. Install and start one first.")
    return found


def answers(url):
    try:
        urllib.request.urlopen(url, timeout=2).close()
    except urllib.error.HTTPError:
        pass
    except OSError:
        return False
    return True


def start(root):
    if not answers(SERVER + "/health"):
        sys.exit("The sandbox server is not running. Run start-server first.")
    runner, config = engine(), render(root)
    subprocess.run([runner, "rm", "-f", NAME], capture_output=True)
    subprocess.run([runner, "run", "-d", "--name", NAME, "-p", "127.0.0.1:19000:10000",
                    "--add-host", "host.containers.internal:host-gateway",
                    "-v", config.replace("\\", "/") + ":/etc/envoy/envoy.yaml:ro",
                    IMAGE, "-c", "/etc/envoy/envoy.yaml"], check=True)
    for _ in range(30):
        if answers(ENVOY + RECORDS):
            print(f"Envoy is listening on {ENVOY}. Now run demo-envoy.")
            return
        time.sleep(0.5)
    sys.exit(f"Envoy did not answer. See: {runner} logs {NAME}")


def stop(root):
    subprocess.run([engine(), "rm", "-f", NAME], check=True)


def demo(root):
    three_calls(SERVER, read_admin_token(root), ENVOY, "GET")


def gateway_demo(root):
    if not answers(GATEWAY + "/health"):
        sys.exit("The sandbox gateway is not running. Run start-gateway first.")
    # The gateway names the operation itself.
    three_calls(SERVER, read_admin_token(root), GATEWAY, "financial.records.read")


def three_calls(server, admin_token, front, action):
    """No grant, one grant, the same grant again, against Envoy or the gateway."""
    sys.path.insert(0, os.path.join(REPO, "scripts"))
    import grant_demo as g  # also puts tests/ on the path, and needs `cryptography`
    import _instance
    from _presenter import dpop_proof, new_presenter_key, presenter_headers

    _instance.ADMIN_TOKEN = admin_token
    admin = {"X-BAP-Admin-Token": admin_token}
    status, pre = g.call(server +"/api/v1/agents/pre-register", "POST", {
        "app_id": "portable-envoy", "owner_email": "me@example.test", "agent_name": "EnvoyDemo",
        "env_profile": "test", "permitted_scopes": [action, RECORDS]}, admin)
    assert status == 201, pre
    _, public_key = new_presenter_key()
    status, reg = g.call(server + "/api/v1/agents/register-edge", "POST", {
        "one_time_code": pre.get("one_time_code") or pre.get("code"), "hostname": "envoy-demo",
        "instance_id": f"portable-envoy-{int(time.time())}", "binary_hash": "0" * 64, "public_key": public_key})
    assert status == 200, reg
    status, instance, key = _instance.register(server,reg["session_token"], definition="envoy-demo-agent")
    assert status == 200, instance
    _, meta = g.call(server + "/.well-known/oauth-authorization-server")
    token_url = meta["token_endpoint"]
    status, out = g.call(token_url, "POST", headers={"DPoP": dpop_proof(key, "POST", token_url)}, form={
        "grant_type": g.TOKEN_EXCHANGE, "subject_token": reg["session_token"],
        "subject_token_type": "urn:ietf:params:oauth:token-type:jwt", "resource": "urn:bap:gateway",
        "session_id": "sess-portable-envoy",
        "authorization_details": json.dumps([{"type": "urn:bap:operation:v1", "actions": [action],
                                              "identifier": RECORDS, "limits": {"max_uses": 1}}])})
    assert status == 200, out
    grant, url = out["access_token"], front + RECORDS

    failed = False
    for title, headers, expected in (
        ("1. No token", lambda: {}, 401),
        ("2. A grant for this one request", lambda: presenter_headers(grant, key, "GET", url), 200),
        ("3. The same grant again", lambda: presenter_headers(grant, key, "GET", url), 403),
    ):
        status, body = g.call(url, headers=headers())
        print(f"\n{title}: HTTP {status} ({'as expected' if status == expected else f'expected {expected}'})")
        print("   " + json.dumps(body)[:200])
        failed = failed or status != expected
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    commands = {"start": start, "demo": demo, "stop": stop, "gateway": gateway_demo}
    if len(sys.argv) != 3 or sys.argv[1] not in commands:
        sys.exit(__doc__)
    commands[sys.argv[1]](os.path.abspath(sys.argv[2]))
