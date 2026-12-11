#!/usr/bin/env python3
"""Database login without passwords: BAP certificates and PostgreSQL, all on this machine.

PostgreSQL checks the certificate itself (its built-in `cert` login), so it needs no plugin. The
container has no network and no published port. Nothing here touches your real BAP state.

Walk-through (plays the whole story, then removes everything):
    python scripts/db_demo.py [--pause]

Hands-on (you type the psql commands yourself; see docs/DB_LOGIN_DEMO.md):
    python scripts/db_demo.py lab [--ttl SECONDS]     starts it; leave running, Ctrl+C removes it
    python scripts/db_demo.py agent finance-agent     the agent asks BAP for a certificate
    python scripts/db_demo.py allow finance-agent     the administrator adds the rule
    python scripts/db_demo.py deny finance-agent      the administrator removes it

Needs:  Docker with a PostgreSQL image already present (default postgres:18), Python 3.9+ with
        `cryptography`, and either Go or --bin-dir pointing at bapcontrolplane.
"""
import argparse
import contextlib
import datetime
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

import grant_demo as g  # the narration and server helpers of the grant demo; also sets sys.path
from _instance import register
from _presenter import dpop_proof, new_presenter_key
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

DATABASE, ROLE = "bankdb", "finance_reader"
RESOURCE = f"postgres://{DATABASE}/{ROLE}"
QUERY = "SELECT string_agg(customer || ' ' || balance, ', ' ORDER BY customer) FROM accounts"
BINARY_HASH = "0" * 64
WALKTHROUGH_TTL = 60
LAB_CONTAINER = "bap-db-lab"
LAB_STATE = os.path.join(g.ROOT, ".grant-demo", "db-lab.json")
AGENT_TYPE = re.compile(r"^[a-z][a-z0-9-]{0,30}$")


def docker(*args, script=None, check=True):
    """Runs docker. A script is fed to a shell in the container on stdin, so certificates and keys
    never appear on a command line."""
    result = subprocess.run(["docker", *args], input=script.encode() if script else None,
                            capture_output=True, timeout=120)
    out = (result.stdout + result.stderr).decode(errors="replace").strip()
    if check and result.returncode != 0:
        g.fail(f"docker {args[0]} failed:\n{out}")
    return result.returncode, out


def start_postgres(name, image, ca_pem):
    if docker("image", "inspect", image, check=False)[0] != 0:
        g.fail(f"the image {image} is not on this machine. Pull it first, or pass --image.")
    # The password only satisfies the image's start-up check; password login is switched off below.
    docker("run", "-d", "--name", name, "--network", "none",
           "-e", "POSTGRES_PASSWORD=" + secrets.token_hex(24),
           "-e", "PGSERVICEFILE=/demo/pg_service.conf", image)
    for _ in range(90):
        # The image's setup server listens on no TCP port, so this waits for the real one.
        if docker("exec", name, "pg_isready", "-h", "127.0.0.1", check=False)[0] == 0:
            break
        time.sleep(1)
    else:
        g.fail("PostgreSQL did not start:\n" + docker("logs", "--tail", "20", name, check=False)[1])
    # The role sees two columns of one customer's row. PostgreSQL enforces that; BAP decides who
    # may log in as the role.
    docker("exec", "-i", name, "bash", "-s", script=f"""set -eu
cd "$PGDATA"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=localhost \\
  -addext subjectAltName=DNS:localhost -keyout server.key -out server.crt 2>/dev/null
cat > bap-ca.crt <<'PEM'
{ca_pem.strip()}
PEM
cat > pg_hba.conf <<'CONF'
local   all  all        trust
hostssl all  all   all  cert clientname=DN map=bap
host    all  all   all  reject
CONF
cat > pg_ident.conf <<'CONF'
bap  "/^CN=([a-z_][a-z0-9_]*),OU={DATABASE}$"  \\1
CONF
chown postgres:postgres server.key server.crt bap-ca.crt
chmod 600 server.key
mkdir -p /demo && cp server.crt /demo/server.crt
sql() {{ psql -U postgres -v ON_ERROR_STOP=1 -q "$@"; }}
sql -c "ALTER SYSTEM SET ssl_cert_file = 'server.crt'"
sql -c "ALTER SYSTEM SET ssl_key_file = 'server.key'"
sql -c "ALTER SYSTEM SET ssl_ca_file = 'bap-ca.crt'"
sql -c "ALTER SYSTEM SET ssl = 'on'"
sql -c "CREATE DATABASE {DATABASE}"
sql -d {DATABASE} <<'SQL'
CREATE TABLE accounts (customer text, balance int, national_id text);
INSERT INTO accounts VALUES ('alice', 1200, 'TEST-0001'), ('bob', 860, 'TEST-0002'), ('carol', 15300, 'TEST-0003');
CREATE ROLE {ROLE} LOGIN;
GRANT SELECT (customer, balance) ON accounts TO {ROLE};
ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_customer ON accounts FOR SELECT TO {ROLE} USING (customer = 'alice');
SQL
sql -c "SELECT pg_reload_conf()" >/dev/null
""")
    time.sleep(1)


def psql(name, role, login=None, password=None, query=QUERY):
    """One login attempt from inside the container. Returns (allowed, rows or the refusal)."""
    script = 'set -eu\nd=$(mktemp -d)\ntrap \'rm -rf "$d"\' EXIT\n'
    conn = f"host=localhost dbname={DATABASE} user={role} sslmode=verify-full sslrootcert=/demo/server.crt"
    if login:
        cert_pem, key_pem = login
        script += (f"cat > $d/c.crt <<'PEM'\n{cert_pem.strip()}\nPEM\n"
                   f"(umask 077; cat > $d/c.key <<'PEM'\n{key_pem.strip()}\nPEM\n)\n")
        conn += " sslcert=$d/c.crt sslkey=$d/c.key"
    env = f"PGPASSWORD='{password}' " if password else ""
    script += f'{env}psql "{conn}" -w -tAc "{query}"\n'
    code, out = docker("exec", "-i", name, "bash", "-s", script=script, check=False)
    lines = out.splitlines()
    if code == 0:
        return True, lines[-1] if lines else "(no rows)"
    reason = next((line for line in lines if "ERROR:" in line or "FATAL:" in line or "error:" in line), out)
    return False, reason.split("FATAL:  ")[-1].split("ERROR:  ")[-1]


def attempt(name, label, role, login=None, password=None, query=QUERY):
    allowed, text = psql(name, role, login, password, query)
    g.verdict(allowed, f"{label}: {text}")
    return allowed


class ControlPlane:
    """The calls the demo makes to the control plane."""

    def __init__(self, url, admin_token):
        self.url = url
        self.admin = {"X-BAP-Admin-Token": admin_token}

    def enroll_host(self):
        host_key, public_key = new_presenter_key()
        status, pre = g.call(self.url + "/api/v1/agents/pre-register", "POST", {
            "app_id": "db-demo", "owner_email": "alice@corp.test", "agent_name": "DemoAgent",
            "env_profile": "test", "permitted_scopes": ["db.connect", f"postgres://{DATABASE}/*"]}, self.admin)
        assert status == 201, pre
        status, reg = g.call(self.url + "/api/v1/agents/register-edge", "POST", {
            "one_time_code": pre.get("one_time_code") or pre.get("code"),
            "instance_id": "db-demo-" + secrets.token_hex(4),
            "hostname": "db-demo", "binary_hash": BINARY_HASH, "public_key": public_key})
        assert status == 200, reg
        return reg["session_token"]

    def start_agent(self, credential, agent_type):
        status, inst, key = register(self.url, credential, definition=agent_type)
        assert status == 200, inst
        return credential, inst["instance_id"], key

    def rules(self):
        status, out = g.call(self.url + "/api/v1/admin/policy/settings", headers=self.admin)
        assert status == 200, out
        return (out.get("grant_rules") or {}).get("rules") or []

    def save_rules(self, rules):
        status, out = g.call(self.url + "/api/v1/admin/policy/settings", "POST",
                             {"grant_rules": {"enforce": True, "rules": rules}}, self.admin)
        assert status == 200, out
        g.show("grant rules now", [f"{r['agent_type']} | {r['action']} | {r['resource']}" for r in rules] or "none")

    def set_rules(self, *types):
        self.save_rules([{"agent_type": t, "action": "db.connect", "resource": RESOURCE} for t in types])

    def request_login(self, agent, ttl):
        """The agent makes a key and asks for a certificate for it; the key never goes to BAP.
        Returns ((certificate, key) or None, the control plane's answer)."""
        credential, instance, instance_key = agent
        key = ec.generate_private_key(ec.SECP256R1())
        csr = (x509.CertificateSigningRequestBuilder()
               .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, instance[-12:])]))
               .sign(key, hashes.SHA256()))
        url = self.url + "/api/v1/instances/db-certificate"
        status, out = g.call(url, "POST", {
            "instance_id": instance, "session_id": "db-demo", "binary_hash": BINARY_HASH,
            "resource": RESOURCE, "ttl_seconds": ttl,
            "csr": csr.public_bytes(serialization.Encoding.PEM).decode()},
            {"Authorization": "Bearer " + credential,
             "DPoP": dpop_proof(instance_key, "POST", url, credential)})
        if status != 200:
            g.verdict(False, f"certificate request: HTTP {status} {out.get('error', out) if isinstance(out, dict) else out}")
            return None, out
        g.verdict(True, f"certificate for role {out['role']} on {out['database']}, valid {ttl} seconds")
        key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()).decode()
        return (out["certificate"], key_pem), out


@contextlib.contextmanager
def environment(args, container, admin_token, signing_secret):
    """A throwaway control plane and PostgreSQL, both removed on the way out."""
    tmp = tempfile.mkdtemp(prefix="bap_db_demo_")
    proc = None
    started = False
    try:
        bin_dir = args.bin_dir
        if not bin_dir:
            bin_dir = os.path.join(g.ROOT, ".grant-demo", "bin")
            os.makedirs(bin_dir, exist_ok=True)
            g.build_binaries(bin_dir)
        cp_bin = os.path.join(bin_dir, "bapcontrolplane" + g.EXE)
        port = g.free_port()
        url = f"http://127.0.0.1:{port}"
        env = {**os.environ, "BAP_SECRET_KEY": signing_secret, "BAP_ADMIN_TOKEN": admin_token,
               "BAP_STATE_DIR": os.path.join(tmp, "state"), "BAP_DB_CA_DIR": os.path.join(tmp, "dbca"),
               "BAP_ISSUER_URL": url, "BAP_ENFORCEMENT_MODE": "enforce"}
        print(g.c("1", "BAP database login: no passwords"))
        g.say("starting the control plane...")
        log = os.path.join(tmp, "controlplane.log")
        proc = subprocess.Popen(
            [cp_bin, "-port", str(port), "-mode", "dev", "-db", os.path.join(tmp, "cp.db")], env=env, cwd=tmp,
            stdout=open(log, "w"), stderr=subprocess.STDOUT)
        g.wait_healthy(url + "/health", proc, "control plane", log)
        status, ca_pem = g.call(url + "/api/v1/db/ca")
        assert status == 200, ca_pem
        g.say(f"starting PostgreSQL ({args.image}), trusting BAP's database CA, password login off...")
        started = True
        start_postgres(container, args.image, ca_pem)
        yield ControlPlane(url, admin_token)
    finally:
        if started:
            docker("rm", "-f", "-v", container, check=False)
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


def walkthrough(args):
    container = "bap-db-demo-" + secrets.token_hex(4)
    with environment(args, container, g.ADMIN_TOKEN, g.SECRET) as cp:
        credential = cp.enroll_host()
        finance = cp.start_agent(credential, "finance-agent")
        marketing = cp.start_agent(credential, "marketing-agent")

        g.heading(1, "Someone tries a password from a wiki page", "PostgreSQL pg_hba")
        assert not attempt(container, "password login", ROLE, password="Summer2026!"), "a password was accepted"

        g.heading(2, "The finance agent needs an account balance", "grant rules, X.509 client certificate")
        cp.set_rules()
        login, _ = cp.request_login(finance, WALKTHROUGH_TTL)
        assert login is None
        g.say("The administrator adds one rule:")
        cp.set_rules("finance-agent")
        login, issued = cp.request_login(finance, WALKTHROUGH_TTL)
        assert login, issued
        assert attempt(container, "finance-agent connects and reads", ROLE, login), "the certificate was refused"

        g.heading(3, "It gets that one record and nothing more", "PostgreSQL row-level security and column grants")
        allowed, text = psql(container, ROLE, login, query="SELECT count(*) FROM accounts WHERE customer = 'bob'")
        assert allowed and text == "0", text
        g.verdict(False, "asking for bob's account: 0 rows, the row does not exist for this role")
        assert not attempt(container, "asking for national IDs", ROLE, login, query="SELECT national_id FROM accounts")
        assert not attempt(container, "changing the balance", ROLE, login, query="UPDATE accounts SET balance = 0")

        g.heading(4, "The marketing agent asks for the same record", "grant rules")
        assert cp.request_login(marketing, WALKTHROUGH_TTL)[0] is None, "an agent type with no rule got a certificate"

        g.heading(5, "The finance certificate is tried as the database administrator", "PostgreSQL cert login")
        assert not attempt(container, "same certificate, user postgres", "postgres", login), "one certificate opened another role"

        g.heading(6, "The administrator takes the rule away", "revocation by expiry")
        cp.set_rules()
        assert cp.request_login(finance, WALKTHROUGH_TTL)[0] is None
        g.say("A certificate already issued cannot be called back. It still works until it expires:")
        attempt(container, "the certificate from step 2", ROLE, login)
        expires = datetime.datetime.fromisoformat(issued["expires_at"].split(".")[0].rstrip("Z") + "+00:00")
        wait = (expires - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
        g.say(f"waiting {max(0, int(wait))} seconds for it to expire...")
        time.sleep(max(0, wait) + 3)
        for _ in range(10):  # the container's clock may lag a little behind this machine's
            if not psql(container, ROLE, login)[0]:
                break
            time.sleep(3)
        assert not attempt(container, "the certificate from step 2", ROLE, login), "an expired certificate was accepted"

        print("\n" + g.c("1;32", "Done.") + " No agent or app was given a database password, and no password can log in.")


def lab(args):
    if docker("container", "inspect", LAB_CONTAINER, check=False)[0] == 0:
        sys.exit(f"A lab is already there. If it is not running in another terminal, remove it with:\n"
                 f"  docker rm -f -v {LAB_CONTAINER}")
    # The control plane listens on every interface and this stays up for a while, so no fixed tokens.
    admin_token = secrets.token_hex(24)
    with environment(args, LAB_CONTAINER, admin_token, secrets.token_hex(24)) as cp:
        cp.set_rules()
        os.makedirs(os.path.dirname(LAB_STATE), exist_ok=True)
        with open(LAB_STATE, "w") as fh:
            json.dump({"url": cp.url, "admin_token": admin_token, "ttl": args.ttl}, fh)
        try:
            print("\n" + g.c("1", "Ready. Leave this running and type the demo commands in another terminal."))
            g.say("Steps:        docs/DB_LOGIN_DEMO.md")
            g.say(f"Admin screen: {cp.url}/")
            g.say(f"Admin token:  {admin_token}   (this run only)")
            g.say(f"Certificates last {args.ttl} seconds. Press Ctrl+C to remove everything.")
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print()
        finally:
            with contextlib.suppress(OSError):
                os.remove(LAB_STATE)


def lab_state():
    try:
        with open(LAB_STATE) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        sys.exit("No lab is running. Start one with:  python scripts/db_demo.py lab")


def lab_agent(agent_type):
    state = lab_state()
    cp = ControlPlane(state["url"], state["admin_token"])
    print(f"{agent_type} asks BAP for a login to {RESOURCE}")
    login, _ = cp.request_login(cp.start_agent(cp.enroll_host(), agent_type), state["ttl"])
    if not login:
        return 1
    cert_pem, key_pem = login
    files = f"/demo/{agent_type}"
    docker("exec", "-i", LAB_CONTAINER, "bash", "-s", script=f"""set -eu
cat > {files}.crt <<'PEM'
{cert_pem.strip()}
PEM
(umask 077; cat > {files}.key <<'PEM'
{key_pem.strip()}
PEM
)
cat > {files}.service <<'CONF'
[{agent_type}]
host=localhost
dbname={DATABASE}
user={ROLE}
sslmode=verify-full
sslrootcert=/demo/server.crt
sslcert={files}.crt
sslkey={files}.key
CONF
cat /demo/*.service > /demo/pg_service.conf
""")
    g.say("Connect as this agent with:")
    g.say(f"  docker exec -it {LAB_CONTAINER} psql service={agent_type}")
    return 0


def lab_rule(agent_type, allow):
    state = lab_state()
    cp = ControlPlane(state["url"], state["admin_token"])
    rule = {"agent_type": agent_type, "action": "db.connect", "resource": RESOURCE}
    others = [r for r in cp.rules() if r != rule]
    cp.save_rules(others + [rule] if allow else others)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("command", nargs="?", choices=["lab", "agent", "allow", "deny"])
    ap.add_argument("agent_type", nargs="?", help="for agent, allow and deny, such as finance-agent")
    ap.add_argument("--pause", action="store_true", help="walk-through: wait for Enter before each step")
    ap.add_argument("--ttl", type=int, default=300, help="lab: seconds a certificate lasts (30 to 900)")
    ap.add_argument("--bin-dir", default=os.environ.get("BAP_DEMO_BIN_DIR"),
                    help="directory with bapcontrolplane (default: build fresh with Go)")
    ap.add_argument("--image", default="postgres:18", help="PostgreSQL image already on this machine")
    args = ap.parse_args()
    g.PAUSE = args.pause
    if not shutil.which("docker"):
        sys.exit("Docker is not installed.")
    needs_type = args.command in ("agent", "allow", "deny")
    if needs_type != bool(args.agent_type) or (needs_type and not AGENT_TYPE.match(args.agent_type)):
        ap.error("agent, allow and deny take an agent type, such as finance-agent")
    args.ttl = min(900, max(30, args.ttl))

    if args.command is None:
        walkthrough(args)
    elif args.command == "lab":
        lab(args)
    elif args.command == "agent":
        sys.exit(lab_agent(args.agent_type))
    else:
        lab_rule(args.agent_type, args.command == "allow")


if __name__ == "__main__":
    main()
