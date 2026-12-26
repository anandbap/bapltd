#!/usr/bin/env python3
"""Database login without passwords: BAP certificates and the BAP database proxy, all on this machine.

Agents connect to the proxy with a certificate BAP issued. The proxy checks it, asks BAP whether the
session may stay open, records every statement, and passes it to PostgreSQL over a local socket. No
port is published. Nothing here touches your real BAP state.

Walk-through (plays the whole story, then removes everything):
    python scripts/db_demo.py [--pause]

Hands-on (you type the psql commands yourself; see docs/DB_LOGIN_DEMO.md):
    python scripts/db_demo.py lab [--ttl SECONDS]     starts it; leave running, Ctrl+C removes it
    python scripts/db_demo.py agent finance-agent     the agent asks BAP for a certificate
    python scripts/db_demo.py allow finance-agent     the administrator adds the rule
    python scripts/db_demo.py deny finance-agent      the administrator removes it
    python scripts/db_demo.py audit                   what BAP recorded about database sessions

Needs:  Docker with a PostgreSQL image already present (default postgres:18), Python 3.9+ with
        `cryptography`, and either Go or --bin-dir pointing at bapcontrolplane and bapdbproxy.
"""
import argparse
import contextlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time

import grant_demo as g  # the narration and server helpers of the grant demo; also sets sys.path
import _instance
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
PROXY_PORT, DATABASE_PORT = 6432, 5432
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


def build_proxy(bin_dir, out_dir):
    """The proxy runs inside the database container, so it is built for Linux."""
    arch = docker("version", "--format", "{{.Server.Arch}}")[1]
    name = f"bapdbproxy-linux-{arch}"
    if bin_dir and os.path.exists(os.path.join(bin_dir, name)):
        return os.path.join(bin_dir, name)
    out = os.path.join(out_dir, name)
    result = subprocess.run(["go", "build", "-o", out, "./cmd/dbproxy"],
                            cwd=os.path.join(g.ROOT, "bap-controlplane"),
                            env={**os.environ, "GOOS": "linux", "GOARCH": arch, "CGO_ENABLED": "0"},
                            capture_output=True, text=True)
    if result.returncode != 0:
        g.fail("building the database proxy failed:\n" + result.stderr)
    return out


def start_postgres(name, image, proxy_bin, ca_pem, cp_url, gateway_token):
    if docker("image", "inspect", image, check=False)[0] != 0:
        g.fail(f"the image {image} is not on this machine. Pull it first, or pass --image.")
    # No port is published. The network is only so the proxy can reach the control plane on this machine.
    # The password only satisfies the image's start-up check; password login is switched off below.
    docker("run", "-d", "--name", name, "--add-host", "host.docker.internal:host-gateway",
           "-e", "POSTGRES_PASSWORD=" + secrets.token_hex(24),
           "-e", "PGSERVICEFILE=/demo/pg_service.conf", image)
    for _ in range(90):
        # The image's setup server listens on no TCP port, so this waits for the real one.
        if docker("exec", name, "pg_isready", "-h", "127.0.0.1", check=False)[0] == 0:
            break
        time.sleep(1)
    else:
        g.fail("PostgreSQL did not start:\n" + docker("logs", "--tail", "20", name, check=False)[1])
    docker("cp", proxy_bin, f"{name}:/usr/local/bin/bapdbproxy")
    # Only the proxy's operating system user can log in as the agent role, over the local socket. The
    # role sees two columns of one customer's row. PostgreSQL enforces that; BAP decides who may use it.
    docker("exec", "-i", name, "bash", "-s", script=f"""set -eu
chmod 755 /usr/local/bin/bapdbproxy
useradd --system --no-create-home bapproxy
mkdir -p /demo/proxy && cd /demo/proxy
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=localhost \\
  -addext subjectAltName=DNS:localhost -keyout server.key -out server.crt 2>/dev/null
cp server.crt /demo/server.crt
cat > bap-ca.crt <<'PEM'
{ca_pem.strip()}
PEM
(umask 077; cat > token <<'TOKEN'
{gateway_token}
TOKEN
)
chmod 600 server.key
chown -R bapproxy /demo/proxy
cd "$PGDATA"
cat > pg_hba.conf <<'CONF'
local   all        postgres  peer
local   {DATABASE}     all       peer map=bapproxy
host    all        all       all  reject
CONF
cat > pg_ident.conf <<'CONF'
bapproxy  bapproxy  {ROLE}
CONF
sql() {{ psql -U postgres -v ON_ERROR_STOP=1 -q "$@"; }}
sql -c "CREATE DATABASE {DATABASE}"
sql -d {DATABASE} <<'SQL'
CREATE TABLE accounts (customer text, balance int, national_id text);
INSERT INTO accounts VALUES ('alice', 1200, 'TEST-0001'), ('bob', 860, 'TEST-0002'), ('carol', 15300, 'TEST-0003');
CREATE ROLE {ROLE} LOGIN CONNECTION LIMIT 3;
-- PostgreSQL lets every role do these by default.
REVOKE CONNECT, TEMPORARY ON DATABASE {DATABASE}, postgres, template1 FROM PUBLIC;
GRANT CONNECT ON DATABASE {DATABASE} TO {ROLE};
REVOKE EXECUTE ON FUNCTION lo_creat(integer), lo_create(oid), lo_from_bytea(oid, bytea) FROM PUBLIC;
GRANT SELECT (customer, balance) ON accounts TO {ROLE};
ALTER TABLE accounts ENABLE ROW LEVEL SECURITY;
CREATE POLICY one_customer ON accounts FOR SELECT TO {ROLE} USING (customer = 'alice');
SQL
sql -c "SELECT pg_reload_conf()" >/dev/null
""")
    docker("exec", "-d", "-u", "bapproxy", name, "sh", "-c",
           f"cd /demo/proxy && exec /usr/local/bin/bapdbproxy -server {DATABASE} -cp {cp_url} -insecure-http "
           "-token-file token -ca bap-ca.crt -cert server.crt -key server.key >proxy.log 2>&1")
    for _ in range(20):
        if docker("exec", name, "bash", "-c", f"exec 3<>/dev/tcp/127.0.0.1/{PROXY_PORT}", check=False)[0] == 0:
            return
        time.sleep(0.5)
    g.fail("the database proxy did not start:\n" + docker("exec", name, "cat", "/demo/proxy/proxy.log", check=False)[1])


def psql(name, role, login=None, password=None, query=QUERY, database=DATABASE, script_sql=None, port=PROXY_PORT):
    """One login attempt from inside the container, through the proxy unless port says otherwise. Returns (allowed, rows or the refusal).
    script_sql runs several lines in one session instead of the single query."""
    script = 'set -eu\nd=$(mktemp -d)\ntrap \'rm -rf "$d"\' EXIT\n'
    conn = f"host=localhost port={port} dbname={database} user={role} sslmode=verify-full sslrootcert=/demo/server.crt"
    if port == DATABASE_PORT:  # PostgreSQL itself offers no TLS; ask plainly so pg_hba gives the answer
        conn = f"host=localhost port={port} dbname={database} user={role} sslmode=disable"
    if login:
        cert_pem, key_pem = login
        script += (f"cat > $d/c.crt <<'PEM'\n{cert_pem.strip()}\nPEM\n"
                   f"(umask 077; cat > $d/c.key <<'PEM'\n{key_pem.strip()}\nPEM\n)\n")
        conn += " sslcert=$d/c.crt sslkey=$d/c.key"
    env = f"PGPASSWORD='{password}' " if password else ""
    if script_sql:
        script += f'{env}psql "{conn}" -w -tA -v ON_ERROR_STOP=1 <<\'SQL\'\n{script_sql}\nSQL\n'
    else:
        script += f'{env}psql "{conn}" -w -tAc "{query}"\n'
    code, out = docker("exec", "-i", name, "bash", "-s", script=script, check=False)
    lines = out.splitlines()
    if code == 0:
        return True, lines[-1] if lines else "(no rows)"
    reason = next((line for line in lines if "ERROR:" in line or "FATAL:" in line or "error:" in line), out)
    return False, reason.split("FATAL:  ")[-1].split("ERROR:  ")[-1]


def attempt(name, label, role, login=None, password=None, **options):
    allowed, text = psql(name, role, login, password, **options)
    g.verdict(allowed, f"{label}: {text}")
    return allowed


class ControlPlane:
    """The calls the demo makes to the control plane."""

    def __init__(self, url, admin_token):
        self.url = url
        self.admin = {"X-BAP-Admin-Token": admin_token}
        _instance.ADMIN_TOKEN = admin_token  # agents need approval; this demo plays the admin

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
        self.save_rules([{"agent_type": t, "action": "db.connect", "resource": RESOURCE, "months": 1} for t in types])

    def database_audit(self):
        """What the proxy and the control plane recorded about database sessions, oldest first."""
        status, out = g.call(self.url + "/api/v1/audit/events?limit=500", headers=self.admin)
        assert status == 200, out
        events = [e for e in out["events"] if e.get("source") == "db-proxy"]
        return sorted(events, key=lambda e: e.get("timestamp", ""))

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
    """A throwaway control plane, PostgreSQL and database proxy, all removed on the way out."""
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
        proxy_bin = build_proxy(args.bin_dir, tmp)
        port = g.free_port()
        url = f"http://127.0.0.1:{port}"
        gateway_token = secrets.token_hex(24)
        env = {**os.environ, "BAP_SECRET_KEY": signing_secret, "BAP_ADMIN_TOKEN": admin_token,
               "BAP_STATE_DIR": os.path.join(tmp, "state"), "BAP_DB_CA_DIR": os.path.join(tmp, "dbca"),
               "BAP_ISSUER_URL": url, "BAP_ENFORCEMENT_MODE": "enforce", "BAP_GATEWAY_TOKEN": gateway_token}
        print(g.c("1", "BAP database login: no passwords"))
        g.say("starting the control plane...")
        log = os.path.join(tmp, "controlplane.log")
        proc = subprocess.Popen(
            [cp_bin, "-port", str(port), "-mode", "dev", "-db", os.path.join(tmp, "cp.db")], env=env, cwd=tmp,
            stdout=open(log, "w"), stderr=subprocess.STDOUT)
        g.wait_healthy(url + "/health", proc, "control plane", log)
        status, ca_pem = g.call(url + "/api/v1/db/ca")
        assert status == 200, ca_pem
        g.say(f"starting PostgreSQL ({args.image}) behind the BAP database proxy...")
        started = True
        start_postgres(container, args.image, proxy_bin, ca_pem, f"http://host.docker.internal:{port}", gateway_token)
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


def show_audit(events):
    for e in events:
        what = e.get("full_command", "")
        if e.get("decision") == "DENY":
            what += ": " + e.get("reason", "")
        g.say(f"{e.get('decision', ''):5}  instance ...{e.get('instance_id', '')[-8:]}  {what}")


def walkthrough(args):
    container = "bap-db-demo-" + secrets.token_hex(4)
    with environment(args, container, g.ADMIN_TOKEN, g.SECRET) as cp:
        credential = cp.enroll_host()
        finance = cp.start_agent(credential, "finance-agent")
        marketing = cp.start_agent(credential, "marketing-agent")

        g.heading(1, "Someone tries a password from a wiki page", "BAP proxy, PostgreSQL pg_hba")
        assert not attempt(container, "password at the proxy", ROLE, password="Summer2026!"), "a password was accepted"
        assert not attempt(container, "password at the database", ROLE, password="Summer2026!", port=DATABASE_PORT)

        g.heading(2, "The finance agent needs an account balance", "grant rules, X.509 client certificate")
        cp.set_rules()
        login, _ = cp.request_login(finance, WALKTHROUGH_TTL)
        assert login is None
        g.say("The administrator adds one rule:")
        cp.set_rules("finance-agent")
        login, answer = cp.request_login(finance, WALKTHROUGH_TTL)
        assert login, answer
        assert attempt(container, "finance-agent connects and reads", ROLE, login), "the certificate was refused"
        assert not attempt(container, "the same certificate, around the proxy", ROLE, login, port=DATABASE_PORT)

        g.heading(3, "It gets that one record and nothing more", "PostgreSQL row-level security and column grants")
        allowed, text = psql(container, ROLE, login, query="SELECT count(*) FROM accounts WHERE customer = 'bob'")
        assert allowed and text == "0", text
        g.verdict(False, "asking for bob's account: 0 rows, the row does not exist for this role")
        assert not attempt(container, "asking for national IDs", ROLE, login, query="SELECT national_id FROM accounts")
        assert not attempt(container, "changing the balance", ROLE, login, query="UPDATE accounts SET balance = 0")

        g.heading(4, "It tries to go further", "BAP proxy and database permissions")
        assert not attempt(container, "opening another database", ROLE, login, database="postgres")
        assert not attempt(container, "making a temporary table", ROLE, login, query="CREATE TEMP TABLE t (x int)")
        assert not attempt(container, "storing data", ROLE, login, query="SELECT lo_from_bytea(0, 'x')")

        g.heading(5, "The marketing agent asks for the same record", "grant rules")
        assert cp.request_login(marketing, WALKTHROUGH_TTL)[0] is None, "an agent type with no rule got a certificate"

        g.heading(6, "The finance certificate is tried as the database administrator", "BAP proxy")
        assert not attempt(container, "same certificate, user postgres", "postgres", login), "one certificate opened another role"

        g.heading(7, "The administrator takes the rule away while the agent is connected", "BAP proxy")
        login, _ = cp.request_login(finance, WALKTHROUGH_TTL)
        g.say("The agent connects and stays connected...")
        held = []
        session = threading.Thread(target=lambda: held.append(
            psql(container, ROLE, login, script_sql=f"{QUERY};\n\\! sleep 15\n{QUERY};")))
        session.start()
        time.sleep(5)
        g.say("The administrator removes the rule:")
        cp.set_rules()
        session.join()
        allowed, text = held[0]
        g.verdict(allowed, f"the open session: {text}")
        assert not allowed and "access withdrawn" in text, "the open session was not closed"
        assert not attempt(container, "the same certificate, connecting again", ROLE, login)
        assert cp.request_login(finance, WALKTHROUGH_TTL)[0] is None

        g.heading(8, "What BAP recorded", "audit")
        time.sleep(3)  # the proxy reports every two seconds
        events = cp.database_audit()
        show_audit(events)
        assert any(e.get("instance_id") == finance[1] and "FROM accounts" in e.get("full_command", "") for e in events)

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
    agent = cp.start_agent(cp.enroll_host(), agent_type)
    login, _ = cp.request_login(agent, state["ttl"])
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
port={PROXY_PORT}
dbname={DATABASE}
user={ROLE}
sslmode=verify-full
sslrootcert=/demo/server.crt
sslcert={files}.crt
sslkey={files}.key
CONF
cat /demo/*.service > /demo/pg_service.conf
""")
    g.say(f"BAP records this agent as instance ...{agent[1][-8:]}")
    g.say("Connect as this agent with:")
    g.say(f"  docker exec -it {LAB_CONTAINER} psql service={agent_type}")
    return 0


def lab_rule(agent_type, allow):
    state = lab_state()
    cp = ControlPlane(state["url"], state["admin_token"])
    rule = {"agent_type": agent_type, "action": "db.connect", "resource": RESOURCE}
    others = [r for r in cp.rules() if any(r.get(k) != v for k, v in rule.items())]
    cp.save_rules(others + [{**rule, "months": 1}] if allow else others)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("command", nargs="?", choices=["lab", "agent", "allow", "deny", "audit"])
    ap.add_argument("agent_type", nargs="?", help="for agent, allow and deny, such as finance-agent")
    ap.add_argument("--pause", action="store_true", help="walk-through: wait for Enter before each step")
    ap.add_argument("--ttl", type=int, default=300, help="lab: seconds a certificate lasts (30 to 900)")
    ap.add_argument("--bin-dir", default=os.environ.get("BAP_DEMO_BIN_DIR"),
                    help="directory with bapcontrolplane, and optionally the Linux proxy (default: build with Go)")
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
    elif args.command == "audit":
        state = lab_state()
        show_audit(ControlPlane(state["url"], state["admin_token"]).database_audit())
    elif args.command == "agent":
        sys.exit(lab_agent(args.agent_type))
    else:
        lab_rule(args.agent_type, args.command == "allow")


if __name__ == "__main__":
    main()
