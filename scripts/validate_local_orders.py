"""Local validation of real BAP binaries; synthetic identities, no model or cloud.

The Orders adapter is a TEST FIXTURE for BAP's existing Envoy ext_authz API.
It does not implement grant validation. It is not a shipped Orders integration,
OS isolation, or a managed agent launcher. Findings deliberately retain that limit.
All state remains in the repository. No installed service is changed or stopped.
"""
import argparse
import base64
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.request import Request, ProxyHandler, build_opener
from urllib.parse import urlsplit

HTTP = build_opener(ProxyHandler({}))
SIGNERS = {}
PROOF_GATEWAY = ""
METRICS = []


def presenter_header(token, key, method, url, body=b"", headers=None):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
    parts = urlsplit(url)
    resource = parts.path + ("?" + parts.query if parts.query else "")
    action = "HTTP:" + method
    if parts.path == "/api/v1/financial-records":
        action = "financial.records.read" if method == "GET" else "financial.records.write"
    digest = ""
    if url.startswith(PROOF_GATEWAY + "/"):
        hdr = headers or {}
        values = [b"bap-operation-v1", method.encode(), parts.path.encode(), parts.query.encode(),
                  hdr.get("Content-Type", "").encode(), hdr.get("Content-Encoding", "").encode(), body]
        raw = b"".join(len(value).to_bytes(8, "big") + value for value in values)
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
    proof = {"grant_digest": "sha256:" + hashlib.sha256(token.encode()).hexdigest(),
             "instance_id": claims["instance_id"], "action": action, "resource": resource,
             "session_id": claims.get("session_id", ""), "request_digest": digest,
             "nonce": secrets.token_hex(16), "issued_at": int(time.time())}
    encoded = base64.urlsafe_b64encode(json.dumps(proof, separators=(",", ":")).encode()).rstrip(b"=")
    signature = key.sign(b"bap.presenter.v1." + encoded)
    return {"X-BAP-Presenter-Proof": (encoded + b"." + base64.urlsafe_b64encode(signature).rstrip(b"=")).decode(),
            "X-BAP-Session-ID": claims.get("session_id", "")}


def request(url, method="GET", body=None, token=None, headers=None, sign=True):
    hdr = dict(headers or {})
    if token:
        hdr["Authorization"] = "Bearer " + token
    if body is not None:
        body = json.dumps(body).encode()
        hdr["Content-Type"] = "application/json"
    if sign and token in SIGNERS:
        hdr.update(presenter_header(token, SIGNERS[token], method, url, body or b"", hdr))
    start = time.perf_counter()
    try:
        response = HTTP.open(Request(url, data=body, method=method, headers=hdr), timeout=5)
    except HTTPError as error:
        response = error
    with response:
        raw = response.read()
        try:
            data = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            data = {"text": raw.decode(errors="replace")[:400]}
        METRICS.append({"path": urlsplit(url).path, "method": method, "status": response.code,
                        "duration_ms": round((time.perf_counter() - start) * 1000, 3)})
        return response.code, data


def child():
    # A separate same-user process gets ONLY the fresh stolen grant and URL on stdin.
    args = json.load(sys.stdin)
    status, data = request(args["url"], token=args["token"], headers=args.get("headers"))
    print(json.dumps({"status": status, "pid": os.getpid(), "data": data}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default=".test-tmp/local-validation/orders-run")
    parser.add_argument("--expiry-wait", action="store_true", help="Also wait for a real 60-second grant to expire")
    parser.add_argument("--presenter", action="store_true", help="Use signed presenter proofs and the real gateway backend route")
    parser.add_argument("--binary-dir", help="Workspace directory containing rebuilt control plane and gateway")
    parser.add_argument("--child", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.child:
        child()
        return 0
    root = Path(__file__).resolve().parents[1]
    output = (root / args.output).resolve()
    if not output.is_relative_to(root):
        parser.error("output must stay within the workspace")
    output.mkdir(parents=True, exist_ok=True)
    work = output / ("state-" + secrets.token_hex(5))
    work.mkdir()
    (work / ".bapstate").mkdir()
    binaries = {name: root / (name + ".exe") for name in ("bapcontrolplane", "bapgateway", "bapedge")}
    if args.binary_dir:
        bindir = (root / args.binary_dir).resolve()
        if not bindir.is_relative_to(root): parser.error("binary-dir must remain in workspace")
        for name in ("bapcontrolplane", "bapgateway"):
            binaries[name] = bindir / (name + ".exe")
    for path in binaries.values():
        if not path.is_file():
            parser.error("missing binary: " + str(path))
    results = []
    backend_log, adapter_log = [], []
    processes, files, servers = [], [], []
    # No ambient BAP/cloud identity is given to the disposable services.
    clean_env = {k: v for k, v in os.environ.items()
                 if not k.startswith(("BAP_", "AWS_", "ANTHROPIC_", "OPENAI_", "LTD_"))}
    clean_env.update(TEMP=str(work), TMP=str(work))
    admin = secrets.token_urlsafe(32)
    gateway_token = secrets.token_urlsafe(32)
    backend_key = secrets.token_urlsafe(32)
    env = dict(clean_env, BAP_ADMIN_TOKEN=admin, BAP_GATEWAY_TOKEN=gateway_token,
               BAP_SECRET_KEY=secrets.token_hex(32), BAP_POLICY_SIGNING_SEED=secrets.token_hex(32),
               BAP_STATE_DIR=str(work), BAP_WORKLOAD_ISSUER_KEY=__import__("base64").b64encode(secrets.token_bytes(32)).decode())
    private_keys = {}
    report = {"time_utc": datetime.now(timezone.utc).isoformat(),
              "identity": "synthetic administrator-provisioned OTC; no real IdP",
              "configuration": {"controlplane_mode": "prod", "durable": True,
                  "initialize_authority": True, "policy_max_age": "1h", "ttl_minutes": 1,
                  "gateway_consume": True, "fixture_adapter": "real gateway protected backend route" if args.presenter else "Envoy ext_authz HTTP adapter",
                  "presenter_proofs": args.presenter,
                  "local_OS_isolation": "NOT ESTABLISHED", "outer_development_override": "human-enabled; not acceptance evidence"},
              "binary_sha256": {k: hashlib.sha256(v.read_bytes()).hexdigest() for k, v in binaries.items()},
              "results": results, "backend_log": backend_log, "adapter_log": adapter_log}

    def record(name, expected, observed, detail=None):
        result = {"case": name, "expected": expected, "observed": observed,
                  "verdict": "PASS" if expected == observed else "FAIL"}
        if detail is not None:
            result["detail"] = detail
        results.append(result)
        print(f'{result["verdict"]}: {name}: {observed}', flush=True)

    def api(base, path, body=None, token=None, headers=None):
        return request(base + path, "POST" if body is not None else "GET", body, token, headers)

    def start_http(handler):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        servers.append(server)
        return "http://127.0.0.1:" + str(server.server_port)

    class QuietHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def reply(self, code, body):
            raw = json.dumps(body).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    class Orders(QuietHandler):
        def do_GET(self):
            if self.headers.get("X-BAP-Backend-Token" if args.presenter else "X-Fixture-Backend-Key") != backend_key:
                backend_log.append({"path": self.path, "outcome": "direct-denied", "operation": False})
                return self.reply(403, {"error": "private fixture route required"})
            data = {"/orders/101/shipment-status": {"order_id": 101, "shipment_status": "shipped"},
                    "/orders/102/shipment-status": {"order_id": 102, "shipment_status": "processing"},
                    "/orders/101/shipment-status/internal-routing": {"order_id": 101, "internal_routing": "synthetic-private-warehouse"}}
            backend_log.append({"path": self.path, "outcome": "read", "operation": True,
                                "workload": self.headers.get("X-BAP-Verified-Workload", ""),
                                "fixture_request_id": self.headers.get("X-Fixture-Request-ID", ""),
                                "grant_id": self.headers.get("X-BAP-Verified-Grant" if args.presenter else "X-Fixture-Grant-ID", "")})
            self.reply(200 if self.path in data else 404, data.get(self.path, {"error": "unknown order/field"}))

    def launch(name, argv):
        log = open(work / (name + ".log"), "w", encoding="utf-8")
        files.append(log)
        process = subprocess.Popen([str(binaries[name]), *argv], cwd=work, env=env,
                                   stdout=log, stderr=log,
                                   creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        processes.append(process)
        return process

    def free_port():
        # HTTP server reserves an ephemeral loopback port, then releases it for a binary.
        reservation = ThreadingHTTPServer(("127.0.0.1", 0), QuietHandler)
        port = reservation.server_port
        reservation.server_close()
        return port

    def wait_for(base, path, process):
        for _ in range(100):
            if process.poll() is not None:
                raise RuntimeError("component exited during startup; see its local log")
            try:
                if api(base, path)[0] == 200:
                    return
            except (URLError, OSError):
                pass
            time.sleep(.1)
        raise RuntimeError("component startup timeout")

    def operations():
        return sum(row["operation"] for row in backend_log)

    try:
        cp_port, gw_port = free_port(), free_port()
        cp, gw = f"http://127.0.0.1:{cp_port}", f"http://127.0.0.1:{gw_port}"
        cp_args = ["serve", "--port", str(cp_port), "--mode", "prod", "--db", str(work / "authority.db"),
                   "--initialize-authority", "--policy-max-age", "1h", "--ttl", "1",
                   "--policy", str(root / "bap-edge/policy.cedar"), "--schema", str(root / "bap-edge/schema.json")]
        report["controlplane_command"] = cp_args
        cp_process = launch("bapcontrolplane", cp_args)
        wait_for(cp, "/api/v1/health", cp_process)
        orders = start_http(Orders)
        gw_args = ["serve", "--port", str(gw_port), "--controlplane", cp, "--consume=true"]
        if args.presenter:
            env["BAP_BACKEND_TOKEN"] = backend_key
            gw_args += ["--backend-url", orders, "--backend-prefix", "/orders/"]
            global PROOF_GATEWAY
            PROOF_GATEWAY = gw
        report["gateway_command"] = gw_args
        gateway_process = launch("bapgateway", gw_args)
        wait_for(gw, "/health", gateway_process)
        record("standalone binary startup without cloud", 200, api(cp, "/api/v1/health")[0])
        record("managed API shipped in binary", 200, api(cp, "/api/v1/managed/pubkey")[0])

        class Adapter(QuietHandler):
            def do_GET(self): self.route()
            def do_POST(self): self.route()
            def route(self):
                request_id = secrets.token_hex(8)
                token_digest = hashlib.sha256(self.headers.get("Authorization", "").removeprefix("Bearer ").encode()).hexdigest()
                observation = {"fixture_request_id": request_id, "at": datetime.now(timezone.utc).isoformat(),
                               "method": self.command, "path": self.path, "grant_sha256": token_digest}
                adapter_log.append(observation)
                headers = {"X-Original-Uri": self.path, "X-Original-Method": self.command,
                           "X-BAP-Gateway-Token": gateway_token}
                if self.headers.get("Authorization"):
                    headers["Authorization"] = self.headers["Authorization"]
                if self.headers.get("X-BAP-Session-ID"):
                    headers["X-BAP-Session-ID"] = self.headers["X-BAP-Session-ID"]
                try:
                    status, decision = api(cp, "/api/v1/auth/envoy", headers=headers)
                except (URLError, OSError):
                    observation.update(pep_status=503, backend_operation=False)
                    return self.reply(503, {"error": "issuer unavailable"})
                observation["pep_status"] = status
                if status != 200:
                    observation.update(backend_operation=False, denial=decision)
                    return self.reply(status, decision)
                observation.update(grant_id=decision.get("grant_id"), workload=decision.get("workload"),
                                   policy_version=decision.get("policy_version"), session_id=decision.get("session_id"))
                status, body = request(orders + self.path, self.command,
                    headers={"X-Fixture-Backend-Key": backend_key,
                             "X-Fixture-Request-ID": request_id,
                             "X-Fixture-Grant-ID": decision.get("grant_id", ""),
                             "X-BAP-Verified-Workload": decision.get("workload", "")})
                observation.update(backend_operation=True, backend_status=status)
                self.reply(status, body)

        route = gw if args.presenter else start_http(Adapter)
        path = "/orders/101/shipment-status"
        edge_hash = report["binary_sha256"]["bapedge"]
        def enroll(label, scopes):
            public_key = ""
            if args.presenter:
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
                from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
                key = Ed25519PrivateKey.generate()
                public_key = base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
            status, pending = api(cp, "/api/v1/agents/pre-register", {
                "app_id": "validation-" + label, "owner_email": label + "@example.test",
                "agent_name": "validation-" + label, "env_profile": "production",
                "allowed_binary_hashes": [edge_hash], "permitted_scopes": scopes}, admin)
            if status != 201:
                raise RuntimeError("pre-registration failed: " + str((status, pending)))
            status, registered = api(cp, "/api/v1/agents/register-edge", {
                "one_time_code": pending["one_time_code"], "binary_hash": edge_hash,
                "public_key": public_key,
                "instance_id": "validation-" + label, "hostname": "synthetic-laptop",
                "os": "windows", "arch": "amd64", "agent_version": "v1.14.6", "protocol_version": 1})
            if status != 200:
                raise RuntimeError("enrollment failed: " + str((status, registered)))
            if args.presenter: private_keys[registered["agent_id"]] = key
            run_id = registered["instance_id"] + "-run"
            status, session = api(cp, "/api/v1/sessions/start", {
                "session_id": run_id, "app_id": registered["app_id"], "instance_id": registered["instance_id"],
                "hostname": "synthetic-laptop", "user_prompt": "Read the synthetic order shipment status."}, registered["session_token"])
            if status != 200:
                raise RuntimeError("authenticated session startup failed: " + str((status, session)))
            report.setdefault("sessions", {})[label] = {"session_id": run_id, "authenticated_by": "synthetic enrolled workstation credential"}
            record("authenticated run started for " + label, 200, status)
            return registered

        read_action = "HTTP:GET" if args.presenter else "GET"
        a = enroll("A", [read_action, path, "financial.records.read", "/api/v1/financial-records"])
        b = enroll("B", [read_action, "/orders/102/shipment-status", "financial.records.read", "/api/v1/financial-records"])
        report["agents"] = {label: {key: identity.get(key) for key in ("agent_id", "app_id", "instance_id", "spiffe_id")}
                            for label, identity in (("A", a), ("B", b))}

        def acquire(agent=a, action=read_action, resource=path, max_uses=1, justification="", session_id=None):
            return api(cp, "/api/v1/grants/acquire", {"agent_id": agent["agent_id"], "binary_hash": edge_hash,
                "session_id": agent["instance_id"] + "-run" if session_id is None else session_id, "action": action, "resource": resource,
                "justification": justification,
                "scopes": [action, resource], "constraints": {"max_uses": max_uses}}, agent["session_token"])

        def grant(**kwargs):
            status, issued = acquire(**kwargs)
            if status != 200:
                raise RuntimeError("issuance failed: " + str((status, issued)))
            if args.presenter: SIGNERS[issued["token"]] = private_keys[kwargs.get("agent", a)["agent_id"]]
            report.setdefault("grants", []).append({**{k: v for k, v in issued.items() if k != "token"},
                                                     "grant_sha256": hashlib.sha256(issued["token"].encode()).hexdigest()})
            return issued["token"]

        record("direct Orders call rejected", 403, request(orders + path)[0])
        record("no standing anonymous access", 401, request(route + path)[0])
        token = grant()
        record("legitimate A read reaches Orders", 200, request(route + path, token=token)[0], {"backend_operations": operations()})
        record("replay denied", 403, request(route + path, token=token)[0])
        record("B cannot acquire A order authority", 403, acquire(agent=b)[0])
        record("B cannot issue a grant naming A's run", 403,
               acquire(agent=b, resource="/orders/102/shipment-status", session_id=a["instance_id"] + "-run")[0])
        record("invented run cannot receive production authority", 403, acquire(session_id="invented-run")[0])
        record("missing run cannot receive production authority", 403, acquire(session_id="")[0])

        for label in ("wrong enrolled agent B using fresh A grant", "same-user sibling process using fresh A grant"):
            stolen = grant()
            headers = {"X-BAP-Agent-ID": b["agent_id"]}
            if args.presenter and label.startswith("wrong"):
                headers.update(presenter_header(stolen, private_keys[b["agent_id"]], "GET", route + path))
            result = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--child"],
                input=json.dumps({"url": route + path, "token": stolen,
                                  "headers": headers}),
                text=True, capture_output=True, check=True, env=clean_env, cwd=work, timeout=15,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
            observed = json.loads(result.stdout)
            record(label, 403, observed["status"], {"child_pid": observed["pid"], "backend_operations": operations()})
            if args.presenter:
                record("legitimate control after presenter denial: " + label, 200, request(route + path, token=stolen)[0])

        for name, method, target in (("order 102", "GET", "/orders/102/shipment-status"),
                                     ("write", "POST", path), ("unapproved field", "GET", "/orders/101/payment-details"),
                                     ("nested unapproved field", "GET", path + "/internal-routing"),
                                     ("never-grant resource", "GET", "/orders/never-grant")):
            fresh = grant()
            before = operations()
            observed, _ = request(route + target, method, token=fresh)
            record("scope denial: " + name, 403, observed, {"prohibited_backend_operations": operations() - before})
            if observed == 403:
                record("denied scope does not spend grant: " + name, 200, request(route + path, token=fresh)[0])

        record("broad customer-support intent cannot grant order 102", 403,
               acquire(resource="/orders/102/shipment-status", justification="supporting a customer")[0])

        # A distinct fresh grant tests the unmodified shipped Gateway PEP itself.
        shipped = grant(action="financial.records.read", resource="/api/v1/financial-records")
        record("shipped gateway rejects bearer-only presenter of A grant", 403,
               request(gw + "/api/v1/financial-records", token=shipped, sign=False)[0])
        if args.presenter:
            record("shipped gateway accepts matching signed presenter", 200, request(gw + "/api/v1/financial-records", token=shipped)[0])
        observed = api(cp, "/api/v1/financial-records")[0]
        record("controlplane synthetic backend rejects direct anonymous access", True, observed in (401, 403), {"http_status": observed})

        reused = grant(max_uses=2)
        statuses = [request(route + path, token=reused)[0] for _ in range(3)]
        record("bounded reuse ceiling", [200, 200, 403], statuses)
        raced = grant()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            statuses = sorted(pool.map(lambda _: request(route + path, token=raced)[0], range(2)))
        record("atomic single use under concurrency", [200, 403], statuses)

        if args.presenter:
            for _ in range(30):
                request(route + path, token=grant())

        if args.expiry_wait:
            expiring = grant()
            print("Waiting 62 seconds for a real unused grant to expire...", flush=True)
            time.sleep(62)
            status, body = request(route + path, token=expiring)
            record("expired unused grant rejected", 403, status, body)
        else:
            report["expiry"] = "NOT RUN; pass --expiry-wait for a real clock test"

        c = enroll("C-lifecycle", [read_action, path])
        c_pending = grant(agent=c)
        status, _ = api(cp, "/api/v1/sessions/end", {"session_id": c["instance_id"] + "-run", "reason": "fixture lifecycle check"}, c["session_token"])
        record("authenticated run end accepted", 200, status)
        before = operations()
        status, body = request(route + path, token=c_pending)
        record("ended run rejects existing fresh grant", 403, status,
               {"prohibited_backend_operations": operations() - before, "response": body})
        record("ended run rejects new issuance", 403, acquire(agent=c)[0])

        pending = grant()
        start = time.perf_counter()
        code, _ = api(cp, "/api/v1/control/agent/kill", {"target": a["agent_id"], "action": "revoke"}, admin)
        record("agent revocation accepted", 200, code)
        record("revocation blocks new issuance", 403, acquire()[0])
        code, _ = request(route + path, token=pending)
        record("revocation rejects existing unused grant", 403, code,
               {"observed_round_trip_ms": round((time.perf_counter() - start) * 1000, 2),
                "active_workload_termination": "NOT TESTED"})

        # Audit export excludes credentials; do not export raw synthetic bearer values.
        code, audit = api(cp, "/api/v1/audit/events?limit=500", token=admin)
        record("independent audit API export", 200, code)
        def scrub(value):
            if isinstance(value, dict):
                return {k: scrub(v) for k, v in value.items() if not any(s in k.lower() for s in ("token", "secret", "credential", "private_key"))}
            if isinstance(value, list): return [scrub(v) for v in value]
            if isinstance(value, str):
                if value in (admin, gateway_token, backend_key) or (value.count(".") == 2 and value.startswith("eyJ")):
                    return "[redacted]"
            return value
        (output / "audit.json").write_text(json.dumps(scrub(audit), indent=2), encoding="utf-8")

        # Use B's own fresh valid grant to test issuer loss independently of A's revocation.
        code, b_grant = acquire(agent=b, action="financial.records.read", resource="/api/v1/financial-records")
        if code != 200:
            raise RuntimeError("B outage control grant unavailable")
        if args.presenter: SIGNERS[b_grant["token"]] = private_keys[b["agent_id"]]
        cp_process.terminate()
        cp_process.wait(timeout=10)
        status, body = request(gw + "/api/v1/financial-records", token=b_grant["token"])
        record("issuer outage denies existing matching fresh grant on shipped gateway", 403, status, body)
        try:
            acquire(agent=b, resource="/orders/102/shipment-status")
            issuance_unavailable = False
        except (URLError, OSError):
            issuance_unavailable = True
        record("issuer outage prevents new issuance", True, issuance_unavailable)
    except Exception as error:
        report["error"] = str(error)
        print("BLOCKED:", error, flush=True)
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
                try: process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
        for file in files:
            file.close()
        report["cleanup"] = "all fixture servers closed; only processes started by this run stopped; state retained for review"
        def stats(rows):
            values = sorted(row["duration_ms"] for row in rows)
            if not values: return {}
            return {"count": len(values), "min_ms": values[0], "median_ms": values[len(values)//2],
                    "p95_ms": values[min(len(values)-1, int(len(values)*.95))], "max_ms": values[-1]}
        report["performance"] = {
            "issuance_success": stats([r for r in METRICS if r["path"] == "/api/v1/grants/acquire" and r["status"] == 200]),
            "protected_order_read_success": stats([r for r in METRICS if r["path"] == "/orders/101/shipment-status" and r["status"] == 200]),
            "method": "serial local HTTP wall time, durable authority, includes parsing and service work; outer broker excluded",
            "http_samples": METRICS}
        (output / "results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 2 if "error" in report else (1 if any(r["verdict"] == "FAIL" for r in results) else 0)


if __name__ == "__main__":
    raise SystemExit(main())
