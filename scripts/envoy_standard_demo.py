#!/usr/bin/env python3
"""Single-command demo of validating standard BAP grants (RFC 9068 + JWKS + RFC 9449 DPoP) in Envoy.

Starts a throwaway:
  - bapcontrolplane (OAuth 2.0 / RFC 9068 issuer + /.well-known/jwks.json)
  - dummy orders-api backend
  - envoy/standard_protocol/dpop_verifier.go (tiny stdlib-only ext_authz DPoP verifier)
  - Envoy proxy (via native `envoy`, `docker`, or `podman`)

Then walks through:
  1. Discovery   Envoy's built-in jwt_authn loads public keys from /.well-known/jwks.json
  2. Issuance    Agent enrolls with an Ed25519 key and gets an RFC 9068 grant bound to cnf.jkt
  3. No token    Envoy's built-in jwt_authn blocks at the perimeter (401, zero custom code)
  4. No DPoP     Stolen token without DPoP proof: jwt_authn passes, ext_authz blocks (401)
  5. Wrong key   DPoP signed by an attacker key: ext_authz blocks (401)
  6. Valid call  Grant + DPoP proof from agent key: Envoy -> backend (200) with x-bap-agent
  7. Replay      Reusing the same DPoP jti is blocked by ext_authz (401)

Usage:  python scripts/envoy_standard_demo.py [--pause] [--keep-running]
"""
import argparse
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
sys.path.insert(0, os.path.join(ROOT, "tests"))

import grant_demo as g  # noqa: E402
from _instance import register  # noqa: E402
from _presenter import dpop_proof, new_presenter_key, public_jwk  # noqa: E402


class BackendHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({
            "order": 1001,
            "customer": "Acme Corp",
            "x_bap_agent": self.headers.get("x-bap-agent", ""),
            "x_bap_grant_id": self.headers.get("x-bap-grant-id", ""),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def send(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, dict(r.headers), r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode(errors="replace")


def pause(enabled):
    if enabled:
        input(g.c("2", "    [Enter] "))


def step(n, title, detail=""):
    print(f"\n{g.c('1;36', f'[{n}] {title}')}")
    if detail:
        print(f"    {detail}")


def render_envoy_yaml(host_addr, cp_port, issuer_url, verifier_port, backend_port, envoy_port):
    return f"""static_resources:
  listeners:
  - name: bap_standard_ingress
    address:
      socket_address:
        address: 0.0.0.0
        port_value: {envoy_port}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: bap_standard_http
          normalize_path: true
          merge_slashes: true
          path_with_escaped_slashes_action: REJECT_REQUEST
          route_config:
            name: protected_routes
            virtual_hosts:
            - name: backend
              domains: ["*"]
              routes:
              - match:
                  prefix: "/"
                route:
                  cluster: backend_service
                  timeout: 5s
          http_filters:
          - name: envoy.filters.http.jwt_authn
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
              providers:
                bap_issuer:
                  issuer: "{issuer_url}"
                  audiences:
                  - "urn:bap:gateway"
                  from_headers:
                  - name: Authorization
                    value_prefix: "DPoP "
                  forward: true
                  forward_payload_header: x-bap-grant-payload
                  remote_jwks:
                    http_uri:
                      uri: "http://{host_addr}:{cp_port}/.well-known/jwks.json"
                      cluster: bap_controlplane_jwks
                      timeout: 2s
                    cache_duration: 300s
              rules:
              - match:
                  prefix: "/"
                requires:
                  provider_name: bap_issuer
          - name: envoy.filters.http.ext_authz
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
              http_service:
                path_prefix: "/verify"
                server_uri:
                  uri: "http://{host_addr}:{verifier_port}"
                  cluster: bap_dpop_verifier
                  timeout: 1s
                authorization_request:
                  allowed_headers:
                    patterns:
                    - exact: "authorization"
                    - exact: "dpop"
                    - exact: "x-bap-grant-payload"
                    - exact: "x-forwarded-proto"
                    - exact: "host"
                authorization_response:
                  allowed_upstream_headers:
                    patterns:
                    - exact: "x-bap-agent"
                    - exact: "x-bap-grant-id"
              failure_mode_allow: false
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
  - name: bap_controlplane_jwks
    type: LOGICAL_DNS
    dns_lookup_family: V4_ONLY
    connect_timeout: 1s
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: bap_controlplane_jwks
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address:
                address: {host_addr}
                port_value: {cp_port}
  - name: bap_dpop_verifier
    type: LOGICAL_DNS
    dns_lookup_family: V4_ONLY
    connect_timeout: 1s
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: bap_dpop_verifier
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address:
                address: {host_addr}
                port_value: {verifier_port}
  - name: backend_service
    type: LOGICAL_DNS
    dns_lookup_family: V4_ONLY
    connect_timeout: 1s
    lb_policy: ROUND_ROBIN
    load_assignment:
      cluster_name: backend_service
      endpoints:
      - lb_endpoints:
        - endpoint:
            address:
              socket_address:
                address: {host_addr}
                port_value: {backend_port}
"""


def find_envoy_runner():
    if shutil.which("envoy"):
        return "native", "envoy"
    for rt in ("docker", "podman"):
        if shutil.which(rt):
            return "container", rt
    return None, None


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--pause", action="store_true", help="wait for Enter between steps")
    ap.add_argument("--keep-running", action="store_true", help="leave Envoy/CP running until Ctrl+C")
    args = ap.parse_args()

    mode, runner = find_envoy_runner()
    if not mode:
        sys.exit("Need `envoy`, `docker`, or `podman` in PATH to run Envoy.")
    if not shutil.which("go"):
        sys.exit("Go is required to build bapcontrolplane and dpop_verifier.")

    tmp = tempfile.mkdtemp(prefix="bap_envoy_std_")
    procs, container_name, backend = [], None, None
    try:
        step(0, "Building bapcontrolplane and dpop_verifier",
             "dpop_verifier.go uses only the Go standard library (zero BAP imports).")
        bin_dir = os.path.join(tmp, "bin")
        os.makedirs(bin_dir)
        cp_bin = os.path.join(bin_dir, "bapcontrolplane" + g.EXE)
        verifier_bin = os.path.join(bin_dir, "dpop_verifier" + g.EXE)
        subprocess.run(["go", "build", "-o", cp_bin, "./cmd/server"], cwd=os.path.join(ROOT, "bap-controlplane"), check=True)
        subprocess.run(["go", "build", "-o", verifier_bin, "./dpop_verifier.go"],
                       cwd=os.path.join(ROOT, "envoy", "standard_protocol"), check=True)

        cp_port, verifier_port, backend_port, envoy_port = g.free_port(), g.free_port(), g.free_port(), g.free_port()
        issuer_url = f"http://127.0.0.1:{cp_port}"
        cp_env = {**os.environ, "BAP_SECRET_KEY": g.SECRET, "BAP_ADMIN_TOKEN": g.ADMIN_TOKEN,
                  "BAP_GATEWAY_TOKEN": g.GATEWAY_TOKEN, "BAP_ISSUER_URL": issuer_url}

        with open(os.path.join(tmp, "cp.log"), "w") as log:
            p = subprocess.Popen([cp_bin, "-port", str(cp_port), "-mode", "dev", "-secret", g.SECRET,
                                  "-admin-token", g.ADMIN_TOKEN, "-db", os.path.join(tmp, "cp.db")],
                                 env=cp_env, stdout=log, stderr=subprocess.STDOUT)
            procs.append(p)
        g.wait_healthy(issuer_url + "/health", p, "control plane", os.path.join(tmp, "cp.log"))

        with open(os.path.join(tmp, "verifier.log"), "w") as log:
            p = subprocess.Popen([verifier_bin], env={**os.environ, "PORT": str(verifier_port)},
                                 stdout=log, stderr=subprocess.STDOUT)
            procs.append(p)

        backend = http.server.ThreadingHTTPServer(("0.0.0.0", backend_port), BackendHandler)
        threading.Thread(target=backend.serve_forever, daemon=True).start()

        host_addr = "127.0.0.1" if mode == "native" else ("host.docker.internal" if runner == "docker" else "host.containers.internal")
        envoy_cfg = os.path.join(tmp, "envoy.yaml")
        with open(envoy_cfg, "w", encoding="utf-8") as fh:
            fh.write(render_envoy_yaml(host_addr, cp_port, issuer_url, verifier_port, backend_port, envoy_port))

        if mode == "native":
            with open(os.path.join(tmp, "envoy.log"), "w") as log:
                p = subprocess.Popen([runner, "-c", envoy_cfg], stdout=log, stderr=subprocess.STDOUT)
                procs.append(p)
        else:
            container_name = f"bap-envoy-std-{os.getpid()}"
            cmd = [runner, "run", "-d", "--rm", "--name", container_name,
                   "-p", f"{envoy_port}:{envoy_port}",
                   "-v", f"{envoy_cfg}:/etc/envoy/envoy.yaml:ro"]
            if runner == "docker":
                cmd += ["--add-host=host.docker.internal:host-gateway"]
            cmd += ["docker.io/envoyproxy/envoy:v1.31-latest", "-c", "/etc/envoy/envoy.yaml"]
            subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)

        envoy_url = f"http://127.0.0.1:{envoy_port}"
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                code, _, _ = send(envoy_url + "/orders/1001")
                if code in (401, 403, 200):
                    break
            except Exception:
                time.sleep(0.3)
        else:
            sys.exit("Envoy did not become ready on " + envoy_url)

        step(1, "Discovery (RFC 7517 JWKS)",
             f"Envoy jwt_authn reads public keys from {issuer_url}/.well-known/jwks.json (no shared secret).")
        pause(args.pause)

        step(2, "Agent enrollment & RFC 9068 grant issuance",
             "Enrolling an agent with its own Ed25519 key and requesting a grant bound to cnf.jkt.")
        st, meta = g.call(issuer_url + "/.well-known/oauth-authorization-server")
        assert st == 200, f"metadata failed: {st} {meta}"
        _, host_jwk = new_presenter_key()
        admin = {"X-BAP-Admin-Token": g.ADMIN_TOKEN}
        st, pre = g.call(issuer_url + "/api/v1/agents/pre-register", "POST", {
            "app_id": "envoy-std-demo", "owner_email": "alice@corp.test", "agent_name": "EnvoyDemo",
            "env_profile": "dev", "permitted_scopes": ["orders.*", "/orders*"]}, admin)
        assert st == 201, f"pre-register failed: {st} {pre}"
        st, reg = g.call(issuer_url + "/api/v1/agents/register-edge", "POST", {
            "one_time_code": pre.get("one_time_code") or pre.get("code"), "instance_id": "envoy-std-demo",
            "hostname": "demo", "binary_hash": "0" * 64, "public_key": host_jwk})
        assert st == 200, f"register-edge failed: {st} {reg}"
        st, inst, inst_key = register(issuer_url, reg["session_token"], definition="envoy-std-demo")
        assert st in (200, 201), f"instance register failed: {st} {inst}"
        token_ep = meta["token_endpoint"]
        details = [{"type": "urn:bap:operation:v1", "actions": ["orders.read"], "identifier": "/orders/*", "limits": {"max_uses": 5}}]
        st, tok = g.call(token_ep, "POST",
                         headers={"DPoP": dpop_proof(inst_key, "POST", token_ep)},
                         form={
                             "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                             "subject_token": reg["session_token"],
                             "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
                             "resource": "urn:bap:gateway",
                             "authorization_details": json.dumps(details),
                             "session_id": "sess-envoy-std-demo",
                         })
        assert st == 200, f"token exchange failed: {st} {tok}"
        grant = tok["access_token"]
        print(f"    Minted RFC 9068 grant ({len(grant)} chars), bound to presenter key.")
        pause(args.pause)

        target = envoy_url + "/orders/1001"

        step(3, "No token -> blocked by Envoy jwt_authn (zero custom code)",
             f"GET {target} with no Authorization header")
        code, _, body = send(target)
        print(f"    HTTP {code}: {body.strip()}")
        assert code == 401
        pause(args.pause)

        step(4, "Grant without DPoP proof -> jwt_authn passes, ext_authz blocks",
             "Simulates a stolen bearer token without the agent's private key.")
        code, hdrs, body = send(target, {"Authorization": "DPoP " + grant})
        print(f"    HTTP {code}: {body.strip()}  (WWW-Authenticate: {hdrs.get('WWW-Authenticate', '')})")
        assert code == 401
        pause(args.pause)

        step(5, "Grant + DPoP signed by wrong key -> ext_authz blocks",
             "Attacker generates their own key; cnf.jkt thumbprint does not match.")
        bad_key, _ = new_presenter_key()
        bad_dpop = dpop_proof(bad_key, "GET", target, token=grant)
        code, _, body = send(target, {"Authorization": "DPoP " + grant, "DPoP": bad_dpop})
        print(f"    HTTP {code}: {body.strip()}")
        assert code == 401
        pause(args.pause)

        step(6, "Grant + valid DPoP proof -> Envoy forwards to backend",
             "jwt_authn verifies RFC 9068 JWT via JWKS; ext_authz verifies DPoP against cnf.jkt.")
        good_dpop = dpop_proof(inst_key, "GET", target, token=grant)
        code, _, body = send(target, {"Authorization": "DPoP " + grant, "DPoP": good_dpop})
        print(f"    HTTP {code}: {body.strip()}")
        assert code == 200
        pause(args.pause)

        step(7, "Replay same DPoP proof -> ext_authz blocks",
             "Reusing the exact same DPoP jti is rejected.")
        code, _, body = send(target, {"Authorization": "DPoP " + grant, "DPoP": good_dpop})
        print(f"    HTTP {code}: {body.strip()}")
        assert code == 401

        print(f"\n{g.c('1;32', 'ALL 7 STEPS PASSED')}")
        if args.keep_running:
            print(f"Envoy listening at {envoy_url}. Press Ctrl+C to stop.")
            while True:
                time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        if container_name:
            subprocess.run([runner, "rm", "-f", container_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for p in reversed(procs):
            if p.poll() is None:
                p.kill()
        if backend:
            backend.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
