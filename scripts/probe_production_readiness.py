"""Non-destructive local production-mode probes; no install or live-service changes."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import time
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.error import URLError

from validate_local_orders import request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--controlplane", default=".test-tmp/local-validation/bin/bapcontrolplane.exe")
    parser.add_argument("--edge", default=".test-tmp/readiness/bin/bapedge-release.exe")
    parser.add_argument("--output", default=".test-tmp/readiness/production-probes")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    cp, edge, out = [(root / value).resolve() for value in (args.controlplane, args.edge, args.output)]
    if not all(path.is_relative_to(root) for path in (cp, edge, out)):
        parser.error("all paths must remain within the workspace")
    out.mkdir(parents=True, exist_ok=True)
    work = out / ("fixture-" + secrets.token_hex(6))
    work.mkdir()
    (work / ".bapstate").mkdir()
    env = {key: value for key, value in os.environ.items() if not key.startswith(("BAP_", "AWS_", "LTD_", "ANTHROPIC_", "OPENAI_"))}
    env.update(BAP_STATE_DIR=str(work), BAP_ADMIN_TOKEN=secrets.token_urlsafe(32),
               BAP_SECRET_KEY=secrets.token_hex(32), BAP_POLICY_SIGNING_SEED=secrets.token_hex(32),
               BAP_WORKLOAD_ISSUER_KEY=base64.b64encode(secrets.token_bytes(32)).decode(),
               TEMP=str(work), TMP=str(work))
    report = {"results": [], "binary_sha256": {"edge": hashlib.sha256(edge.read_bytes()).hexdigest(),
               "controlplane": hashlib.sha256(cp.read_bytes()).hexdigest()}}
    processes, logs = [], []
    creation = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0

    def record(name, okay, detail=None):
        row = {"case": name, "verdict": "PASS" if okay else "FAIL"}
        if detail is not None: row["detail"] = detail
        report["results"].append(row)
        print(row["verdict"] + ": " + name, flush=True)

    def run_json(argv, child_env=None):
        start = time.perf_counter()
        result = subprocess.run(argv, cwd=root, env=child_env, capture_output=True, text=True,
                                timeout=40, creationflags=creation)
        raw = result.stdout
        position = raw.find("{\n")
        if position < 0: position = raw.find("{")
        data = json.loads(raw[position:])
        return result.returncode, data, round((time.perf_counter() - start) * 1000, 3)

    def port():
        reservation = HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        value = reservation.server_port
        reservation.server_close()
        return value

    def launch(label, child_env, initialize):
        number = port()
        argv = [str(cp), "serve", "--port", str(number), "--mode", "prod", "--db", str(work / "authority.db"),
                "--policy-max-age", "1h", "--policy", str(root / "bap-edge/policy.cedar"),
                "--schema", str(root / "bap-edge/schema.json")]
        if initialize: argv += ["--initialize-authority"]
        log = open(work / (label + ".log"), "w", encoding="utf-8")
        logs.append(log)
        proc = subprocess.Popen(argv, env=child_env, cwd=work, stdout=log, stderr=log, creationflags=creation)
        processes.append(proc)
        return proc, "http://127.0.0.1:" + str(number)

    def ready(proc, url):
        for _ in range(100):
            if proc.poll() is not None: raise RuntimeError("isolated production server exited before readiness")
            try:
                if request(url + "/health")[0] == 200: return
            except (URLError, OSError): pass
            time.sleep(.1)
        raise RuntimeError("isolated production server startup timed out")

    try:
        code, version, _ = run_json([str(edge), "version", "--json"])
        report["release_edge_version"] = version
        record("release-mode edge excludes development override", code == 0 and version.get("allow_dev_overrides") is False)
        record("release-mode edge excludes headless approval bypass", version.get("headless_stepup") is False)
        # Deliberately retain the existing real session here. The compiled release
        # binary must enforce its normal path despite the outer development shell.
        code, decision, elapsed = run_json([str(edge), "exec", "--shell", "pwsh", "--json", "--audit-log",
            str(out / "release-edge-audit.jsonl"), "git rev-parse --is-inside-work-tree"])
        report["release_edge_read"] = {"exit_code": code, "allowed": decision.get("allowed"),
            "wall_ms": elapsed, "timings_ms": decision.get("timings_ms"), "reporting_status": decision.get("reporting_status")}
        record("release-mode edge performs ordinary authorized read", code == 0 and decision.get("allowed") is True)

        missing = env.copy()
        missing.pop("BAP_WORKLOAD_ISSUER_KEY")
        rejected, _ = launch("missing-managed-key", missing, True)
        rejected.wait(timeout=10)
        record("production startup rejects missing managed signing identity", rejected.returncode != 0)

        first, url = launch("first", env, True)
        ready(first, url)
        status, original = request(url + "/api/v1/managed/pubkey")
        record("production managed issuer public key available", status == 200)
        first.terminate()
        first.wait(timeout=10)
        restarted, url = launch("restarted", env, False)
        ready(restarted, url)
        status, restored = request(url + "/api/v1/managed/pubkey")
        record("managed signing identity survives actual server restart", status == 200 and original == restored)
        record("restart opens existing durable authority without reinitialization", request(url + "/health")[0] == 200)
    except Exception as error:
        report["error"] = str(error)
        print("BLOCKED:", error, flush=True)
    finally:
        for proc in processes:
            if proc.poll() is None:
                proc.terminate()
                try: proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        for log in logs: log.close()
        report["cleanup"] = "only fixture-owned services stopped; installed services and settings unchanged"
        (out / "results.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 2 if "error" in report else (1 if any(row["verdict"] == "FAIL" for row in report["results"]) else 0)


if __name__ == "__main__":
    raise SystemExit(main())
