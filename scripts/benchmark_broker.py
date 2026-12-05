"""Compare old/new brokers with identical real-session read-only commands.

No settings, overrides, credentials, policy files or installed binaries are edited.
Both binaries must reside in the workspace. Command wall time includes broker
startup, policy checks, sandboxed execution, durable audit and reporting.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", default="bapedge.exe")
    parser.add_argument("--after", default=".test-tmp/local-validation/performance/bapedge.exe")
    parser.add_argument("--samples", type=int, default=6)
    parser.add_argument("--output", default=".test-tmp/local-validation/performance/comparison.json")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    binaries = {label: (root / getattr(args, label)).resolve() for label in ("before", "after")}
    output = (root / args.output).resolve()
    for path in [*binaries.values(), output]:
        if not path.is_relative_to(root):
            parser.error("all paths must remain inside the workspace")
    output.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    command = "git rev-parse --is-inside-work-tree"
    report = {"command": command, "shell": "pwsh", "context": "current real session; human-enabled development override",
              "binary_sha256": {k: hashlib.sha256(v.read_bytes()).hexdigest() for k, v in binaries.items()}, "samples": rows}
    try:
        for index in range(args.samples):
            # Alternate the order to avoid always giving one candidate a fresher cache.
            order = ("before", "after") if index % 2 == 0 else ("after", "before")
            for label in order:
                argv = [str(binaries[label]), "exec", "--shell", "pwsh", "--json", "--audit-log",
                        str(output.parent / (label + "-audit.jsonl")), command]
                start = time.perf_counter()
                result = subprocess.run(argv, cwd=root, capture_output=True, text=True, timeout=45,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
                elapsed = (time.perf_counter() - start) * 1000
                raw = result.stdout
                start_json = raw.find("{\n")
                response = json.loads(raw[start_json:])
                row = {"binary": label, "wall_ms": round(elapsed, 3), "timings_ms": response.get("timings_ms", {}),
                       "reporting_status": response.get("reporting_status"), "allowed": response.get("allowed"),
                       "exit_code": result.returncode}
                rows.append(row)
                print(f'{label} sample {index + 1}: {elapsed:.1f} ms; {row["reporting_status"]}', flush=True)
                if not response.get("allowed") or result.returncode != 0:
                    report["blocked_reason"] = response.get("reason", "command failed")
                    return 2
        def summary(label):
            values = sorted(r["wall_ms"] for r in rows if r["binary"] == label)
            return {"count": len(values), "median_ms": round(statistics.median(values), 3),
                    "min_ms": values[0], "max_ms": values[-1],
                    "p95_ms": values[min(len(values)-1, int(len(values)*.95))]}
        report["summary"] = {label: summary(label) for label in binaries}
        old, new = (report["summary"][label]["median_ms"] for label in ("before", "after"))
        report["median_reduction_percent"] = round((old-new)/old*100, 1)
        print(json.dumps({"summary": report["summary"], "median_reduction_percent": report["median_reduction_percent"]}, indent=2))
        return 0
    finally:
        output.write_text(json.dumps(report, indent=2), encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
