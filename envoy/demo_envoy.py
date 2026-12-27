#!/usr/bin/env python3
"""Envoy in front of the control plane: no token, one grant, the same grant again.

Start bapcontrolplane (port 8080) with BAP_GATEWAY_TOKEN and BAP_ADMIN_TOKEN set, then Envoy with
run_envoy_podman.bat/.sh, and run this with the same BAP_ADMIN_TOKEN. Needs `cryptography`.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import portable_envoy  # noqa: E402  the same three calls as the portable sandbox's demo

ENVOY = os.environ.get("BAP_ENVOY_URL", "http://localhost:10000")
SERVER = os.environ.get("BAP_SERVER_URL", "http://localhost:8080")


def main():
    admin_token = os.environ.get("BAP_ADMIN_TOKEN", "").strip()
    if not admin_token:
        sys.exit("Set BAP_ADMIN_TOKEN to the control plane's admin token first.")
    if not portable_envoy.answers(ENVOY + portable_envoy.RECORDS):
        sys.exit(f"Envoy is not answering on {ENVOY}. Start it with run_envoy_podman.bat or .sh.")
    portable_envoy.three_calls(SERVER, admin_token, ENVOY, "GET")


if __name__ == "__main__":
    main()
