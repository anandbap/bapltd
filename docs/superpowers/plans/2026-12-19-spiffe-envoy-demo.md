# SPIFFE agent behind Envoy: demo design and plan

**Goal:** one command that shows an agent started by `bapedge identity run` getting through Envoy with a
short-lived grant, other scripts being refused, and writes `demo-report.html`.

**Design (approved in chat 2026-12-19):** `agent -> Envoy (Docker) -> orders API`. Envoy asks the control
plane (`/api/v1/auth/envoy`) about every request, so one-use, expiry and revocation are enforced there.
The rejected alternative, Envoy checking the token itself, cannot show one-use or revocation.

**Files** (all new, in `scripts/`): `spiffe_envoy_demo.py` (harness and report), `spiffe_demo_agent.py`
(the agent), `spiffe_demo_rogue.py` (the attacker). Envoy config is `envoy/envoy.yaml` with ports filled in.

**Steps shown:** allowed read; grant reuse; claimed ID with no grant; stolen grant with another key;
asking the identity service from outside; another agent type; expired grant; revoked agent.

**Limit stated in the report:** the same OS user can launch a script under the agent's name and get its
own instance. Blocking that needs a separate user or a container for untrusted code.

**Check:** the script exits non-zero unless every step matches its expected result.
