#!/usr/bin/env bash
# Runs the cluster harness with Docker Compose.
#
#   run.sh correctness   the two-node tests, against cp1-cp3 behind the load balancer
#   run.sh baseline      the load generator against one node (AGENTS, DURATION)
#   run.sh up            a small load, then leave everything running to look at the dashboards
#   run.sh down          remove it all
#
# Secrets are new on every run and only ever held in the environment.
set -euo pipefail
cd "$(dirname "$0")"
mode=${1:-correctness}
results=results
mkdir -p "$results"

secret() { openssl rand -hex 32; }
export CLUSTER_SECRET=$(secret) CLUSTER_ADMIN_TOKEN=$(secret) CLUSTER_GATEWAY_TOKEN=$(secret)
export CLUSTER_POLICY_SEED=$(secret) CLUSTER_WORKLOAD_KEY=$(openssl rand -base64 32)
export CLUSTER_DB_PASSWORD=$(secret) CLUSTER_JWT_SECRET=$(secret)
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
unsigned="$(printf '{"alg":"HS256","typ":"JWT"}' | b64url).$(printf '{"role":"perf_reader"}' | b64url)"
export CLUSTER_BACKEND_TOKEN="$unsigned.$(printf '%s' "$unsigned" | openssl dgst -sha256 -hmac "$CLUSTER_JWT_SECRET" -binary | b64url)"

compose() { docker compose "$@"; }
down() { compose --profile run down -v --remove-orphans >/dev/null 2>&1 || true; }
collect() { compose logs --no-color >"$results/$mode-services.log" 2>&1 || true; }

# Split the runner's cores between the node, the gateway and the load, leaving none oversubscribed.
single_node() {
  local cores; cores=$(nproc)
  export CLUSTER_ISSUER=http://cp1:8080 CLUSTER_GATEWAY_CP=http://cp1:8080
  # An eighth each, so that the same node size still fits three times when later phases run 1, 2 and 3.
  export CLUSTER_NODE_CPUS=$(awk "BEGIN{print $cores/8}")
  export CLUSTER_GATEWAY_CPUS=$(awk "BEGIN{print $cores/4}") CLUSTER_AGENT_CPUS=$(awk "BEGIN{print 3*$cores/8}")
  setup="Docker on $cores cores: one control-plane node (${CLUSTER_NODE_CPUS} CPU), gateway ${CLUSTER_GATEWAY_CPUS}, load ${CLUSTER_AGENT_CPUS}"
}

load() { # agents duration extra-flags...
  local agents=$1 duration=$2; shift 2
  compose --profile run run --rm --no-deps agents bap-loadtest \
    -cp http://cp1:8080 -gateway http://gateway:8081 -agents "$agents" -duration "$duration" \
    -setup "$setup" -version "branch $(git rev-parse --short HEAD)" -out /results "$@"
}

if [ "$mode" = down ]; then down; exit 0; fi
down
compose build cp1

case $mode in
correctness)
  trap 'collect; down' EXIT
  compose up -d --no-build db dbapi cp1 cp2 cp3 lb gateway
  status=0
  compose --profile run run --rm agents cluster.test -test.v -test.timeout 10m 2>&1 | tee "$results/correctness.log" || status=$?
  # A run that tested nothing must not pass.
  total=$(compose --profile run run --rm --no-deps agents cluster.test -test.list '.*' | grep -c '^Test')
  passed=$(grep -c '^--- PASS' "$results/correctness.log" || true)
  gaps=$(grep -c 'KNOWN GAP' "$results/correctness.log" || true)
  {
    echo "## Cluster correctness: $passed passed, $gaps known gaps, $total tests"
    echo
    echo '```'
    grep -E '^--- |KNOWN GAP' "$results/correctness.log" || true
    echo '```'
  } >"$results/summary.md"
  cat "$results/summary.md"
  # Several writes discard their errors, so a statement PostgreSQL rejects shows up only in the logs.
  if compose logs --no-color cp1 cp2 cp3 | grep -F "[pgdb] SQL error"; then
    echo "a control-plane node logged an SQL error" >&2
    exit 1
  fi
  if [ "$status" -ne 0 ] || [ "$total" -eq 0 ] || [ "$((passed + gaps))" -ne "$total" ]; then
    echo "cluster tests failed, or did not all run" >&2
    exit 1
  fi
  ;;
baseline)
  trap 'collect; down' EXIT
  single_node
  compose up -d --no-build db dbapi cp1 gateway
  rm -f "$results/report.md"
  status=0
  load "${AGENTS:-200}" "${DURATION:-30s}" || status=$?
  # A baseline is a measurement: requests that fail under load are recorded, not judged. Any other
  # failed check, or a load generator that did not finish, still fails the run.
  if [ "$status" -ne 0 ]; then
    if [ "$status" -ne 1 ] || [ ! -f "$results/report.md" ] ||
      grep -F '| FAIL |' "$results/report.md" | grep -qv 'under load'; then
      exit "$status"
    fi
    echo "::warning::Some requests failed under load; see the baseline report"
  fi
  ;;
up)
  if [ -n "${CI:-}" ] && [ -z "${CODESPACES:-}" ]; then echo "up is for a Codespace or your own machine, not CI" >&2; exit 1; fi
  single_node
  compose up -d --no-build db dbapi cp1 cp2 cp3 gateway
  load "${AGENTS:-50}" "${DURATION:-10s}" -endpoint-seconds 5s || echo "some load checks failed: see $results/report.md" >&2
  cat <<EOF

Dashboards (keep these ports private):
  node 1, which took the load:  port 18081, path /dashboard/
  node 2, sharing its database: port 18082, path /dashboard/
Admin token for this run: $CLUSTER_ADMIN_TOKEN
Stop with: bash perf/cluster/run.sh down
EOF
  ;;
*)
  echo "usage: run.sh correctness|baseline|up|down" >&2
  exit 2
  ;;
esac
