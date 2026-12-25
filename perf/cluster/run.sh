#!/usr/bin/env bash
# Runs the cluster harness with Docker Compose.
#
#   run.sh correctness   the two-node tests, against cp1-cp3 behind the load balancer
#   run.sh failover      kill a node and restart the database while the cluster is in use
#   run.sh baseline      the load generator against one node (AGENTS, DURATION)
#   run.sh three         the same load against three nodes behind the load balancer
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
    -cp "${cp:-http://cp1:8080}" -gateway http://gateway:8081 -agents "$agents" -duration "$duration" \
    -setup "$setup" -version "branch $(git rev-parse --short HEAD)" -out "${out:-/results}" "$@"
}

if [ "$mode" = down ]; then down; exit 0; fi
down
compose build cp1

case $mode in
correctness)
  trap 'collect; down' EXIT
  compose up -d --no-build db dbapi cp1 cp2 cp3 lb gateway
  status=0
  compose --profile run run --rm agents cluster.test -test.v -test.timeout 10m -test.skip '^TestFailover' 2>&1 | tee "$results/correctness.log" || status=$?
  # A run that tested nothing must not pass.
  total=$(compose --profile run run --rm --no-deps agents cluster.test -test.list '.*' | grep '^Test' | grep -vc '^TestFailover')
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
failover)
  trap 'collect; down' EXIT
  dir=$results/failover
  rm -rf "$dir"; mkdir -p "$dir"; chmod 777 "$dir"
  compose up -d --no-build db dbapi cp1 cp2 cp3 lb gateway
  compose --profile run run --rm -T -e BAP_FAILOVER_DIR=/results/failover agents \
    cluster.test -test.v -test.timeout 10m -test.run '^TestFailover' >"$results/failover.log" 2>&1 &
  test=$!
  # The test asks for each step in turn by creating a file of that name.
  for step in kill-cp1 start-cp1 restart-cpdb; do
    while [ ! -e "$dir/$step" ] && kill -0 "$test" 2>/dev/null; do sleep 0.2; done
    [ -e "$dir/$step" ] || break
    case $step in
    kill-cp1) compose kill cp1 ;;
    start-cp1) compose start cp1 ;;
    restart-cpdb) compose restart cpdb ;;
    esac
    touch "$dir/$step.done"
  done
  status=0
  wait "$test" || status=$?
  cat "$results/failover.log"
  {
    echo "## Failover"
    echo
    echo '```'
    grep -E '^ *--- |failover_test.go' "$results/failover.log" || true
    echo '```'
  } >"$results/failover.md"
  if [ "$status" -ne 0 ] || ! grep -q '^--- PASS: TestFailover' "$results/failover.log"; then
    echo "failover test failed, or did not run" >&2
    exit 1
  fi
  ;;
three)
  trap 'collect; down' EXIT
  single_node # the same size for each node as in the one-node baseline
  export CLUSTER_ISSUER=http://lb:8080 CLUSTER_GATEWAY_CP=http://lb:8080
  setup="Docker on $(nproc) cores: three control-plane nodes (${CLUSTER_NODE_CPUS} CPU each), gateway ${CLUSTER_GATEWAY_CPUS}, load ${CLUSTER_AGENT_CPUS}"
  mkdir -p "$results/three"; chmod 777 "$results/three"; rm -f "$results/three/report.md"
  compose up -d --no-build db dbapi cp1 cp2 cp3 lb gateway
  # A measurement, not a verdict: some checks cover state that is still per node.
  cp=http://lb:8080 out=/results/three load "${AGENTS:-200}" "${DURATION:-30s}" ||
    echo "::warning::Some checks failed against three nodes; see the three-node report"
  [ -f "$results/three/report.md" ]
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
  echo "usage: run.sh correctness|failover|baseline|three|up|down" >&2
  exit 2
  ;;
esac
