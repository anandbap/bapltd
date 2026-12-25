#!/usr/bin/env bash
# Starts a real SPIRE server and agent, fetches JWT-SVIDs through the Workload API and runs
# TestSPIREInterop against them. Needs Docker Compose and Go.
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash would rewrite the paths inside the containers
cd "$(dirname "$0")"

# BAP's issuer in the Go tests; an SVID must name it as its audience.
audience=http://localhost:8080
workload=spiffe://spire.test/ns/ci/sa/payments-worker
uid=1001 # the registered workload runs as this user inside the agent container

compose() { docker compose "$@"; }
server() { compose exec -T spire-server /opt/spire/bin/spire-server "$@"; }
finish() {
  status=$?
  [ "$status" = 0 ] || compose logs --no-color >&2 || true
  compose down -v --remove-orphans >/dev/null 2>&1 || true
}
trap finish EXIT

# retry <command...>: up to 30 seconds, then run once more so that its error is shown
retry() {
  for _ in $(seq 30); do
    "$@" >/dev/null 2>&1 && return 0
    sleep 1
  done
  "$@"
}

# Test binaries for inside the agent container: SPIRE attests a caller by its process, so the
# Workload API cannot be reached from the runner through a shared socket.
mkdir -p bin
(cd ../../bap-edge && CGO_ENABLED=0 GOOS=linux go test -c -o ../perf/spire/bin/edge.test ./internal/spireapi)
(cd ../../bap-controlplane && CGO_ENABLED=0 GOOS=linux go test -c -o ../perf/spire/bin/controlplane.test ./internal/api)

compose up -d spire-server
retry server healthcheck
token=$(server token generate -spiffeID spiffe://spire.test/agent | awk '/^Token:/ {print $2}' | tr -d '\r')
[ -n "$token" ] || { echo "no join token" >&2; exit 1; }
SPIRE_JOIN_TOKEN=$token compose up -d spire-agent
server entry create -parentID spiffe://spire.test/agent -spiffeID "$workload" -selector "unix:uid:$uid" -jwtSVIDTTL 1800 # outlasts a cold go build

fetch() { # audience; prints the token
  compose exec -T -u "$uid" spire-agent /opt/spire/bin/spire-agent api fetch jwt -audience "$1" -timeout 5s |
    tr -d '\r' | awk '/^token\(/ {getline; gsub(/[[:space:]]/, ""); print}'
}
has_svid() { [ -n "$(fetch "$audience")" ]; }
retry has_svid || { echo "the agent issued no SVID" >&2; fetch "$audience" >&2; exit 1; }

BAP_SPIRE_SVID=$(fetch "$audience")
BAP_SPIRE_SVID_OTHER_AUDIENCE=$(fetch http://somewhere-else.test)
BAP_FEDERATED_SPIFFE_BUNDLES="{\"spire.test\": $(server bundle show -format spiffe)}"
export BAP_SPIRE_SVID BAP_SPIRE_SVID_OTHER_AUDIENCE BAP_FEDERATED_SPIFFE_BUNDLES BAP_REQUIRE_SPIRE=1

# bapedge's own client fetches the identity of two launches, then the control plane, following the
# agent's bundles, takes them.
inside() { compose exec -T -u "$uid" -w /scratch -e TMPDIR=/scratch -e SPIFFE_ENDPOINT_SOCKET=unix:///tmp/spire-agent/public/api.sock "$@"; }
log=$(mktemp)
inside spire-agent /bap/edge.test -test.run '^TestSPIRELive$' -test.v | tr -d '\r' | tee "$log"
grep -q '^--- PASS: TestSPIRELive' "$log"
launches=$(sed -n 's/^SVID=//p' "$log" | tr '\n' ' ')
inside -e BAP_REQUIRE_SPIRE=1 -e "BAP_SPIRE_LAUNCH_SVIDS=$launches" spire-agent \
  /bap/controlplane.test -test.run '^TestSPIRELive$' -test.v | tr -d '\r' | tee "$log"
grep -q '^--- PASS: TestSPIRELive' "$log"

cd ../../bap-controlplane
# TestInstanceSVIDIssue is BAP issuing an identity of its own, with no SPIRE involved.
go test ./internal/api -run '^(TestSPIREInterop|TestInstanceSVIDIssue)$' -v -count=1 2>&1 | tee "$log"
# A run that tested nothing must not pass.
grep -q '^--- PASS: TestSPIREInterop' "$log"
grep -q '^--- PASS: TestInstanceSVIDIssue' "$log"
