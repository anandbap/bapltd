# Cluster test

Can several control-plane nodes behave as one? This builds the nodes from the checkout and asks.
Design: [2026-12-24-controlplane-ha-design.md](../../docs/superpowers/specs/2026-12-24-controlplane-ha-design.md).

## On a GitHub runner

Actions, "Cluster Test". It also runs on pull requests that change this folder. The run page shows the
test results and the load report; both are in the `cluster-test-results` artifact with the service logs.
A runner accepts no incoming connections, so there is no live dashboard there.

## With the dashboard (Codespace, or any machine with Docker)

```bash
bash perf/cluster/run.sh up
```

Open forwarded port 18081 (node 1) or 18082 (node 2) at `/dashboard/` and sign in with the printed
admin token. Keep the ports private. If the browser link does not load, forward the ports to your own
machine with `gh codespace ports forward 18081:18081 18082:18082` and open
`http://localhost:18081/dashboard/`. Until the nodes share a database (phase 3), node 2 shows none of
what node 1 did. A Codespace left running uses up its hours: `run.sh down`, then stop it.

## Reading the results

The baseline caps the node at an eighth of the machine's cores. Whether the load generator or the
gateway saturates before the node is not measured yet, so check that before comparing node counts.

`KNOWN GAP until phase N` is something a cluster must do that this control plane cannot do yet. The
run fails if such a test starts passing (remove its `knownGap` marker) or fails for another reason.
