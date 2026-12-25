# Cluster test

Can several control-plane nodes behave as one? This builds the nodes from the checkout and asks.
Design: [2026-12-24-controlplane-ha-design.md](../../docs/superpowers/specs/2026-12-24-controlplane-ha-design.md).

## On a GitHub runner

Actions, "Cluster Test". Pull requests that change this folder or the control plane run only the
correctness checks; failover and the load report need a manual run. The run page shows the
test results and the load report; both are in the `cluster-test-results` artifact with the service logs.
A runner accepts no incoming connections, so there is no live dashboard there.

## With the dashboard (Codespace, or any machine with Docker)

```bash
bash perf/cluster/run.sh up
```

Open forwarded port 18081 (node 1) or 18082 (node 2) at `/dashboard/` and sign in with the printed
admin token. Keep the ports private. If the browser link does not load, forward the ports to your own
machine with `gh codespace ports forward 18081:18081 18082:18082` and open
`http://localhost:18081/dashboard/`. The nodes share a database, so node 2 shows what
node 1 did. A Codespace left running uses up its hours: `run.sh down`, then stop it.

## Reading the results

The baseline caps the node at an eighth of the machine's cores. Whether the load generator or the
gateway saturates before the node is not measured yet, so check that before comparing node counts.

The nodes share one PostgreSQL database and take turns under one lock, so more nodes do not add write
throughput; the run reports one node and three so that the cost is visible. `run.sh failover` kills a
node and restarts the database. A lost network, as opposed to a killed process, is not tested.
Approver sign-ins in progress, the discovery inventory and watch-mode observations are still per node.
