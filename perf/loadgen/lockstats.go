package main

// Where the control-plane nodes spent their time under the authority lock during each load stage.

import (
	"fmt"
	"strings"
)

// lockStats reads and sums the nodes' counters. It returns nil when no node publishes them: an older
// version, or a single node on its own database.
func lockStats(nodes []string) map[string]int64 {
	var sum map[string]int64
	for _, node := range nodes {
		var one map[string]int64
		if err := admin(node+"/api/v1/admin/authority/stats", nil, &one, 200); err != nil {
			continue
		}
		if sum == nil {
			sum = map[string]int64{}
		}
		for name, v := range one {
			sum[name] += v
		}
	}
	return sum
}

// lockDelta is what a stage added. The checkpoint size is a level, not a count: the latest is kept.
func lockDelta(before, after map[string]int64, nodes int) map[string]int64 {
	if after == nil {
		return nil
	}
	out := map[string]int64{}
	for name, v := range after {
		out[name] = v - before[name]
	}
	out["checkpoint_bytes"] = after["checkpoint_bytes"] / int64(max(nodes, 1))
	return out
}

func lockTable(stages []stage) string {
	var b strings.Builder
	for _, s := range stages {
		l := s.Lock
		if l == nil || l["batches"] == 0 {
			continue
		}
		if b.Len() == 0 {
			b.WriteString("\n## Authority lock\n\nAverages for each batch of requests served while holding the lock.\n\n" +
				"| Stage | Batches | Requests each | Lock wait | Catch up | Handlers | Commit | Catch-ups | Full reloads | Checkpoint writes | Checkpoint size |\n" +
				"|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
		}
		n := float64(l["batches"])
		ms := func(name string) float64 { return float64(l[name]) / n / 1e6 }
		fmt.Fprintf(&b, "| %s | %d | %.1f | %.2f ms | %.2f ms | %.2f ms | %.2f ms | %d | %d | %d | %.0f KB |\n",
			s.Label, l["batches"], float64(l["requests"])/n, ms("lock_wait_ns"), ms("sync_ns"), ms("handlers_ns"), ms("commit_ns"),
			l["reloads"], l["full_reloads"], l["checkpoint_writes"], float64(l["checkpoint_bytes"])/1024)
	}
	return b.String()
}
