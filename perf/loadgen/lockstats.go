package main

// Where the control-plane nodes spent their time under the authority lock during each load stage.

import (
	"cmp"
	"fmt"
	"slices"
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
	return b.String() + routeTable(stages)
}

// routeTable splits the handlers' time by route, and says how much of it was spent on the database.
func routeTable(stages []stage) string {
	var b strings.Builder
	for _, s := range stages {
		l := s.Lock
		if l == nil || l["handlers_ns"] == 0 || l["requests"] == 0 {
			continue
		}
		if b.Len() == 0 {
			b.WriteString("\n## Inside the lock\n\nShare is of the time spent in handlers.\n\n" +
				"| Stage | Part | Calls | Time each | Share |\n|:---|:---|---:|---:|---:|\n")
		}
		share := func(ns int64) float64 { return 100 * float64(ns) / float64(l["handlers_ns"]) }
		n := float64(l["requests"])
		fmt.Fprintf(&b, "| %s | database | %.1f statements a request | %.2f ms a request | %.0f%% |\n",
			s.Label, float64(l["db_statements"])/n, float64(l["db_ns"])/n/1e6, share(l["db_ns"]))
		var routes []string
		for name, calls := range l {
			if route, ok := strings.CutPrefix(name, "route_n:"); ok && calls > 0 {
				routes = append(routes, route)
			}
		}
		slices.SortFunc(routes, func(x, y string) int { return cmp.Compare(l["route_ns:"+y], l["route_ns:"+x]) })
		for _, route := range routes {
			calls, ns := l["route_n:"+route], l["route_ns:"+route]
			fmt.Fprintf(&b, "| %s | %s | %d | %.2f ms | %.0f%% |\n", s.Label, route, calls, float64(ns)/float64(calls)/1e6, share(ns))
		}
	}
	return b.String()
}
