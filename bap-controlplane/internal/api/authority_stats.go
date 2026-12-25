package api

import (
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// authorityStats says where the time goes while a node holds the authority lock. Times are in
// nanoseconds, totals since the node started.
type authorityStats struct {
	batches, requests, reloads, fullReloads, checkpointWrites, checkpointBytes atomic.Int64
	lockWait, syncTime, handlers, commit                                       atomic.Int64
	// The database statements the handlers ran, and how long they waited for them.
	statements, database atomic.Int64

	routesMu sync.Mutex
	routes   map[string]int64 // "route_n:<pattern>" and "route_ns:<pattern>"
}

// addRoute records one request. pattern is a registered route, never the request path, so that
// callers cannot grow the map.
func (st *authorityStats) addRoute(pattern string, took time.Duration) {
	st.routesMu.Lock()
	defer st.routesMu.Unlock()
	if st.routes == nil {
		st.routes = map[string]int64{}
	}
	st.routes["route_n:"+pattern]++
	st.routes["route_ns:"+pattern] += int64(took)
}

func (s *Server) handleAuthorityStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	st := &s.stats
	out := map[string]int64{
		"batches": st.batches.Load(), "requests": st.requests.Load(),
		"reloads": st.reloads.Load(), "full_reloads": st.fullReloads.Load(),
		"checkpoint_writes": st.checkpointWrites.Load(), "checkpoint_bytes": st.checkpointBytes.Load(),
		"lock_wait_ns": st.lockWait.Load(), "sync_ns": st.syncTime.Load(),
		"handlers_ns": st.handlers.Load(), "commit_ns": st.commit.Load(),
		"db_statements": st.statements.Load(), "db_ns": st.database.Load(),
	}
	st.routesMu.Lock()
	for name, v := range st.routes {
		out[name] = v
	}
	st.routesMu.Unlock()
	writeJSON(w, http.StatusOK, out)
}
