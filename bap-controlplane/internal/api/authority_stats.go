package api

import (
	"net/http"
	"sync/atomic"
)

// authorityStats says where the time goes while a node holds the authority lock. Times are in
// nanoseconds, totals since the node started.
type authorityStats struct {
	batches, requests, reloads, fullReloads, checkpointWrites, checkpointBytes atomic.Int64
	lockWait, syncTime, handlers, commit                                       atomic.Int64
}

func (s *Server) handleAuthorityStats(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	st := &s.stats
	writeJSON(w, http.StatusOK, map[string]int64{
		"batches": st.batches.Load(), "requests": st.requests.Load(),
		"reloads": st.reloads.Load(), "full_reloads": st.fullReloads.Load(),
		"checkpoint_writes": st.checkpointWrites.Load(), "checkpoint_bytes": st.checkpointBytes.Load(),
		"lock_wait_ns": st.lockWait.Load(), "sync_ns": st.syncTime.Load(),
		"handlers_ns": st.handlers.Load(), "commit_ns": st.commit.Load(),
	})
}
