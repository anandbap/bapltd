package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestAuthorityStatsReportTimeByRoute(t *testing.T) {
	s := setupTestServer()
	s.stats.addRoute("/oauth2/token", 2*time.Millisecond)
	s.stats.addRoute("/oauth2/token", 3*time.Millisecond)

	w := httptest.NewRecorder()
	s.handleAuthorityStats(w, httptest.NewRequest(http.MethodGet, authorityStatsPath, nil))
	var out map[string]int64
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["route_n:/oauth2/token"] != 2 || out["route_ns:/oauth2/token"] != int64(5*time.Millisecond) {
		t.Fatalf("stats: %v", out)
	}
}
