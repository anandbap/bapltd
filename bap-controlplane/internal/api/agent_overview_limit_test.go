package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"bap-controlplane/internal/instances"
)

func TestAgentOverviewListsOnlyTheNewestEndedAgents(t *testing.T) {
	s := setupTestServer()
	s.SetAdminSecurity("test-admin", true)
	n := 0
	register := func(ended bool) string {
		n++
		in, err := s.instances.Register(instances.Request{Host: "host", Definition: "worker", JKT: fmt.Sprintf("jkt-%d", n), PublicKey: "key"})
		if err != nil {
			t.Fatal(err)
		}
		if ended {
			if _, _, err := s.instances.EndSubtree(in.ID); err != nil {
				t.Fatal(err)
			}
		}
		return in.ID
	}
	// The pauses keep "oldest" and "newest" apart on a coarse clock.
	running := register(false)
	time.Sleep(20 * time.Millisecond)
	oldest := register(true)
	time.Sleep(20 * time.Millisecond)
	for range maxEndedShown - 1 {
		register(true)
	}
	time.Sleep(20 * time.Millisecond)
	newest := register(true)

	r := httptest.NewRequest(http.MethodGet, "/api/v1/admin/agents/overview", nil)
	r.Header.Set("Authorization", "Bearer test-admin")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	var out struct {
		Agents []struct {
			ID string `json:"instance_id"`
		} `json:"agents"`
		Total int `json:"agents_total"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("overview: %d %s", w.Code, w.Body.String())
	}
	listed := map[string]bool{}
	for _, a := range out.Agents {
		listed[a.ID] = true
	}
	// A running agent is listed however old it is; the oldest ended one is dropped.
	if out.Total != maxEndedShown+2 || len(out.Agents) != maxEndedShown+1 || !listed[running] || !listed[newest] || listed[oldest] {
		t.Fatalf("total %d, listed %d, running %v, newest %v, oldest %v", out.Total, len(out.Agents), listed[running], listed[newest], listed[oldest])
	}
}
