package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRevokingAnAgentRecordsItsGrants(t *testing.T) {
	g := newGrantRun(t)
	if code, body := g.exchange(t, "HTTP:GET", "/orders/7"); code != http.StatusOK {
		t.Fatalf("exchange: %d %s", code, body)
	}
	id := "g-" + grantRecords(g.s)[0].GrantID
	w := httptest.NewRecorder()
	serveAsAdmin(g.s, w, httptest.NewRequest(http.MethodPost, "/api/v1/instances/revoke", strings.NewReader(`{"instance_id":"`+g.inst.ID+`"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
	var d CallDetail
	if code := readAs(t, g.s, "/api/v1/calls/"+id, &d); code != http.StatusOK || d.Call.RevokedBy != "admin token" {
		t.Fatalf("%d revoked by %q", code, d.Call.RevokedBy)
	}
}
