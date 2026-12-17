package audit

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

// The control plane can only show who made an approval if the upload carries it. Both upload paths
// build their payload field by field, so a new AuditEntry field is silently dropped unless it is added.
func TestFlushUploadsTheApprovalDetail(t *testing.T) {
	for _, key := range []string{"BAP_TEST_MODE", "LTD_TEST", "BAP_ENV", "BAP_RETAIN_LOCAL"} {
		t.Setenv(key, "")
	}
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	detail := `session-pattern rule=session-ab12 scope="go test in bap-edge" approved_by=anand`
	e := AuditEntry{EventID: "detail-1", SessionID: "detail-session", FullCommand: "go test", Decision: "allow",
		Approval: "session", ApprovalDetail: detail, Timestamp: time.Now().UTC()}
	if err := Log(&e, path); err != nil {
		t.Fatal(err)
	}
	got := make(chan AuditEntry, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch []AuditEntry
		if err := json.NewDecoder(r.Body).Decode(&batch); err != nil || len(batch) != 1 {
			t.Errorf("unexpected upload: %v %d", err, len(batch))
			w.WriteHeader(400)
			return
		}
		got <- batch[0]
		_, _ = w.Write([]byte(`{"durable":true,"chain_valid":true,"status":"acknowledged"}`))
	}))
	defer server.Close()
	if _, err := FlushOfflineAudit(server.URL, path); err != nil {
		t.Fatal(err)
	}
	select {
	case sent := <-got:
		if sent.ApprovalDetail != detail || sent.Approval != "session" {
			t.Errorf("approval did not reach the control plane: approval=%q detail=%q", sent.Approval, sent.ApprovalDetail)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nothing was uploaded")
	}
}
