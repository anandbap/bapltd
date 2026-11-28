package session

import (
	"encoding/json"
	"strings"
	"testing"

	"bap-controlplane/pkg/types"
)

// A client cannot declare itself contained: no request field carries the value.
func TestContainmentIsNotTakenFromTheClient(t *testing.T) {
	var req SessionStartRequest
	body := `{"session_id":"sess-containment","app_id":"claude-code","containment":"session"}`
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatal(err)
	}
	store := NewStore()
	started, err := store.Start(req)
	if err != nil {
		t.Fatal(err)
	}
	read, err := store.Get("sess-containment")
	if err != nil {
		t.Fatal(err)
	}
	for name, sess := range map[string]*Session{"started": started, "read": read, "listed": store.List(1)[0]} {
		raw, err := json.Marshal(sess)
		if err != nil || !strings.Contains(string(raw), `"containment":"none"`) {
			t.Errorf("%s: %s %v", name, raw, err)
		}
	}
	if read.Containment != types.ContainmentNone {
		t.Errorf("read: %q", read.Containment)
	}
}
