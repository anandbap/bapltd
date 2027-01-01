package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/access"
	"bap-controlplane/internal/passkey"
	"bap-controlplane/internal/policy"
	"bap-controlplane/internal/writeapproval"
)

type inboxReply struct {
	Items   []inboxItem `json:"items"`
	Warning string      `json:"warning"`
	Teams   string      `json:"teams"`
}

// fillInbox makes one waiting thing of each of the five kinds, oldest first.
func fillInbox(t *testing.T, s *Server) {
	t.Helper()
	step := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(1100 * time.Millisecond) // a passkey request's time has whole seconds
	}
	_, err := s.writeApprovals.Open(writeapproval.Operation{Subject: "u", InstanceID: "i", SessionID: "s", Action: "refund",
		Resource: "orders/1", Digest: "sha256:" + strings.Repeat("a", 64), Detail: "amount=50"})
	step(err)
	_, err = s.access.Open(access.Request{InstanceID: "i", Action: "GET", Resource: "/orders/1", Purpose: "look"})
	step(err)
	_, err = s.escalationMgr.RequestEscalation("task", "session", "agent", "workspace/data", "fs:write", "Update report")
	step(err)
	_, err = s.policyStore.RequestAgentApproval(policy.RoleCaller{Name: "claude", Fingerprint: "v1", Host: "wkstn-1"}, "claude")
	step(err)
	now := time.Now().UTC()
	step(s.passkeys.Pending(passkey.Request{Version: 1, RequestID: "req-1", Workstation: "wkstn-1", User: "dev@example.test",
		Command: "git push", CreatedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}, make([]byte, 32)))
}

func TestInboxShowsAllFiveKindsOldestFirst(t *testing.T) {
	s, _, _ := rolesServer(t)
	fillInbox(t, s)
	code, body := as(s, cookieFor(s, roleViewer), http.MethodGet, "/api/v1/inbox", nil)
	var got inboxReply
	if code != http.StatusOK || json.Unmarshal([]byte(body), &got) != nil {
		t.Fatalf("%d %s", code, body)
	}
	var kinds []string
	for _, item := range got.Items {
		kinds = append(kinds, item.Kind)
		if item.CanDecide {
			t.Errorf("a viewer may decide %s", item.Kind)
		}
	}
	if strings.Join(kinds, ",") != "call,access,escalation,agent_program,workstation" {
		t.Fatalf("%v", kinds)
	}
	if last := got.Items[4]; last.Detail != "Waiting for this person's passkey." || last.Who != "dev@example.test" {
		t.Errorf("%+v", last)
	}
	if got.Teams != "Not set" {
		t.Errorf("teams: %q", got.Teams)
	}
	if w := call(s, http.MethodGet, "/api/v1/inbox", nil, nil); w.Code != http.StatusUnauthorized {
		t.Errorf("anonymous: %d", w.Code)
	}
}

func TestInboxKeepsTheRestWhenOneSourceBreaks(t *testing.T) {
	items, err := collectInbox([]inboxSource{
		func(bool) ([]inboxItem, error) { return nil, errors.New("broken") },
		func(bool) ([]inboxItem, error) { return []inboxItem{{Kind: "call", ID: "1"}}, nil },
	}, true)
	if err == nil || len(items) != 1 {
		t.Fatalf("%v %v", items, err)
	}
}
