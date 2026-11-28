package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"bap-controlplane/internal/endpoint"
	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/types"
)

func TestDelegationStaysOnTheParentsWorkstation(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	mineToken, _ := enroll(t, s, "claude-code", "workstation-a", "asset-a")
	theirsToken, _ := enroll(t, s, "other-app", "workstation-b", "asset-b")
	agentOf := func(token string) *types.RegisteredAgent {
		claims, err := s.minter.Verify(token)
		if err != nil {
			t.Fatal(err)
		}
		agent, err := s.registry.Get(claims.AgentID)
		if err != nil {
			t.Fatal(err)
		}
		return agent
	}
	parent, other := agentOf(mineToken), agentOf(theirsToken)
	granting := *parent
	granting.PermittedScopes = []string{"fs:read", "exec"}
	grant, _, _, err := s.minter.MintWithDetails(&granting, "good-hash", []string{"fs:read"}, "sess-parent", "exec", "/workspace/*", nil, "v1")
	if err != nil {
		t.Fatal(err)
	}
	for id, instance := range map[string]string{"sess-mine": "workstation-a", "sess-closed": "workstation-a", "sess-theirs": "workstation-b"} {
		if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: id, AppID: "claude-code", InstanceID: instance, AgentName: "original"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.sessionStore.End("sess-closed", "done"); err != nil {
		t.Fatal(err)
	}
	delegate := func(child, sessionID string) int {
		return call(s, http.MethodPost, "/api/v1/grants/delegate", types.DelegateGrantRequest{ParentToken: grant,
			ChildAgentID: child, SessionID: sessionID, RequestedScopes: []string{"fs:read"}}, nil).Code
	}

	for name, child := range map[string]string{"agent ID": other.AgentID, "instance ID": "workstation-b", "SPIFFE ID": other.SPIFFEID} {
		if code := delegate(child, "sess-borrowed"); code != 403 {
			t.Errorf("another workstation's agent by %s: %d", name, code)
		}
	}
	for _, id := range []string{"sess-theirs", "sess-closed"} {
		if code := delegate("subagent-a", id); code != 403 {
			t.Errorf("delegated into %s: %d", id, code)
		}
	}
	for _, id := range []string{"sess-mine", "sess-new"} {
		if code := delegate("subagent-a", id); code != 200 {
			t.Errorf("delegation into %s: %d", id, code)
		}
	}
	for id, want := range map[string]struct{ instance, name, status string }{
		"sess-theirs": {"workstation-b", "original", "active"},
		"sess-mine":   {"workstation-a", "original", "active"},
		"sess-closed": {"workstation-a", "original", "closed"},
		"sess-new":    {"workstation-a", "subagent-a", "active"},
	} {
		sess, err := s.sessionStore.GetSummary(id)
		if err != nil {
			t.Fatal(err)
		}
		if sess.InstanceID != want.instance || sess.AgentName != want.name || sess.Status != want.status {
			t.Errorf("%s: %s %s %s, want %+v", id, sess.InstanceID, sess.AgentName, sess.Status, want)
		}
	}

	if _, err := s.registry.QuarantineTarget(parent.AgentID, "test"); err != nil {
		t.Fatal(err)
	}
	if code := delegate("subagent-b", "sess-after"); code != 403 {
		t.Errorf("a quarantined agent delegated: %d", code)
	}
}

func TestGrantRecordsAreOnlyWrittenByTheirWorkstation(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	token, _ := enroll(t, s, "claude-code", "workstation-a", "asset-a")
	mine := map[string]string{"Authorization": "Bearer " + token}
	startSessions(t, s, map[string]string{"sess-mine": "workstation-a", "sess-theirs": "workstation-b"})
	record := func(id, sessionID string) *types.TaskGrant {
		now := time.Now().UTC()
		return &types.TaskGrant{GrantID: id, SessionID: sessionID, HumanOwner: "claimed@example.test",
			MaxUses: 1, RemainingUses: 1, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	}
	const path = "/api/v1/zsp/grants/sync"
	if w := settingsCall(s, http.MethodPost, path, []*types.TaskGrant{record("grant-theirs", "sess-theirs")}, true); w.Code != 200 {
		t.Fatalf("administrator: %d %s", w.Code, w.Body.String())
	}
	if w := call(s, http.MethodPost, path, []*types.TaskGrant{record("grant-anon", "sess-mine")}, nil); w.Code != 401 {
		t.Errorf("without a credential: %d", w.Code)
	}

	w := call(s, http.MethodPost, path, []*types.TaskGrant{
		record("grant-mine", "sess-mine"),
		record("grant-planted", "sess-theirs"),
		record("grant-nowhere", "sess-unknown"),
		record("grant-theirs", "sess-mine"), // moves another workstation's record
	}, mine)
	var got struct{ Count, Rejected int }
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != 200 || got.Count != 1 || got.Rejected != 3 {
		t.Fatalf("workstation sync: %d %s", w.Code, w.Body.String())
	}
	// A one-time-code enrollment has no signed-in user, so the agent's registered owner is recorded.
	if saved, err := s.sessionStore.GetZSPGrant("grant-mine"); err != nil || saved.HumanOwner != "claude-code@company.internal" {
		t.Errorf("own record: %+v %v", saved, err)
	}
	if saved, err := s.sessionStore.GetZSPGrant("grant-theirs"); err != nil || saved.SessionID != "sess-theirs" {
		t.Errorf("another workstation's record changed: %+v %v", saved, err)
	}
	for _, id := range []string{"grant-anon", "grant-planted", "grant-nowhere"} {
		if _, err := s.sessionStore.GetZSPGrant(id); err == nil {
			t.Errorf("%s was saved", id)
		}
	}
}

func TestProposalsAreDecidedByTheAdministrator(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	token, _ := enroll(t, s, "claude-code", "workstation-a", "asset-a")
	mine := map[string]string{"Authorization": "Bearer " + token}
	startSessions(t, s, map[string]string{"sess-theirs": "workstation-b"})
	const path = "/api/v1/governance/proposals"
	submit := types.SubmitProposalRequest{AgentID: "claimed-agent", HumanID: "claimed@example.test", Action: "deploy", Resource: "service"}

	if w := call(s, http.MethodPost, path, submit, nil); w.Code != 401 {
		t.Errorf("submit without a credential: %d", w.Code)
	}
	elsewhere := submit
	elsewhere.SessionID = "sess-theirs"
	if w := call(s, http.MethodPost, path, elsewhere, mine); w.Code != 403 {
		t.Errorf("submit into another workstation's session: %d %s", w.Code, w.Body.String())
	}
	w := call(s, http.MethodPost, path, submit, mine)
	var made types.ActionProposal
	if err := json.Unmarshal(w.Body.Bytes(), &made); err != nil || w.Code != 201 {
		t.Fatalf("submit: %d %s", w.Code, w.Body.String())
	}
	claims, err := s.minter.Verify(token)
	if err != nil {
		t.Fatal(err)
	}
	if made.AgentID != claims.AgentID || made.HumanID != "claude-code@company.internal" {
		t.Errorf("the workstation chose who proposed: %s %s", made.AgentID, made.HumanID)
	}
	own := types.ApproveProposalRequest{ApproverID: made.HumanID, Reason: "test"}
	if w := settingsCall(s, http.MethodPost, path+"/"+made.ProposalID+"/approve", own, true); w.Code != 403 {
		t.Errorf("approval under the proposer's own name: %d", w.Code)
	}

	one := path + "/" + made.ProposalID
	approve := types.ApproveProposalRequest{ApproverID: "someone-else", Reason: "test"}
	for _, action := range []string{"approve", "transition", "remediate"} {
		if w := call(s, http.MethodPost, one+"/"+action, approve, nil); w.Code != 401 {
			t.Errorf("%s without a credential: %d", action, w.Code)
		}
		if w := call(s, http.MethodPost, one+"/"+action, approve, mine); w.Code != 403 {
			t.Errorf("%s by a workstation: %d", action, w.Code)
		}
	}
	for _, read := range []string{path, one, "/api/v1/governance/timeline/" + made.ProposalID} {
		if w := call(s, http.MethodGet, read, nil, nil); w.Code != 401 {
			t.Errorf("read %s without a credential: %d", read, w.Code)
		}
		if w := settingsCall(s, http.MethodGet, read, nil, true); w.Code != 200 {
			t.Errorf("administrator read %s: %d", read, w.Code)
		}
	}
	if p, err := s.govStore.GetProposal(made.ProposalID); err != nil || p.State != types.StateProposed {
		t.Fatalf("a refused caller changed the proposal: %+v %v", p, err)
	}
	if w := settingsCall(s, http.MethodPost, one+"/approve", approve, true); w.Code != 200 {
		t.Errorf("administrator approval: %d %s", w.Code, w.Body.String())
	}
}

func TestEndpointReportsAndStepUpNeedACredential(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	token, _ := enroll(t, s, "claude-code", "workstation-a", "asset-a")
	mine := map[string]string{"Authorization": "Bearer " + token}
	report := endpoint.EndpointReport{AgentID: "claimed-agent", Hostname: "workstation-a"}
	const compliance = "/api/v1/endpoint/compliance"

	if w := call(s, http.MethodPost, compliance, report, nil); w.Code != 401 {
		t.Errorf("report without a credential: %d", w.Code)
	}
	w := call(s, http.MethodPost, compliance, report, mine)
	var evaluated endpoint.EndpointReport
	if err := json.Unmarshal(w.Body.Bytes(), &evaluated); err != nil || w.Code != 200 {
		t.Fatalf("report: %d %s", w.Code, w.Body.String())
	}
	claims, err := s.minter.Verify(token)
	if err != nil {
		t.Fatal(err)
	}
	if evaluated.AgentID != claims.AgentID {
		t.Errorf("a workstation reported for %s", evaluated.AgentID)
	}

	const challenge = "/api/v1/endpoint/stepup/challenge"
	body := map[string]any{"agent_id": "agent", "operation": "transfer"}
	for _, path := range []string{challenge, "/api/v1/endpoint/stepup/verify"} {
		if w := call(s, http.MethodPost, path, body, nil); w.Code != 401 {
			t.Errorf("%s without a credential: %d", path, w.Code)
		}
		if w := call(s, http.MethodPost, path, body, mine); w.Code != 403 {
			t.Errorf("%s by a workstation: %d", path, w.Code)
		}
	}
	if w := settingsCall(s, http.MethodPost, challenge, body, true); w.Code != 200 {
		t.Errorf("administrator challenge: %d %s", w.Code, w.Body.String())
	}
}
