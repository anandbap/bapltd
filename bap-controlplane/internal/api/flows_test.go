package api

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/policy"
)

// Two servers on one data folder stand for two nodes: the same database and the same secret.
func twoNodes(t *testing.T) (*Server, *Server) {
	t.Helper()
	dir := t.TempDir()
	return durableFixture(t, dir), durableFixture(t, dir)
}

func TestAStreamTicketWorksOnce(t *testing.T) {
	a, b := twoNodes(t)
	ticket, err := a.issueStreamTicket()
	if err != nil {
		t.Fatal(err)
	}
	if !b.consumeStreamTicket(ticket) {
		t.Fatal("the other node refused a new ticket")
	}
	if a.consumeStreamTicket(ticket) || b.consumeStreamTicket(ticket) {
		t.Fatal("a used ticket was accepted again")
	}
	if a.consumeStreamTicket(ticket + "x") {
		t.Fatal("an altered ticket was accepted")
	}
}

func TestSignInStateAndCookieHoldOnAnotherNode(t *testing.T) {
	a, b := twoNodes(t)
	key := a.minter.DeriveKey("bap/approver-signin/v1")
	state := newSignedState(key)
	if !signedStateValid(b.minter.DeriveKey("bap/approver-signin/v1"), state, 600e9) || a.approverSignIn(state) != b.approverSignIn(state) {
		t.Fatal("the other node cannot finish this sign-in")
	}
	if signedStateValid(key, state+"x", 600e9) {
		t.Fatal("an altered state was accepted")
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: approverCookieName, Value: a.signApproverCookie(approverSession{Email: "a@example.test"})})
	if _, err := b.parseApproverCookie(r); err != nil {
		t.Fatalf("the other node refused the approver: %v", err)
	}
}

func TestObservationsFromTwoNodesAddUp(t *testing.T) {
	a, b := twoNodes(t)
	rule := policy.GrantRule{AgentType: "reviewer", Action: "repo:read", Resource: "/repo/*"}
	for range 3 {
		a.agentActivity.observe(rule)
	}
	for range 2 {
		b.agentActivity.observe(rule)
	}
	_, suggested := a.agentActivity.snapshot(nil)
	if len(suggested) != 1 || suggested[0].Seen != 5 {
		t.Fatalf("got %+v, want one rule seen 5 times", suggested)
	}
}

// A use limit, a revocation and a spent challenge hold on the node that reads them next.
func TestSaaSBindingsAndStepUpChallengesAreSaved(t *testing.T) {
	dir := t.TempDir()
	a := durableFixture(t, dir)
	once, err := a.saasTokenMgr.BindToken("github", "", "s1", "app", "", []string{"*"}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	once.MaxUses = 1
	gone, _ := a.saasTokenMgr.BindToken("github", "", "s1", "app", "", []string{"*"}, time.Minute)
	if ok, _, err := a.saasTokenMgr.VerifyUsage(once.TokenID, "s1", ""); !ok {
		t.Fatal(err)
	}
	if err := a.saasTokenMgr.RevokeToken(gone.TokenID, "test"); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(nil)
	ch := a.endpointMgr.RequestStepUp("app", "deploy", 0.5, hex.EncodeToString(pub))
	sig := hex.EncodeToString(ed25519.Sign(priv, []byte(ch.ChallengeID+":"+ch.Nonce+":WINDOWS_HELLO")))
	if err := a.commitAuthority(); err != nil {
		t.Fatal(err)
	}

	b := durableFixture(t, dir)
	if ok, status, _ := b.saasTokenMgr.VerifyUsage(once.TokenID, "s1", ""); ok || status != "GrantAlreadyBurned" {
		t.Fatalf("a single-use binding after a reload: %v %s", ok, status)
	}
	if ok, status, _ := b.saasTokenMgr.VerifyUsage(gone.TokenID, "s1", ""); ok || status != "TokenRevoked" {
		t.Fatalf("a revoked binding after a reload: %v %s", ok, status)
	}
	if _, err := b.endpointMgr.VerifyStepUp(ch.ChallengeID, "WINDOWS_HELLO", sig); err != nil {
		t.Fatalf("a challenge from before the reload: %v", err)
	}
	if err := b.commitAuthority(); err != nil {
		t.Fatal(err)
	}
	if _, err := durableFixture(t, dir).endpointMgr.VerifyStepUp(ch.ChallengeID, "WINDOWS_HELLO", sig); err == nil {
		t.Fatal("a used challenge was accepted again")
	}
}

// The requests perf/cluster sends, so that a wrong field name shows here and not only in CI.
func TestTheClusterTestRequestsAreAccepted(t *testing.T) {
	s := durableFixture(t, t.TempDir())
	admin := func(method, path, body string) (int, map[string]any) {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-BAP-Admin-Token", "admin-secret-test")
		r.RemoteAddr = "127.0.0.1:40000"
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		out := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if w.Code >= 300 {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body)
		}
		return w.Code, out
	}
	admin("POST", "/api/v1/sessions/start", `{"session_id":"sess-cluster","app_id":"antigravity"}`)
	_, exchanged := admin("POST", "/api/v1/sts/token", `{"grant_type":"urn:ietf:params:oauth:grant-type:token-exchange","subject_token":"sess-cluster","audience":"github","scope":"repo:read","max_uses":1}`)
	token, _ := exchanged["access_token"].(string)
	if token == "" {
		t.Fatalf("no access token: %v", exchanged)
	}
	admin("POST", "/api/v1/saas/tokens/verify", `{"token_id":"`+token+`","caller_session_id":"sess-cluster"}`)
	admin("POST", "/api/v1/activity/ingest", `{"session_id":"s-activity","agent_id":"a","action":"repo:read"}`)
	_, live := admin("GET", "/api/v1/activity/live?limit=200", "")
	if raw, _ := json.Marshal(live); !strings.Contains(string(raw), "s-activity") {
		t.Fatalf("not listed: %s", raw)
	}
}
