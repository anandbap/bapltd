package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-controlplane/pkg/jose"
)

func mcpRulesAsk(t *testing.T, s *Server, token, tool string, call mcpCall) map[string]any {
	t.Helper()
	w := httptest.NewRecorder()
	s.introspectMCP(w, token, tool, call)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func mcpToken(t *testing.T, rules string, jkt string) (*Server, string) {
	t.Helper()
	s, g := revocationGrant(t)
	setCallRules(t, rules)
	g.JKT = jkt
	return s, mcpTokenPrefix + s.seal("token", g)
}

const readRule = `{"rules":[{"action":"mcp:read_file","resource":"` + mcpTestResource + `",`

func TestMCPArgumentOverLimitRefused(t *testing.T) {
	s, token := mcpToken(t, readRule+`"fields":{"limit":{"type":"number","max":10}}}]}`, "")
	if got := mcpRulesAsk(t, s, token, "read_file", mcpCall{Fields: `{"limit":11}`}); got["bap_allowed"] != false {
		t.Fatalf("over the limit: %v", got)
	}
	if got := mcpRulesAsk(t, s, token, "read_file", mcpCall{Fields: `{"limit":10}`}); got["bap_allowed"] != true {
		t.Fatalf("at the limit: %v", got)
	}
}

func TestMCPRiskyToolWaitsForPerson(t *testing.T) {
	s, token := mcpToken(t, readRule+`"approve_each_time":true}]}`, "")
	call := mcpCall{ID: "call-1", Digest: refundDigest}
	if got := mcpRulesAsk(t, s, token, "read_file", call); got["bap_allowed"] != false {
		t.Fatalf("unapproved: %v", got)
	}
	approveOnly(t, s, 0)
	if got := mcpRulesAsk(t, s, token, "read_file", call); got["bap_allowed"] != true {
		t.Fatalf("approved: %v", got)
	}
	if got := mcpRulesAsk(t, s, token, "read_file", call); got["bap_allowed"] != false {
		t.Fatalf("second use: %v", got)
	}
}

func TestBearerMCPTokenCannotCallRiskyTool(t *testing.T) {
	s, token := mcpToken(t, readRule+`"key_bound_only":true}]}`, "")
	if got := mcpRulesAsk(t, s, token, "read_file", mcpCall{}); got["bap_allowed"] != false {
		t.Fatalf("a bearer token: %v", got)
	}
}

func TestCopiedKeyBoundMCPTokenRefused(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	proofFor := func(token string) string {
		proof, err := jose.NewDPoP(key, http.MethodPost, mcpTestResource, token, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return proof
	}
	// The thumbprint is read from a proof, as the token endpoint does.
	res, err := jose.VerifyDPoP(proofFor("x"), http.MethodPost, mcpTestResource, "x", "", time.Now(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	s, token := mcpToken(t, `{"rules":[]}`, res.JKT)

	if got := mcpRulesAsk(t, s, token, "", mcpCall{Method: http.MethodPost}); got["active"] != false {
		t.Fatalf("the token alone: %v", got)
	}
	proof := proofFor(token)
	call := mcpCall{Method: http.MethodPost, DPoP: proof}
	if got := mcpRulesAsk(t, s, token, "", call); got["active"] != true {
		t.Fatalf("with its key: %v", got)
	}
	if got := mcpRulesAsk(t, s, token, "", call); got["active"] != false {
		t.Fatalf("a replayed proof: %v", got)
	}
}

func TestMCPCallIDInBothLogs(t *testing.T) {
	s, token := mcpToken(t, `{"rules":[]}`, "")
	mcpRulesAsk(t, s, token, "read_file", mcpCall{ID: "call-abc"})
	for _, ev := range s.auditStore.List(0) {
		if strings.Contains(ev.FullCommand, "call_id=call-abc") {
			return
		}
	}
	t.Fatal("the control plane's log does not name the call")
}
