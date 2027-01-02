package api

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/policy"
	"bap-controlplane/pkg/jose"
)

const decideURL = "https://gateway.test/orders/7"

// identityFor returns an identity token for the fixture's instance.
func identityFor(t *testing.T, s *Server, cred string, hostKey, key ed25519.PrivateKey, id string) string {
	t.Helper()
	w := instanceCall(t, s, identityPath, cred, hostKey, key, identityBody(id))
	var out struct {
		Token string `json:"token"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	return out.Token
}

func decideForm(t *testing.T, token string, key ed25519.PrivateKey, action, resource string) url.Values {
	t.Helper()
	proof, err := jose.NewDPoP(key, http.MethodGet, decideURL, token, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return url.Values{"token": {token}, "dpop": {proof}, "htm": {http.MethodGet}, "htu": {decideURL}, "action": {action}, "resource": {resource}}
}

func decide(s *Server, form url.Values, credential string) (int, map[string]any) {
	r := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/decide", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Authorization", "Bearer "+credential)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func allowOrders(t *testing.T, s *Server) {
	t.Helper()
	w := setGrantRules(t, s, "oauth-admin", policy.GrantRules{Enforce: true, Rules: []policy.GrantRule{{AgentType: "test", Action: "HTTP:GET", Resource: "/orders/7"}}})
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestAPulledDecisionFollowsTheGrantRules(t *testing.T) {
	s, _, cred, hostKey, inst, key := instanceFixture(t)
	allowOrders(t, s)
	token := identityFor(t, s, cred, hostKey, key, inst.ID)

	form := decideForm(t, token, key, "HTTP:GET", "/orders/7")
	code, out := decide(s, form, "oauth-admin")
	if code != http.StatusOK || out["active"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if cnf, _ := out["cnf"].(map[string]any); cnf["jkt"] != inst.JKT {
		t.Fatalf("the decision is not for this key: %v", out)
	}
	// The same proof twice.
	if _, again := decide(s, form, "oauth-admin"); again["active"] != false {
		t.Fatalf("a proof was accepted twice: %v", again)
	}
	_, other := decide(s, decideForm(t, token, key, "HTTP:POST", "/orders/7"), "oauth-admin")
	if other["active"] != false || other["bap_reason"] == "" {
		t.Fatalf("%v", other)
	}
	_, stolen := testPresenterKey(t)
	if _, out := decide(s, decideForm(t, token, stolen, "HTTP:GET", "/orders/7"), "oauth-admin"); out["active"] != false {
		t.Fatalf("a copied token worked without the key: %v", out)
	}
}

func TestARevokedOrFrozenAgentGetsNoDecision(t *testing.T) {
	s, _, cred, hostKey, inst, key := instanceFixture(t)
	allowOrders(t, s)
	token := identityFor(t, s, cred, hostKey, key, inst.ID)
	if _, _, err := s.instances.RevokeSubtree(inst.ID, "stopped"); err != nil {
		t.Fatal(err)
	}
	if _, out := decide(s, decideForm(t, token, key, "HTTP:GET", "/orders/7"), "oauth-admin"); out["active"] != false {
		t.Fatalf("%v", out)
	}
}

func TestAGatewayCannotDecideForAnotherGatewaysAudience(t *testing.T) {
	s, _, cred, hostKey, inst, key := instanceFixture(t)
	allowOrders(t, s)
	token := identityFor(t, s, cred, hostKey, key, inst.ID)
	sum := sha256.Sum256([]byte("payments-key"))
	path := filepath.Join(t.TempDir(), "gateways.json")
	list := `{"gateways":[{"id":"payments","key_sha256":"` + hex.EncodeToString(sum[:]) + `","resources":["urn:bap:gateway:payments"]}]}`
	if err := os.WriteFile(path, []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BAP_GATEWAYS_FILE", path)
	code, out := decide(s, decideForm(t, token, key, "HTTP:GET", "/orders/7"), "payments-key")
	if code != http.StatusOK || out["active"] != false || out["bap_reason"] != wrongGatewayReason {
		t.Fatalf("%d %v", code, out)
	}
}

func TestACallRuleRefusesAPulledDecision(t *testing.T) {
	// The fixture's host may only read orders, so the rule is on a read.
	setCallRules(t, `{"rules":[{"action":"HTTP:GET","resource":"/orders/*","fields":{"amount":{"type":"number","max":100}}}]}`)
	s, _, cred, hostKey, inst, key := instanceFixture(t)
	allowOrders(t, s)
	token := identityFor(t, s, cred, hostKey, key, inst.ID)
	form := decideForm(t, token, key, "HTTP:GET", "/orders/7")
	form.Set("fields", `{"amount":101}`)
	if code, out := decide(s, form, "oauth-admin"); code != http.StatusForbidden || out["error"] != "call_refused" {
		t.Fatalf("%d %v", code, out)
	}
}
