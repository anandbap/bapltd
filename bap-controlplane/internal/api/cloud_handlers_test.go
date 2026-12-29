package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bap-controlplane/internal/policy"
)

const testRoleARN = "arn:aws:iam::123456789012:role/build-reader"

func TestPublicCloudRoutes(t *testing.T) {
	s := setupTestServer()
	if w := get(t, s, "/cloud/jwks"); w.Code != http.StatusNotFound {
		t.Fatalf("unconfigured: %d", w.Code)
	}
	t.Setenv("BAP_CLOUD_ISSUER_URL", "https://bap.example/cloud")
	doc := get(t, s, "/cloud/.well-known/openid-configuration")
	var out map[string]any
	if doc.Code != http.StatusOK || json.Unmarshal(doc.Body.Bytes(), &out) != nil || out["jwks_uri"] != "https://bap.example/cloud/jwks" {
		t.Fatalf("discovery: %d %s", doc.Code, doc.Body.String())
	}
	keys := get(t, s, "/cloud/jwks")
	if keys.Code != http.StatusOK || strings.Contains(keys.Body.String(), `"d"`) {
		t.Fatalf("keys: %d %s", keys.Code, keys.Body.String())
	}
	var set struct{ Keys []struct{ Kid string } }
	if json.Unmarshal(keys.Body.Bytes(), &set) != nil || len(set.Keys) != 1 {
		t.Fatalf("keys: %s", keys.Body.String())
	}
	for _, k := range s.minter.SVID().Bundle().Keys {
		if k.Kid == set.Keys[0].Kid {
			t.Fatal("the cloud key is also an SVID key")
		}
	}
}

func TestRoleResourceAndRoleID(t *testing.T) {
	if got, err := roleResource(testRoleARN); err != nil || got != "aws://123456789012/role/build-reader" {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range []string{"", "arn:aws:iam::123456789012:user/x", "arn:aws:iam::1:role/x"} {
		if _, err := roleResource(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	if got := roleID("spiffe://td/role/reader/session/abc"); got != "spiffe://td/role/reader" {
		t.Fatal(got)
	}
}

func TestCloudToken(t *testing.T) {
	t.Setenv("BAP_CLOUD_ISSUER_URL", "https://bap.example/cloud")
	t.Setenv("BAP_GATEWAY_TOKEN", "gw")
	s, agent, _ := oauthFixture(t)
	agent.PermittedScopes = []string{"HTTP:GET", "/orders/*", "aws.s3.list", "aws://123456789012/s3/reports"}
	scopes := []string{"aws.s3.list", "aws://123456789012/s3/reports"}
	grant, _, inst, _ := mintInstanceGrant(t, s, agent, scopes, "sess-cloud", "aws.s3.list", "aws://123456789012/s3/reports", nil)

	ask := func(gatewayToken, grant string) (int, string) {
		body, _ := json.Marshal(map[string]string{"grant": grant, "role_arn": testRoleARN})
		r := httptest.NewRequest(http.MethodPost, "/api/v1/cloud/token", strings.NewReader(string(body)))
		r.Header.Set("X-BAP-Gateway-Token", gatewayToken)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	rules := func(enforce bool, action string) {
		t.Helper()
		w := setGrantRules(t, s, "oauth-admin", policy.GrantRules{Enforce: enforce,
			Rules: []policy.GrantRule{{AgentType: "test", Action: action, Resource: "aws://123456789012/role/build-reader"}}})
		if w.Code != http.StatusOK {
			t.Fatalf("set rules: %d %s", w.Code, w.Body.String())
		}
	}

	rules(false, "cloud.token")
	if code, body := ask("gw", grant); code != http.StatusForbidden || !strings.Contains(body, "enforced") {
		t.Fatalf("rules off: %d %s", code, body)
	}
	rules(true, "something.else")
	if code, body := ask("gw", grant); code != http.StatusForbidden {
		t.Fatalf("no cloud.token rule: %d %s", code, body)
	}
	rules(true, "cloud.token")
	for _, bad := range []string{"", "wrong"} {
		if code, _ := ask(bad, grant); code != http.StatusUnauthorized {
			t.Fatalf("gateway token %q: %d", bad, code)
		}
	}
	if code, _ := ask("gw", "not-a-grant"); code != http.StatusUnauthorized {
		t.Fatalf("bad grant: %d", code)
	}
	// The gateway spends the grant before it asks for the token.
	if _, err := s.minter.ConsumeWithDetails(grant, "aws.s3.list", "aws://123456789012/s3/reports", ""); err != nil {
		t.Fatal(err)
	}
	code, body := ask("gw", grant)
	if code != http.StatusOK {
		t.Fatalf("refused: %d %s", code, body)
	}
	var out struct{ Token string }
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(strings.Split(out.Token, ".")[1])
	var claims struct{ Sub string }
	_ = json.Unmarshal(raw, &claims)
	if claims.Sub != roleID(inst.ID) || strings.Contains(claims.Sub, "/session/") {
		t.Fatalf("sub %q", claims.Sub)
	}

	other, _, _, _ := mintInstanceGrant(t, s, agent, []string{"HTTP:GET", "/orders/1"}, "sess-cloud", "HTTP:GET", "/orders/1", nil)
	if code, body := ask("gw", other); code != http.StatusForbidden {
		t.Fatalf("a grant for another kind of call: %d %s", code, body)
	}
	rules(true, "something.else")
	if code, body := ask("gw", grant); code != http.StatusForbidden {
		t.Fatalf("after the rule was removed: %d %s", code, body)
	}
	rules(true, "cloud.token")
	s.policyStore.SetKillSwitch(true)
	if code, body := ask("gw", grant); code != http.StatusForbidden {
		t.Fatalf("with the fleet frozen: %d %s", code, body)
	}
	s.policyStore.SetKillSwitch(false)
	if _, _, err := s.instances.RevokeSubtree(inst.ID, "test"); err != nil {
		t.Fatal(err)
	}
	if code, body := ask("gw", grant); code != http.StatusForbidden {
		t.Fatalf("revoked instance: %d %s", code, body)
	}
	t.Setenv("BAP_GATEWAY_TOKEN", "")
	if code, _ := ask("", grant); code != http.StatusUnauthorized {
		t.Fatalf("no gateway token configured: %d", code)
	}
}
