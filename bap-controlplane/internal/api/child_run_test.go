package api

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/policy"
	"bap-controlplane/pkg/jose"
)

// registerCall registers a new instance over HTTP. parent may be nil.
func registerCall(t *testing.T, s *Server, cred string, hostKey ed25519.PrivateKey, parent *instances.Instance, parentKey ed25519.PrivateKey, fields map[string]any) (*instances.Instance, int, string) {
	t.Helper()
	const path = "/api/v1/instances/register"
	pub, key := testPresenterKey(t)
	prove := func(k ed25519.PrivateKey) string {
		p, err := jose.NewDPoP(k, http.MethodPost, s.minter.Issuer()+path, cred, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	body := map[string]any{"public_key": pub, "proof": prove(key)}
	if parent != nil {
		body["parent_instance"], body["parent_proof"] = parent.ID, prove(parentKey)
	}
	for k, v := range fields {
		body[k] = v
	}
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	r.Header.Set("Authorization", "Bearer "+cred)
	proveHost(t, r, hostKey, cred)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	var in instances.Instance
	_ = json.Unmarshal(w.Body.Bytes(), &in)
	return &in, w.Code, w.Body.String()
}

func TestAnUnapprovedChildRunIsLocal(t *testing.T) {
	s, _, cred, hostKey, parent, parentKey := instanceFixture(t)
	child, code, body := registerCall(t, s, cred, hostKey, parent, parentKey, map[string]any{"child_run": true, "kind": "program", "program": "/usr/bin/python3"})
	if code != http.StatusOK {
		t.Fatalf("%d %s", code, body)
	}
	if child.Definition != parent.Definition || child.Tier != instances.TierLocal || child.Parent != parent.ID || child.ID == parent.ID {
		t.Fatalf("%+v", child)
	}
	stored, _ := s.instances.Get(child.ID)
	if !s.stillTrusted(stored) {
		t.Fatal("the parent's trust does not carry its unapproved run")
	}
}

func TestABlockedProgramIsNotAChildRun(t *testing.T) {
	s, _, cred, hostKey, parent, parentKey := instanceFixture(t)
	approveProgram(t, s, "tool", "fp-tool")
	for _, a := range s.policyStore.AgentApprovals() {
		if a.Fingerprint == "fp-tool" {
			if _, err := s.policyStore.DecideAgentApproval(a.ID, "block", 0, "", false); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, code, body := registerCall(t, s, cred, hostKey, parent, parentKey, map[string]any{"child_run": true, "definition": "tool", "fingerprint": "fp-tool"}); code != http.StatusForbidden {
		t.Fatalf("%d %s", code, body)
	}
}

func TestAChildRunNeedsItsParent(t *testing.T) {
	s, _, cred, hostKey, _, _ := instanceFixture(t)
	if _, code, body := registerCall(t, s, cred, hostKey, nil, nil, map[string]any{"child_run": true, "definition": "x"}); code != http.StatusBadRequest {
		t.Fatalf("%d %s", code, body)
	}
}

func TestAChildRunGetsOnlyWhatBothRolesAllow(t *testing.T) {
	s, _, cred, hostKey, parent, parentKey := instanceFixture(t)
	approveProgram(t, s, "poster", "fp-poster")
	rules := policy.GrantRules{Enforce: true, Rules: []policy.GrantRule{
		{AgentType: "test", Action: "HTTP:GET", Resource: "/orders"},
		{AgentType: "poster", Action: "HTTP:GET", Resource: "/orders"},
		{AgentType: "poster", Action: "HTTP:POST", Resource: "/orders"},
	}}
	if w := setGrantRules(t, s, "oauth-admin", rules); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	child, code, body := registerCall(t, s, cred, hostKey, parent, parentKey, map[string]any{"child_run": true, "definition": "poster", "fingerprint": "fp-poster"})
	if code != http.StatusOK || child.Definition != "poster" {
		t.Fatalf("%d %s", code, body)
	}
	stored, _ := s.instances.Get(child.ID)
	if reason := s.grantRuleRefusal(stored, "HTTP:GET", "/orders"); reason != "" {
		t.Fatal(reason)
	}
	if s.grantRuleRefusal(stored, "HTTP:POST", "/orders") == "" {
		t.Fatal("the child did more than its parent may")
	}
}

func TestOnlyApprovedProtectedCodeInATrustedPlaceIsEnterprise(t *testing.T) {
	s, _, cred, hostKey, _, _ := instanceFixture(t)
	approveProgram(t, s, "billing", "fp-billing")
	r := httptest.NewRequest(http.MethodPost, "/api/v1/admin/trusted-places", bytes.NewBufferString(`{"places":["/opt/tools"]}`))
	r.Header.Set("Authorization", "Bearer oauth-admin")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	for _, c := range []struct {
		program   string
		protected bool
		want      string
	}{
		{"/opt/tools/billing.py", true, instances.TierEnterprise},
		{"/opt/tools/billing.py", false, instances.TierLocal},
		{"/home/a/project/billing.py", true, instances.TierLocal},
	} {
		in, code, body := registerCall(t, s, cred, hostKey, nil, nil, map[string]any{"definition": "billing", "fingerprint": "fp-billing",
			"kind": "script", "program": c.program, "protected": c.protected, "identity_tier": "enterprise"})
		if code != http.StatusOK || in.Tier != c.want {
			t.Errorf("%s protected=%v: %d %s", c.program, c.protected, code, body)
		}
	}
}
