package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/policy"
	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

func testCSR(t *testing.T, commonName string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: commonName}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestDatabaseCertificateNeedsAnEnforcedGrantRule(t *testing.T) {
	t.Setenv("BAP_DB_CA_DIR", t.TempDir())
	s := setupTestServer()
	s.SetAdminSecurity("oauth-admin", true)
	s.minter.SetIssuer("https://cp.test")
	hostPub, hostKey := testPresenterKey(t)
	pending, err := s.registry.PreRegister(types.PreRegisterRequest{AppID: "db", AgentName: "A", OwnerEmail: "alice@corp.test",
		PermittedScopes: []string{"db.connect", "postgres://bankdb/*"}})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := s.registry.Enroll(pending.AgentID, "hash", hostPub, "host", "linux", "amd64", "inst-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: "sess-db", AppID: agent.AppID, InstanceID: agent.InstanceID, UserEmail: agent.OwnerEmail}); err != nil {
		t.Fatal(err)
	}
	cred, _, err := s.minter.MintWorkstationSession(agent, "hash")
	if err != nil {
		t.Fatal(err)
	}
	pub, key := testPresenterKey(t)
	inst := testInstance(t, s, agent, pub, "") // agent type "test"

	request := func(resource string, ttl int) (int, string) {
		body, _ := json.Marshal(map[string]any{"instance_id": inst.ID, "session_id": "sess-db", "binary_hash": "hash",
			"resource": resource, "csr": testCSR(t, "postgres"), "ttl_seconds": ttl})
		r := httptest.NewRequest(http.MethodPost, "/api/v1/instances/db-certificate", strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer "+cred)
		proof, _ := jose.NewDPoP(key, http.MethodPost, "https://cp.test/api/v1/instances/db-certificate", cred, time.Now())
		r.Header.Set("DPoP", proof)
		proveHost(t, r, hostKey, cred)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	rules := func(enforce bool, agentType, resource string) {
		t.Helper()
		w := setGrantRules(t, s, "oauth-admin", policy.GrantRules{Enforce: enforce,
			Rules: []policy.GrantRule{{AgentType: agentType, Action: "db.connect", Resource: resource}}})
		if w.Code != http.StatusOK {
			t.Fatalf("set rules: %d %s", w.Code, w.Body.String())
		}
	}
	const reader = "postgres://bankdb/finance_reader"

	// Rules off allow ordinary grants, but not a certificate that cannot be taken back.
	rules(false, "test", reader)
	if code, body := request(reader, 0); code != http.StatusForbidden || !strings.Contains(body, "enforced") {
		t.Fatalf("issued with rules off: %d %s", code, body)
	}
	rules(true, "someone-else", reader)
	if code, body := request(reader, 0); code != http.StatusForbidden {
		t.Fatalf("issued to a type no rule names: %d %s", code, body)
	}

	// A wildcard rule still cannot reach a wildcard or administrative role.
	rules(true, "test", "postgres://bankdb/*")
	for _, resource := range []string{"postgres://bankdb/*", "postgres://bankdb/postgres", "postgres://bankdb/pg_monitor", "postgres://bankdb", "/orders/1"} {
		if code, body := request(resource, 0); code != http.StatusForbidden {
			t.Fatalf("issued for %q: %d %s", resource, code, body)
		}
	}
	// The host's own scopes bound the rules.
	if code, body := request("postgres://otherdb/finance_reader", 0); code != http.StatusForbidden {
		t.Fatalf("issued outside the host scopes: %d %s", code, body)
	}

	code, body := request(reader, 3600)
	if code != http.StatusOK {
		t.Fatalf("refused: %d %s", code, body)
	}
	var out struct {
		Certificate string `json:"certificate"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(out.Certificate))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	// The request asked for CN=postgres; the control plane names the approved role instead.
	if cert.Subject.CommonName != "finance_reader" || len(cert.Subject.OrganizationalUnit) != 1 || cert.Subject.OrganizationalUnit[0] != "bankdb" {
		t.Fatalf("subject = %s", cert.Subject)
	}
	if left := time.Until(cert.NotAfter); left > 15*time.Minute {
		t.Fatalf("ttl not capped: %s", left)
	}
	if len(cert.URIs) != 1 || cert.URIs[0].String() != inst.ID {
		t.Fatalf("instance not named: %v", cert.URIs)
	}
	// A proxy asks about its open sessions: allowed while the rule stands, refused once it is gone.
	t.Setenv("BAP_GATEWAY_TOKEN", "proxy-token")
	check := func(token, instance string) (int, string) {
		body, _ := json.Marshal(map[string]any{
			"sessions": []map[string]any{{"serial": "s1", "instance_id": instance, "resource": reader}},
			"events": []map[string]any{{"serial": "s1", "instance_id": instance, "resource": reader,
				"action": "db.query", "statement": "SELECT balance FROM accounts"}},
		})
		r := httptest.NewRequest(http.MethodPost, "/api/v1/db/sessions", strings.NewReader(string(body)))
		r.Header.Set("X-BAP-Gateway-Token", token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	allowed := func(body string) bool { return strings.Contains(body, `"refused":{}`) }
	if code, _ := check("wrong", inst.ID); code != http.StatusForbidden {
		t.Fatalf("accepted a wrong proxy token: %d", code)
	}
	rules(true, "test", reader)
	if code, body := check("proxy-token", inst.ID); code != http.StatusOK || !allowed(body) {
		t.Fatalf("session refused: %d %s", code, body)
	}
	audited := false
	for _, e := range s.auditStore.List(100) {
		audited = audited || (e.InstanceID == inst.ID && e.CanonicalAction == "db.query" && e.FullCommand == "SELECT balance FROM accounts")
	}
	if !audited {
		t.Fatal("the statement was not audited")
	}
	if _, body := check("proxy-token", "spiffe://bap.internal/agent/unknown"); allowed(body) {
		t.Fatalf("unknown instance allowed: %s", body)
	}
	rules(false, "test", reader)
	if _, body := check("proxy-token", inst.ID); allowed(body) {
		t.Fatalf("allowed with rules off: %s", body)
	}
	rules(true, "someone-else", reader)
	if _, body := check("proxy-token", inst.ID); allowed(body) {
		t.Fatalf("allowed after the rule was removed: %s", body)
	}
	// A refused connection is recorded as refused only.
	rules(true, "someone-else", reader)
	payload, _ := json.Marshal(map[string]any{
		"sessions": []map[string]any{{"serial": "s2", "instance_id": inst.ID, "resource": reader}},
		"events":   []map[string]any{{"serial": "s2", "instance_id": inst.ID, "resource": reader, "action": "db.connect"}},
	})
	r := httptest.NewRequest(http.MethodPost, "/api/v1/db/sessions", strings.NewReader(string(payload)))
	r.Header.Set("X-BAP-Gateway-Token", "proxy-token")
	s.Handler().ServeHTTP(httptest.NewRecorder(), r)
	for _, e := range s.auditStore.List(100) {
		if e.Decision == "ALLOW" && e.Reason == "certificate s2" {
			t.Fatalf("a refused connection was recorded as opened: %+v", e)
		}
	}

	rules(true, "test", reader)
	// Blocking the role stops a running agent too, while the grant rule still names its type.
	decide := func(decision string) {
		t.Helper()
		for _, a := range s.policyStore.AgentApprovals() {
			if a.Fingerprint == inst.Fingerprint {
				if _, err := s.policyStore.DecideAgentApproval(a.ID, decision, 1, "", false); err != nil {
					t.Fatal(err)
				}
				return
			}
		}
		t.Fatal("the instance has no approval")
	}
	decide("block")
	if code, body := request(reader, 0); code != http.StatusForbidden || !strings.Contains(body, "not approved") {
		t.Fatalf("certificate issued to a blocked role: %d %s", code, body)
	}
	if _, body := check("proxy-token", inst.ID); allowed(body) {
		t.Fatalf("session of a blocked role allowed: %s", body)
	}
	named := map[string]bool{}
	for _, e := range s.auditStore.List(100) {
		if strings.Contains(e.Reason, "[layer: role_trust]") {
			named[e.Executable] = true
		}
	}
	if !named["DB_CERTIFICATE"] || !named["DB_PROXY"] {
		t.Fatalf("the audit does not name the role layer on both database paths: %v", named)
	}
	decide("approve")
	if _, body := check("proxy-token", inst.ID); !allowed(body) {
		t.Fatalf("session refused after the role was approved again: %s", body)
	}
	if _, _, err := s.instances.RevokeSubtree(inst.ID, "test"); err != nil {
		t.Fatal(err)
	}
	if _, body := check("proxy-token", inst.ID); allowed(body) {
		t.Fatalf("revoked instance allowed: %s", body)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(get(t, s, "/api/v1/db/ca").Body.Bytes()) {
		t.Fatal("no CA certificate served")
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("not a client certificate of the database CA: %v", err)
	}
}

func TestDatabaseCertificatesAreOffByDefault(t *testing.T) {
	t.Setenv("BAP_DB_CA_DIR", "")
	if w := get(t, setupTestServer(), "/api/v1/db/ca"); w.Code != http.StatusNotFound {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}
