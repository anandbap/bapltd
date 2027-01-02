package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Capture the actual registrations, including routes registered in loops.
type accessInventory struct {
	*http.ServeMux
	seen map[string]bool
}

func (m *accessInventory) HandleFunc(path string, h func(http.ResponseWriter, *http.Request)) {
	m.seen[path] = true
	m.ServeMux.HandleFunc(path, h)
}

func (m *accessInventory) Handle(path string, h http.Handler) {
	m.seen[path] = true
	m.ServeMux.Handle(path, h)
}

func TestEveryRouteDeclaresItsAccess(t *testing.T) {
	access := map[string]string{
		"/.well-known/authzen-configuration":       "PublicDiscovery",
		"/.well-known/jwks.json":                   "PublicDiscovery",
		"/.well-known/oauth-authorization-server":  "PublicDiscovery",
		"/.well-known/spiffe-bundle.json":          "PublicDiscovery",
		"/":                                        "PublicUI",
		"/access/v1/evaluation":                    "GatewayOrAdmin",
		"/admin/callback":                          "SignInOrUser",
		"/admin/me":                                "SignInOrUser",
		"/admin/signin":                            "SignInOrUser",
		"/admin/signout":                           "SignInOrUser",
		"/agents":                                  "PublicUI",
		"/agents/app.js":                           "PublicUI",
		"/api/activity/business-units":             "AdminViewer",
		"/api/activity/categories":                 "AdminViewer",
		"/api/activity/deviation":                  "AdminViewer",
		"/api/activity/ingest":                     "SessionIdentity",
		"/api/activity/intents":                    "AdminViewer",
		"/api/activity/lineage":                    "AdminViewer",
		"/api/activity/live":                       "AdminViewer",
		"/api/activity/stream":                     "AdminViewer",
		"/api/activity/summary":                    "AdminViewer",
		"/api/activity/topology":                   "AdminViewer",
		"/api/v1/access-requests":                  "AdminViewer",
		"/api/v1/access-requests/":                 "AdminAuth",
		"/api/v1/access/grants":                    "AdminViewer",
		"/api/v1/activity/business-units":          "AdminViewer",
		"/api/v1/activity/categories":              "AdminViewer",
		"/api/v1/activity/deviation":               "AdminViewer",
		"/api/v1/activity/ingest":                  "SessionIdentity",
		"/api/v1/activity/intents":                 "AdminViewer",
		"/api/v1/activity/lineage":                 "AdminViewer",
		"/api/v1/activity/live":                    "AdminViewer",
		"/api/v1/activity/stream":                  "AdminViewer",
		"/api/v1/activity/summary":                 "AdminViewer",
		"/api/v1/activity/topology":                "AdminViewer",
		"/api/v1/admin/agent-approvals":            "AdminAuth",
		"/api/v1/admin/agent-roles":                "AdminAuth",
		"/api/v1/admin/agents/overview":            "AdminAuth",
		"/api/v1/admin/events":                     "AdminViewer",
		"/api/v1/admin/health":                     "AdminViewer",
		"/api/v1/admin/history/review":             "AdminViewer",
		"/api/v1/admin/inspector/data":             "AdminAuth",
		"/api/v1/admin/passkeys":                   "AdminAuth",
		"/api/v1/admin/passkeys/confirm":           "AdminAuth",
		"/api/v1/admin/passkeys/reset":             "AdminAuth",
		"/api/v1/admin/passkeys/revoke":            "AdminAuth",
		"/api/v1/admin/policy/rotate-key":          "AdminAuth",
		"/api/v1/admin/policy/settings":            "AdminAuth",
		"/api/v1/admin/showcase/attestation":       "AdminAuth",
		"/api/v1/admin/sync/request":               "AdminAuth",
		"/api/v1/admin/trusted-places":             "AdminAuth",
		"/api/v1/gateway/decide":                   "GatewayOrAdmin",
		"/api/v1/instances/identity":               "WorkloadProof",
		"/api/v1/admin/sync/status":                "AdminViewer",
		"/api/v1/agents":                           "AdminViewer",
		"/api/v1/agents/deregister":                "SessionIdentity",
		"/api/v1/agents/pre-register":              "AdminAuth",
		"/api/v1/agents/register-edge":             "EnrollmentCode",
		"/api/v1/agents/register":                  "EnrollmentCode",
		"/api/v1/agents/revoke":                    "AdminAuth",
		"/api/v1/agents/verify":                    "SessionIdentity",
		"/api/v1/apps/revoke":                      "AdminAuth",
		"/api/v1/assurance":                        "AdminViewer",
		"/api/v1/assurance/runs":                   "AdminAuth",
		"/api/v1/audit/events":                     "AdminViewer",
		"/api/v1/audit/ingest":                     "SessionIdentity",
		"/api/v1/audit/risky-events":               "AdminViewer",
		"/api/v1/audit/sync/hello":                 "SessionIdentity",
		"/api/v1/audit/sync/result":                "SessionIdentity",
		"/api/v1/auth/admin-login":                 "SignInOrUser",
		"/api/v1/auth/callback/github":             "SignInOrUser",
		"/api/v1/auth/callback/google":             "SignInOrUser",
		"/api/v1/auth/inspector-handshake":         "SessionIdentity",
		"/api/v1/auth/jwks":                        "PublicDiscovery",
		"/api/v1/auth/logout":                      "SessionIdentity",
		"/api/v1/auth/oauth/github-complete":       "AdminAuth",
		"/api/v1/auth/oauth/google-complete":       "AdminAuth",
		"/api/v1/auth/oauth/start":                 "SignInOrUser",
		"/api/v1/auth/oidc/config":                 "PublicDiscovery",
		"/api/v1/auth/oidc/device-code":            "SignInOrUser",
		"/api/v1/auth/oidc/device-token":           "SignInOrUser",
		"/api/v1/auth/oidc/device-verify":          "AdminAuth",
		"/api/v1/auth/otc/dev-request":             "AdminAuth",
		"/api/v1/auth/stream-ticket":               "AdminAuth",
		"/api/v1/calls":                            "AdminViewer",
		"/api/v1/calls/":                           "AdminViewer",
		"/api/v1/cloud/token":                      "WorkloadProof",
		"/api/v1/control/agent/kill":               "AdminAuth",
		"/api/v1/control/agent/revoke":             "AdminAuth",
		"/api/v1/control/chain/verify":             "ViewerOrWorkstation",
		"/api/v1/control/heartbeat":                "SessionIdentity",
		"/api/v1/control/kill-switch":              "AdminAuth",
		"/api/v1/control/quarantine":               "AdminAuth",
		"/api/v1/control/revocations":              "PublicDiscovery",
		"/api/v1/control/sweep":                    "AdminAuth",
		"/api/v1/control/tier":                     "ViewerOrWorkstation",
		"/api/v1/control/verify":                   "SessionIdentity",
		"/api/v1/db/ca":                            "PublicDiscovery",
		"/api/v1/db/sessions":                      "GatewayOrAdmin",
		"/api/v1/discovery/shadow-it/disposition":  "AdminAuth",
		"/api/v1/discovery/shadow-it/findings":     "AdminAuth",
		"/api/v1/discovery/shadow-it/reports":      "AdminAuth",
		"/api/v1/discovery/shadow-it/registry":     "AdminAuth",
		"/api/v1/discovery/shadow-it/scan":         "SessionIdentity",
		"/api/v1/discovery/shadow-it/scan/trigger": "AdminAuth",
		"/api/v1/discovery/shadow-it/summary":      "AdminAuth",
		"/api/v1/endpoint/compliance":              "SessionIdentity",
		"/api/v1/endpoint/layers":                  "ViewerOrWorkstation",
		"/api/v1/endpoint/mdm/profile":             "ViewerOrWorkstation",
		"/api/v1/endpoint/offline/classify":        "SessionIdentity",
		"/api/v1/endpoint/stepup/challenge":        "AdminAuth",
		"/api/v1/endpoint/stepup/verify":           "AdminAuth",
		"/api/v1/escalation/":                      "SessionIdentity",
		"/api/v1/escalation/request":               "SessionIdentity",
		"/api/v1/escalation/requests":              "AdminAuth",
		"/api/v1/escalation/resolve":               "AdminAuth",
		"/api/v1/financial-records":                "GatewayOrAdmin",
		"/api/v1/gateway/config":                   "GatewayOrAdmin",
		"/api/v1/gateway/resources":                "SessionIdentity",
		"/api/v1/governance/admin/action":          "AdminAuth",
		"/api/v1/governance/proposals":             "AdminAuth",
		"/api/v1/governance/proposals/":            "AdminAuth",
		"/api/v1/governance/reconciliation":        "AdminAuth",
		"/api/v1/governance/simulate":              "ViewerOrWorkstation",
		"/api/v1/governance/timeline/":             "AdminViewer",
		"/api/v1/grants/acquire":                   "WorkloadProof",
		"/api/v1/grants/delegate":                  "WorkloadProof",
		"/api/v1/grants/revoke":                    "AdminAuth",
		"/api/v1/health":                           "PublicDiscovery",
		"/api/v1/inbox":                            "AdminViewer",
		"/api/v1/home":                             "AdminViewer",
		"/api/v1/inspector/data":                   "AdminViewer",
		"/api/v1/instances":                        "AdminViewer",
		"/api/v1/instances/access-requests":        "WorkloadProof",
		"/api/v1/instances/db-certificate":         "WorkloadProof",
		"/api/v1/instances/end":                    "WorkloadProof",
		"/api/v1/instances/grants":                 "WorkloadProof",
		"/api/v1/instances/heartbeat":              "SessionIdentity",
		"/api/v1/instances/register":               "WorkloadProof",
		"/api/v1/instances/revoke":                 "AdminAuth",
		"/api/v1/instances/status":                 "WorkloadProof",
		"/api/v1/intent/":                          "SessionIdentity",
		"/api/v1/intent/attest":                    "SessionIdentity",
		"/api/v1/intent/verify":                    "SessionIdentity",
		"/api/v1/managed/approvals":                "AdminAuth",
		"/api/v1/managed/authorize":                "ManagedWorkload",
		"/api/v1/managed/challenge":                "ManagedWorkload",
		"/api/v1/managed/definitions":              "AdminAuth",
		"/api/v1/managed/definitions/withdraw":     "AdminAuth",
		"/api/v1/managed/delegations":              "AdminAuth",
		"/api/v1/managed/events":                   "AdminViewer",
		"/api/v1/managed/evidence/reconcile":       "AdminViewer",
		"/api/v1/managed/grants/revoke":            "AdminAuth",
		"/api/v1/managed/hosts":                    "AdminAuth",
		"/api/v1/managed/hosts/disable":            "AdminAuth",
		"/api/v1/managed/instances/end":            "AdminAuth",
		"/api/v1/managed/policies":                 "AdminAuth",
		"/api/v1/managed/pubkey":                   "PublicDiscovery",
		"/api/v1/managed/register":                 "ManagedWorkload",
		"/api/v1/managed/renew":                    "ManagedWorkload",
		"/api/v1/managed/resource-keys":            "AdminAuth",
		"/api/v1/managed/status":                   "ViewerOrWorkstation",
		"/api/v1/my/link":                          "SignInOrUser",
		"/api/v1/onboarding/probe":                 "SessionIdentity",
		"/api/v1/pep/simulate":                     "ViewerOrWorkstation",
		"/api/v1/pep/status":                       "ViewerOrWorkstation",
		"/api/v1/pilot/coverage":                   "AdminAuth",
		"/api/v1/policies/cedar/current":           "ViewerOrWorkstation",
		"/api/v1/policies/cedar/deploy":            "AdminAuth",
		"/api/v1/policies/cedar/simulate":          "AdminAuth",
		"/api/v1/policies/cedar/validate":          "ViewerOrWorkstation",
		"/api/v1/policy/bundle":                    "ViewerOrWorkstation",
		"/api/v1/policy/history":                   "AdminViewer",
		"/api/v1/policy/pubkey":                    "PublicDiscovery",
		"/api/v1/policy/restore":                   "AdminAuth",
		"/api/v1/policy/sync":                      "SessionIdentity",
		"/api/v1/policy/tier":                      "ViewerOrWorkstation",
		"/api/v1/principals":                       "AdminViewer",
		"/api/v1/principals/":                      "AdminViewer",
		"/api/v1/prompts/reveal":                   "SessionIdentity",
		"/api/v1/resources":                        "AdminViewer",
		"/api/v1/saas/tokens":                      "AdminViewer",
		"/api/v1/saas/tokens/bind":                 "SessionIdentity",
		"/api/v1/saas/tokens/verify":               "SessionIdentity",
		"/api/v1/sessions":                         "AdminViewer",
		"/api/v1/sessions/":                        "SessionIdentity",
		"/api/v1/sessions/end":                     "SessionIdentity",
		"/api/v1/sessions/heartbeat":               "SessionIdentity",
		"/api/v1/sessions/history":                 "SessionIdentity",
		"/api/v1/sessions/prompt":                  "SessionIdentity",
		"/api/v1/sessions/prompt/analyze":          "ViewerOrWorkstation",
		"/api/v1/sessions/response":                "SessionIdentity",
		"/api/v1/sessions/resume":                  "SessionIdentity",
		"/api/v1/sessions/revoke":                  "AdminAuth",
		"/api/v1/sessions/start":                   "SessionIdentity",
		"/api/v1/sessions/transcript":              "SessionIdentity",
		"/api/v1/sts/inspector":                    "AdminViewer",
		"/api/v1/sts/tokens":                       "AdminViewer",
		"/api/v1/svid/jwt":                         "WorkloadProof",
		"/api/v1/tenancy":                          "TenancyRole",
		"/api/v1/tenancy/enclaves":                 "AdminAuth",
		"/api/v1/tenancy/enclaves/admins":          "AdminAuth",
		"/api/v1/tenancy/enclaves/groups":          "AdminAuth",
		"/api/v1/tenancy/exceptions":               "AdminAuth",
		"/api/v1/tenancy/exceptions/revoke":        "AdminAuth",
		"/api/v1/tenancy/layer":                    "TenancyRole",
		"/api/v1/tenancy/machines":                 "AdminAuth",
		"/api/v1/tenancy/what-if":                  "TenancyRole",
		"/api/v1/write-approvals":                  "SignInOrUser",
		"/api/v1/write-approvals/":                 "SignInOrUser",
		"/api/v1/write-approvals/auth/callback":    "SignInOrUser",
		"/api/v1/write-approvals/auth/start":       "SignInOrUser",
		"/api/v1/zsp/grants":                       "WorkloadProof",
		"/api/v1/zsp/grants/":                      "WorkloadProof",
		"/api/v1/zsp/grants/sync":                  "WorkloadProof",
		"/approve/":                                "SignInOrUser",
		"/assets/admin-client.js":                  "PublicUI",
		"/cloud/.well-known/openid-configuration":  "PublicDiscovery",
		"/cloud/jwks":                              "PublicDiscovery",
		"/dashboard-config":                        "PublicUI",
		"/dashboard-version":                       "PublicUI",
		"/dashboard":                               "PublicUI",
		"/dashboard/":                              "PublicUI",
		"/dashboard/legacy":                        "PublicUI",
		"/dashboard/legacy/":                       "PublicUI",
		"/dashboard/v1":                            "PublicUI",
		"/dashboard/v1/":                           "PublicUI",
		"/dashboard/v2":                            "PublicUI",
		"/dashboard/v2/":                           "PublicUI",
		"/dashboard/v3":                            "PublicUI",
		"/dashboard/v3/":                           "PublicUI",
		"/dashboard/v4":                            "PublicUI",
		"/dashboard/v4/":                           "PublicUI",
		"/device":                                  "PublicUI",
		"/device/success":                          "PublicUI",
		"/health":                                  "PublicDiscovery",
		"/inspector_v2.html":                       "PublicUI",
		"/inspector_v2":                            "PublicUI",
		"/inspector.html":                          "PublicUI",
		"/inspector":                               "PublicUI",
		"/my":                                      "SignInOrUser",
		"/my/machine":                              "SignInOrUser",
		"/my/passkeys":                             "SignInOrUser",
		"/my/passkeys/register/begin":              "SignInOrUser",
		"/my/passkeys/register/finish":             "SignInOrUser",
		"/my/signin":                               "SignInOrUser",
		"/oauth2/authorize":                        "SignInOrUser",
		"/oauth2/callback":                         "SignInOrUser",
		"/oauth2/introspect":                       "GatewayOrAdmin",
		"/oauth2/status/":                          "PublicDiscovery",
		"/oauth2/token":                            "SignInOrUser",
		"/passkey.js":                              "PublicUI",
		"/write-approvals":                         "PublicUI",
		setupPath:                                  "AdminAuth",
		setupPath + "apis/preview":                 "AdminAuth",
		setupPath + "check":                        "AdminAuth",
		auditExportPath:                            "AdminAuth",
		authorityStatsPath:                         "AdminAuth",
		envoyCheckPath:                             "GatewayOrAdmin",
		envoyCheckPath + "/":                       "GatewayOrAdmin",
		passkeyEnrollPage:                          "SignInOrUser",
		passkeyLinkPath:                            "SignInOrUser",
		passkeyRequestsPath:                        "SessionIdentity",
		passkeyRequestsPath + "/":                  "SessionIdentity",
	}
	s := setupTestServer()
	s.SetAdminSecurity("test-admin", true)
	m := &accessInventory{http.NewServeMux(), make(map[string]bool)}
	s.mux = m
	s.registerRoutes()
	for path := range m.seen {
		if access[path] == "" {
			t.Errorf("no access declaration for %s", path)
		}
	}
	for path, role := range access {
		if role != "ViewerOrWorkstation" {
			continue
		}
		method := "GET"
		switch path {
		case "/api/v1/governance/simulate", "/api/v1/policies/cedar/validate", "/api/v1/sessions/prompt/analyze", "/api/v1/pep/simulate":
			method = "POST"
		}
		w := authSurfaceRequest(s, method, path, "")
		if path == "/api/v1/pep/simulate" {
			if w.Code != 404 && w.Code != 403 {
				t.Errorf("simulation available outside demo mode: %d", w.Code)
			}
			continue
		}
		if w.Code != 401 && w.Code != 403 {
			t.Errorf("%s reached handler without authentication: HTTP %d", path, w.Code)
		}
	}
}

func TestPEPStatusReportsGatewayDown(t *testing.T) {
	gateway := httptest.NewServer(http.NotFoundHandler())
	gateway.Close()
	t.Setenv("BAP_GATEWAY_URL", gateway.URL)
	s := setupTestServer()
	s.SetAdminSecurity("test-admin", true)
	w := authSurfaceRequest(s, "GET", "/api/v1/pep/status", "test-admin")
	if w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "OPERATIONAL") {
		t.Fatalf("unreachable gateway did not report unavailable: HTTP %d", w.Code)
	}
}
