package api

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/audit"
	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/session"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

// Even a "*" workstation must name the one action and resource a grant is for.
func TestAGrantNamesItsActionAndResourceAndARefusedUseNamesItsInstance(t *testing.T) {
	s, agent, hostKey := oauthFixture(t)
	agent.PermittedScopes = []string{"*"}
	if _, err := s.sessionStore.Start(session.SessionStartRequest{SessionID: "sess-x", AppID: agent.AppID, InstanceID: agent.InstanceID, UserEmail: agent.OwnerEmail}); err != nil {
		t.Fatal(err)
	}
	cred, _, err := s.minter.MintWorkstationSession(agent, "hash")
	if err != nil {
		t.Fatal(err)
	}
	pub, key := testPresenterKey(t)
	inst := testInstance(t, s, agent, pub, "")
	exchange := func(details string) (int, string) {
		form := url.Values{
			"grant_type": {types.RFC8693GrantTypeTokenExchange}, "subject_token": {cred},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:jwt"}, "resource": {"https://gw.test"},
			"authorization_details": {`[{"type":"urn:bap:operation:v1"` + details + `}]`}, "session_id": {"sess-x"},
		}
		r := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		proof, _ := jose.NewDPoP(key, http.MethodPost, "https://cp.test/oauth2/token", "", time.Now())
		r.Header.Set("DPoP", proof)
		proveHost(t, r, hostKey, cred)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	for name, details := range map[string]string{
		"neither":      ``,
		"no action":    `,"identifier":"/orders/7"`,
		"no resource":  `,"actions":["HTTP:GET"]`,
		"any action":   `,"actions":["*"],"identifier":"/orders/7"`,
		"any resource": `,"actions":["HTTP:GET"],"identifier":"*"`,
	} {
		if code, body := exchange(details); code != http.StatusForbidden || !strings.Contains(body, "action and resource") {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	code, body := exchange(`,"actions":["HTTP:GET"],"identifier":"/orders/7"`)
	if code != http.StatusOK {
		t.Fatalf("a bounded grant: %d %s", code, body)
	}
	token := strings.Split(strings.SplitAfter(body, `"access_token":"`)[1], `"`)[0]

	refused := func(why string) {
		t.Helper()
		if _, err := s.consumePresentedGrant(token, authz.PresentedRequest{}, "HTTP:GET", "/orders/7", "sess-x", ""); err == nil {
			t.Fatalf("%s: the use was admitted", why)
		}
		for _, e := range s.auditStore.List(100) {
			if e.Source == "resource_authorization" && e.Decision == "DENIED" && e.SPIFFEID == inst.ID && e.SessionID == "" && e.UserEmail == "" {
				return
			}
		}
		t.Fatalf("%s: no refusal names the instance the grant was issued to", why)
	}
	refused("no proof of the key")
	// Refused before the presenter is looked at: the record must still say whose grant it was.
	s.policyStore.SetKillSwitch(true)
	s.auditStore = audit.NewStore()
	refused("fleet frozen")
}
