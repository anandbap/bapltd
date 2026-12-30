package api

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"bap-controlplane/pkg/types"
	"bap-layers"
)

const enrollAdmin = "admin-secret-test"

func adminCall(s *Server, method, path string, body any) (int, string) {
	w := call(s, method, path, body, map[string]string{"Authorization": "Bearer " + enrollAdmin})
	return w.Code, w.Body.String()
}

func newEnclave(t *testing.T, s *Server, name string, groups ...string) string {
	t.Helper()
	code, body := adminCall(s, http.MethodPost, "/api/v1/tenancy/enclaves", map[string]any{"name": name, "groups": groups})
	var out struct {
		ID string `json:"id"`
	}
	if code != http.StatusCreated || json.Unmarshal([]byte(body), &out) != nil || out.ID == "" {
		t.Fatalf("add enclave %s: %d %s", name, code, body)
	}
	return out.ID
}

func newCode(t *testing.T, s *Server, enclave string) (types.PreRegisterResponse, int, string) {
	t.Helper()
	code, body := adminCall(s, http.MethodPost, "/api/v1/agents/pre-register", types.PreRegisterRequest{
		AppID: "app", OwnerEmail: "alice@company.internal", AgentName: "a", EnvProfile: types.ProfileDev, Enclave: enclave})
	var pre types.PreRegisterResponse
	_ = json.Unmarshal([]byte(body), &pre)
	return pre, code, body
}

func registerWith(s *Server, code, instance, asset string) (int, string, string) {
	w := call(s, http.MethodPost, "/api/v1/agents/register", types.RegisterEdgeRequest{
		Code: code, InstanceID: instance, Hostname: instance, AssetID: asset, BinaryHash: "h"}, nil)
	var reg types.RegisterEdgeResponse
	_ = json.Unmarshal(w.Body.Bytes(), &reg)
	return w.Code, w.Body.String(), reg.SessionToken
}

func memberOf(s *Server, asset string) string {
	m, _ := s.tenancy.Membership(asset)
	return m.Enclave
}

func TestAnEnrollmentCodePlacesTheMachineInItsEnclave(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	payments := newEnclave(t, s, "payments")
	trading := newEnclave(t, s, "trading")

	for _, enclave := range []string{"", "nowhere"} {
		if _, code, body := newCode(t, s, enclave); code != http.StatusBadRequest {
			t.Errorf("code for %q: %d %s", enclave, code, body)
		}
	}
	pre, code, body := newCode(t, s, "payments")
	if code != http.StatusCreated {
		t.Fatalf("pre-register: %d %s", code, body)
	}
	if code, body, _ := registerWith(s, pre.Code, "w1", "asset-1"); code != http.StatusOK {
		t.Fatalf("register: %d %s", code, body)
	}
	agent, err := s.registry.Get(pre.AgentID)
	if err != nil || memberOf(s, "asset-1") != payments || agent.EnclaveID != payments {
		t.Fatalf("machine in %q, agent %+v, %v", memberOf(s, "asset-1"), agent, err)
	}

	// A code for another enclave does not move the machine, and is not used up by trying.
	other, _, _ := newCode(t, s, trading)
	code, body, _ = registerWith(s, other.Code, "w1", "asset-1")
	if code != http.StatusForbidden || !strings.Contains(body, "payments") || memberOf(s, "asset-1") != payments {
		t.Fatalf("moved by a code: %d %s", code, body)
	}
	// Nor under an instance name that already has a machine, without saying which.
	if code, body, _ = registerWith(s, other.Code, "w1", ""); code != http.StatusForbidden {
		t.Fatalf("moved by leaving out the asset: %d %s", code, body)
	}
	if code, body, _ := registerWith(s, other.Code, "w2", "asset-2"); code != http.StatusOK || memberOf(s, "asset-2") != trading {
		t.Fatalf("the refused code was spent: %d %s", code, body)
	}
}

func TestAMachineInNoEnclaveIsDenied(t *testing.T) {
	s, pol := newSettingsServer(t, t.TempDir())
	pre, _, _ := newCode(t, s, "")
	newEnclave(t, s, "payments")

	// The code was made before there was a choice to make, and now there is one.
	if code, body, _ := registerWith(s, pre.Code, "w1", "asset-1"); code != http.StatusForbidden {
		t.Fatalf("registered into no enclave: %d %s", code, body)
	}
	// A machine whose enrollment predates its membership is told to deny, not put somewhere.
	bundle, err := s.signedLayers("asset-9")
	if err != nil || bundle == nil {
		t.Fatalf("%+v %v", bundle, err)
	}
	pub, err := base64.StdEncoding.DecodeString(pol.Signer().PublicKeyB64())
	if err != nil {
		t.Fatal(err)
	}
	d := layers.Evaluate(bundle.Stack(ed25519.PublicKey(pub), "asset-9"), []string{layers.ControlInspect}, time.Now())
	if d.Level != layers.Deny || memberOf(s, "asset-9") != "" {
		t.Fatalf("unplaced machine: %+v, member of %q", d, memberOf(s, "asset-9"))
	}
}

// deviceLogin walks a company sign-in from the device page and returns the callback's answer.
func deviceLogin(t *testing.T, s *Server, nonce *string) (int, string, types.OIDCDeviceCodeResponse) {
	t.Helper()
	w := call(s, http.MethodPost, "/api/v1/auth/oidc/device-code", types.OIDCDeviceCodeRequest{Hostname: "w1", Provider: "entra"}, nil)
	var dev types.OIDCDeviceCodeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &dev); err != nil || dev.UserCode == "" {
		t.Fatalf("device code: %d %s", w.Code, w.Body.String())
	}
	if !strings.HasSuffix(dev.VerificationURI, "/device") {
		t.Fatalf("sent somewhere this control plane never hears back from: %s", dev.VerificationURI)
	}
	page := serve(s, "GET", "/device?user_code="+dev.UserCode, nil, nil)
	if !strings.Contains(page.Body.String(), "provider=company") {
		t.Fatal("the device page offers no company sign-in")
	}
	cookie := page.Result().Cookies()[0]
	start := serve(s, "GET", "/api/v1/auth/oauth/start?provider=company&user_code="+dev.UserCode+"&confirm="+url.QueryEscape(cookie.Value), nil, cookie)
	if start.Code != http.StatusFound {
		t.Fatalf("to the identity provider: %d %s", start.Code, start.Body.String())
	}
	to, _ := url.Parse(start.Header().Get("Location"))
	*nonce = to.Query().Get("nonce")
	callback := "/admin/callback?code=x&state=" + url.QueryEscape(to.Query().Get("state"))
	if w := serve(s, "GET", callback, nil, nil); w.Code != http.StatusForbidden {
		t.Fatalf("callback in another browser: %d", w.Code)
	}
	back := serve(s, "GET", callback, nil, cookie)
	return back.Code, back.Body.String(), dev
}

func TestSignInGroupsPlaceTheMachine(t *testing.T) {
	for _, c := range []struct {
		name   string
		groups []string
		want   string
	}{
		{"one enclave", []string{"staff", "pay-dev"}, "payments"},
		{"no enclave", []string{"staff"}, ""},
		{"two enclaves", []string{"pay-dev", "traders"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var nonce string
			idp := fakeIdP(t, &nonce, c.groups)
			s, _ := newSettingsServer(t, t.TempDir())
			s.SetOIDCConfig(types.OIDCConfig{IssuerURL: idp.URL, ClientID: "bap"})
			payments := newEnclave(t, s, "payments", "pay-dev")
			newEnclave(t, s, "trading", "traders")

			code, body, dev := deviceLogin(t, s, &nonce)
			w := call(s, http.MethodPost, "/api/v1/auth/oidc/device-token",
				types.OIDCDeviceTokenRequest{DeviceCode: dev.DeviceCode, AssetID: "asset-1"}, nil)
			if c.want == "" {
				if code != http.StatusBadRequest || w.Code == http.StatusOK || memberOf(s, "asset-1") != "" || len(s.registry.List()) != 0 {
					t.Fatalf("enrolled anyway: %d %s, token %d, agents %d", code, body, w.Code, len(s.registry.List()))
				}
				return
			}
			if code != http.StatusSeeOther || w.Code != http.StatusOK || memberOf(s, "asset-1") != payments {
				t.Fatalf("callback %d %s, token %d %s, member of %q", code, body, w.Code, w.Body.String(), memberOf(s, "asset-1"))
			}
		})
	}
}

// Google and GitHub send no groups, and the placeholder groups they are given choose nothing.
func TestSignInWithoutGroupsChoosesNoEnclave(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	newEnclave(t, s, "payments", "community-developers", "developers")
	w := call(s, http.MethodPost, "/api/v1/auth/oidc/device-code", types.OIDCDeviceCodeRequest{Hostname: "w1"}, nil)
	var dev types.OIDCDeviceCodeResponse
	if err := json.Unmarshal(w.Body.Bytes(), &dev); err != nil {
		t.Fatal(err)
	}
	if code, body := adminCall(s, http.MethodPost, "/api/v1/auth/oidc/device-verify",
		types.OIDCDeviceVerifyRequest{UserCode: dev.UserCode, UserEmail: "bob@company.internal"}); code != http.StatusForbidden {
		t.Fatalf("placed by made-up groups: %d %s", code, body)
	}
}

func TestOnlyAnAdministratorMovesAMachine(t *testing.T) {
	s, _ := newSettingsServer(t, t.TempDir())
	pre, _, _ := newCode(t, s, "")
	code, body, token := registerWith(s, pre.Code, "w1", "asset-1")
	if code != http.StatusOK {
		t.Fatalf("register: %d %s", code, body)
	}
	payments := newEnclave(t, s, "payments")
	move := map[string]any{"asset": "asset-1", "enclave": "payments"}
	for _, headers := range []map[string]string{nil, {"Authorization": "Bearer " + token}} {
		for _, path := range []string{"/api/v1/tenancy/machines", "/api/v1/tenancy/enclaves", "/api/v1/tenancy/enclaves/groups"} {
			if w := call(s, http.MethodPost, path, move, headers); w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
				t.Errorf("%s without the administrator: %d %s", path, w.Code, w.Body.String())
			}
		}
	}
	if code, body := adminCall(s, http.MethodPost, "/api/v1/tenancy/machines", map[string]any{"asset": "never-seen", "enclave": "payments"}); code != http.StatusNotFound {
		t.Errorf("moved a machine nobody enrolled: %d %s", code, body)
	}
	if code, body := adminCall(s, http.MethodPost, "/api/v1/tenancy/machines", move); code != http.StatusOK {
		t.Fatalf("move: %d %s", code, body)
	}
	agent, err := s.registry.Get(pre.AgentID)
	if m, _ := s.tenancy.Membership("asset-1"); err != nil || m.Enclave != payments || m.Version != 2 || agent.EnclaveID != payments {
		t.Fatalf("after the move: %+v, agent %+v, %v", m, agent, err)
	}
	if code, body := adminCall(s, http.MethodPost, "/api/v1/tenancy/enclaves/groups", map[string]any{"enclave": "payments", "groups": []string{"pay-dev"}}); code != http.StatusOK {
		t.Fatalf("groups: %d %s", code, body)
	}
	if code, body := adminCall(s, http.MethodPost, "/api/v1/tenancy/enclaves", map[string]any{"name": "trading", "groups": []string{"pay-dev"}}); code != http.StatusBadRequest {
		t.Fatalf("one group, two enclaves: %d %s", code, body)
	}
	if code, body := adminCall(s, http.MethodGet, "/api/v1/tenancy", nil); code != http.StatusOK || !strings.Contains(body, "pay-dev") || !strings.Contains(body, payments) || strings.Contains(body, "trading") {
		t.Fatalf("list: %d %s", code, body)
	}
}
