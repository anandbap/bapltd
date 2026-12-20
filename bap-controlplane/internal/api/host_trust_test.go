package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bap-controlplane/internal/policy"
)

func TestHostMustBeOnTrustedNetwork(t *testing.T) {
	s, agent, _ := oauthFixture(t)
	agent.PublicKey = "" // an unbound credential, so the key proof does not answer first
	token, _, err := s.minter.MintWorkstationSession(agent, "hash")
	if err != nil {
		t.Fatal(err)
	}
	trust := func(h *policy.HostTrust) {
		t.Helper()
		if _, err := s.policyStore.SetGrantRules(policy.GrantRules{HostTrust: h}); err != nil {
			t.Fatal(err)
		}
	}
	// Whether the call got past the network check: a body-less register call is refused for other reasons.
	refusedByNetwork := func(remote, forwarded string) bool {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/instances/register", strings.NewReader(`{}`))
		r.RemoteAddr = remote
		r.Header.Set("Authorization", "Bearer "+token)
		if forwarded != "" {
			r.Header.Set("X-Forwarded-For", forwarded)
		}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w.Code == http.StatusForbidden && strings.Contains(w.Body.String(), "trusted network")
	}

	trust(nil)
	if refusedByNetwork("203.0.113.9:5000", "") {
		t.Fatal("refused with no network setting")
	}

	trust(&policy.HostTrust{Enforce: false, Networks: []string{"10.0.0.0/8"}})
	if refusedByNetwork("203.0.113.9:5000", "") {
		t.Fatal("refused while the check is off")
	}

	trust(&policy.HostTrust{Enforce: true, Networks: []string{"10.0.0.0/8"}, Proxies: []string{"192.168.1.1"}})
	for name, c := range map[string]struct {
		remote, forwarded string
		refused           bool
	}{
		"inside":                      {"10.4.5.6:1", "", false},
		"outside":                     {"203.0.113.9:1", "", true},
		"outside claiming to be 10.x": {"203.0.113.9:1", "10.1.1.1", true},
		"proxy forwards an insider":   {"192.168.1.1:1", "10.1.1.1", false},
		"proxy forwards an outsider":  {"192.168.1.1:1", "203.0.113.9", true},
		"insider hides behind chain":  {"192.168.1.1:1", "10.1.1.1, 203.0.113.9", true},
		"proxy sends nonsense":        {"192.168.1.1:1", "not-an-address", true},
		"proxy sends nothing":         {"192.168.1.1:1", "", true},
	} {
		if got := refusedByNetwork(c.remote, c.forwarded); got != c.refused {
			t.Errorf("%s: refused=%v, want %v", name, got, c.refused)
		}
	}
}

func TestHostTrustSettingsAreChecked(t *testing.T) {
	store := policy.NewStore("", "")
	set := func(h *policy.HostTrust) error {
		_, err := store.SetGrantRules(policy.GrantRules{HostTrust: h})
		return err
	}
	if err := set(&policy.HostTrust{Enforce: true}); err == nil {
		t.Error("refusing everything but no network accepted: every workstation would be locked out")
	}
	if err := set(&policy.HostTrust{Networks: []string{"ten"}}); err == nil {
		t.Error("a bad range accepted")
	}
	if err := set(&policy.HostTrust{Enforce: true, Networks: []string{"10.1.2.3/8", "10.0.0.0/8", "192.0.2.7"}}); err != nil {
		t.Fatal(err)
	}
	got := store.GrantRules().HostTrust
	if len(got.Networks) != 2 || got.Networks[0] != "10.0.0.0/8" || got.Networks[1] != "192.0.2.7/32" {
		t.Errorf("ranges not cleaned: %v", got.Networks)
	}
	// Editing the rules alone must not switch the network check off.
	if _, err := store.SetGrantRules(policy.GrantRules{Enforce: true}); err != nil {
		t.Fatal(err)
	}
	if h := store.GrantRules().HostTrust; h == nil || !h.Enforce {
		t.Error("the network setting was lost by an update that left it out")
	}
}
