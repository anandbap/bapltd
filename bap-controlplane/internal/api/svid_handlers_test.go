package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/spiffeid"
	"bap-controlplane/internal/svid"
	"bap-controlplane/pkg/jose"
)

func svidRequest(s *Server, proof, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/api/v1/svid/jwt", strings.NewReader(body))
	if proof != "" {
		r.Header.Set("Authorization", "Bearer "+proof)
	}
	s.Handler().ServeHTTP(w, r)
	return w
}

func fetchBundle(t testing.TB, s *Server) jose.JWKS {
	t.Helper()
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/.well-known/spiffe-bundle.json", nil))
	if w.Code != 200 {
		t.Fatalf("bundle: %d %s", w.Code, w.Body.String())
	}
	var b jose.JWKS
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	return b
}

// The whole path: a workstation asks, the token comes back, and it verifies against the published bundle
// for each algorithm, with the subject being the workstation's own ID.
func TestAWorkstationGetsAnSVIDOfItsOwnIdentity(t *testing.T) {
	s := setupTestServer()
	proof := recoveryProof(t, s, "machine-7")
	bundle := fetchBundle(t, s)
	td := s.registry.TrustDomain()

	for _, alg := range []string{"", "ES256", "EdDSA", "ML-DSA-65"} {
		body := `{"audience":["https://gateway.example"]`
		if alg != "" {
			body += `,"alg":"` + alg + `"`
		}
		w := svidRequest(s, proof, body+`}`)
		if alg == "ML-DSA-65" && w.Code == 400 {
			continue // a build without ML-DSA says so
		}
		if w.Code != 200 {
			t.Fatalf("%q: %d %s", alg, w.Code, w.Body.String())
		}
		var out struct {
			SVID     string `json:"svid"`
			SPIFFEID string `json:"spiffe_id"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		claims, err := svid.Verify(out.SVID, bundle, "https://gateway.example", td, time.Now())
		if err != nil {
			t.Fatalf("%q: %v", alg, err)
		}
		if want := spiffeid.Workstation(td, "machine-7"); claims.Sub != want || out.SPIFFEID != want {
			t.Fatalf("%q: subject %q, want %q", alg, claims.Sub, want)
		}
	}
}

func TestSVIDRequestsAreRefusedWhenTheyShouldBe(t *testing.T) {
	s := setupTestServer()
	proof := recoveryProof(t, s, "machine-7")
	cases := []struct {
		name, proof, body string
		want              int
	}{
		{"no credential", "", `{"audience":["a"]}`, 401},
		{"a bad credential", "not-a-token", `{"audience":["a"]}`, 401},
		{"no audience", proof, `{}`, 400},
		{"an unknown algorithm", proof, `{"audience":["a"],"alg":"HS256"}`, 400},
		// A caller cannot ask to be someone else.
		{"a subject in the request", proof, `{"audience":["a"],"subject":"spiffe://bap.internal/workstation/x"}`, 400},
		{"not JSON", proof, `audience=a`, 400},
	}
	for _, c := range cases {
		if w := svidRequest(s, c.proof, c.body); w.Code != c.want {
			t.Errorf("%s: %d, want %d (%s)", c.name, w.Code, c.want, w.Body.String())
		}
	}
	// Only POST issues.
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/api/v1/svid/jwt", nil))
	if w.Code != 405 {
		t.Errorf("GET: %d", w.Code)
	}
}

// A grant key must never verify an SVID, and an SVID key must never appear in the grant key set.
func TestSVIDKeysAndGrantKeysAreSeparate(t *testing.T) {
	s := setupTestServer()
	svidKids := map[string]bool{}
	for _, k := range fetchBundle(t, s).Keys {
		svidKids[k.Kid] = true
		if k.Use != svid.KeyUse {
			t.Errorf("bundle key %s has use %q", k.Alg, k.Use)
		}
	}
	for _, k := range s.minter.JWKS().Keys {
		if svidKids[k.Kid] {
			t.Errorf("grant key %s is also an SVID key", k.Alg)
		}
	}
}

func BenchmarkSVIDIssue(b *testing.B) {
	s := setupTestServer()
	proof := recoveryProof(b, s, "machine-7")
	for _, alg := range []string{"ES256", "EdDSA", "ML-DSA-65"} {
		b.Run(alg, func(b *testing.B) {
			body := `{"audience":["https://gateway.example"],"alg":"` + alg + `"}`
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if w := svidRequest(s, proof, body); w.Code != 200 {
					b.Skipf("%s unavailable: %d", alg, w.Code)
				}
			}
		})
	}
}
