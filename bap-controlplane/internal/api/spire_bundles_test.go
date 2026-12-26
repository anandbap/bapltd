package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/svid"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

func pbField(n int, v []byte) []byte {
	out := binary.AppendUvarint([]byte{byte(n<<3 | 2)}, uint64(len(v)))
	return append(out, v...)
}

// fakeBundleAPI is a Workload API that serves whatever keys() returns for corp.test.
func fakeBundleAPI(t *testing.T, keys func() []jose.JWK) (addr string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Stands in for the unix socket. The real one is covered by TestSPIRELive.
	previous := dialWorkloadSocket
	dialWorkloadSocket = func(string) (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) }
	t.Cleanup(func() { dialWorkloadSocket = previous })
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{Protocols: protocols, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/SpiffeWorkloadAPI/FetchJWTBundles" || r.Header.Get("workload.spiffe.io") != "true" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		jwks, _ := json.Marshal(jose.JWKS{Keys: keys()})
		entry := append(pbField(1, []byte("spiffe://corp.test")), pbField(2, jwks)...)
		msg := pbField(1, entry)
		w.Header().Set("Content-Type", "application/grpc")
		_, _ = w.Write(append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(msg))), msg...))
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", "0")
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return "unix:/fake", func() { srv.Close() }
}

// workloadKey is a signing key and its public JWK as SPIRE's JWT bundle carries it: without "use".
func workloadKey(t *testing.T) (func(sub, aud string) string, jose.JWK) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := jose.PublicJWK(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	jwk.Use = ""
	return func(sub, aud string) string {
		now := time.Now()
		token, err := jose.SignJSON(key, map[string]any{"typ": "JWT", "kid": jwk.Kid}, svid.Claims{
			Sub: sub, Aud: []string{aud}, Iat: now.Unix(), Exp: now.Add(5 * time.Minute).Unix()})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}, jwk
}

func TestSPIREBundlesFollowKeyRotation(t *testing.T) {
	oldSign, oldKey := workloadKey(t)
	newSign, newKey := workloadKey(t)
	current := []jose.JWK{oldKey}
	addr, stop := fakeBundleAPI(t, func() []jose.JWK { return current })
	s := setupTestServer()

	verifies := func(sign func(string, string) string) bool {
		bundle, ok := s.federatedBundleFor("corp.test")
		if !ok {
			return false
		}
		_, err := svid.VerifyFederated(sign("spiffe://corp.test/a", "aud"), bundle, "aud", "corp.test", time.Now())
		return err == nil
	}
	refresh := func() error { return s.refreshSPIREBundles(context.Background(), addr) }

	if err := refresh(); err != nil {
		t.Fatal(err)
	}
	if !verifies(oldSign) || verifies(newSign) {
		t.Fatal("want only the old key")
	}
	current = []jose.JWK{newKey}
	if err := refresh(); err != nil {
		t.Fatal(err)
	}
	if !verifies(newSign) || verifies(oldSign) {
		t.Fatal("want only the new key after rotation")
	}

	stop()
	if refresh() == nil {
		t.Fatal("a refresh with SPIRE down succeeded")
	}
	if !verifies(newSign) {
		t.Fatal("a short outage dropped the last good keys")
	}
	s.liveAt = time.Now().Add(-maxBundleAge - time.Second)
	if verifies(newSign) {
		t.Fatal("keys are still trusted long after SPIRE stopped answering")
	}
}

// exchangeSVID asks for a grant with a JWT-SVID and a new proof key.
// approveFederated does what an admin does before a listed workload gets grants.
func approveFederated(t *testing.T, s *Server, spiffeID string) {
	t.Helper()
	td, _, _ := strings.Cut(strings.TrimPrefix(spiffeID, "spiffe://"), "/")
	approveProgram(t, s, "federated-"+td, federatedFingerprint(spiffeID))
}

func exchangeSVID(t *testing.T, s *Server, subject string) *httptest.ResponseRecorder {
	t.Helper()
	return exchangeAs(t, s, subject, proofKey(t), ordersRead, "")
}

const ordersRead = `[{"type":"urn:bap:operation:v1","actions":["orders:read"],"identifier":"/orders/1"}]`

func proofKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func exchangeAs(t *testing.T, s *Server, subject string, key ed25519.PrivateKey, details, scope string) *httptest.ResponseRecorder {
	t.Helper()
	dpop, err := jose.NewDPoP(key, http.MethodPost, s.minter.Issuer()+"/oauth2/token", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"grant_type":            {types.RFC8693GrantTypeTokenExchange},
		"subject_token":         {subject},
		"subject_token_type":    {tokenTypeJWT},
		"resource":              {"urn:bap:gateway"},
		"authorization_details": {details},
		"scope":                 {scope},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", dpop)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	return w
}

// TestSPIRELive runs inside perf/spire's agent container, against its real Workload API. The two
// SVIDs are the ones bapedge's own client fetched for two launches.
func TestSPIRELive(t *testing.T) {
	socket := os.Getenv("SPIFFE_ENDPOINT_SOCKET")
	svids := strings.Fields(os.Getenv("BAP_SPIRE_LAUNCH_SVIDS"))
	if socket == "" || len(svids) != 2 {
		if os.Getenv("BAP_REQUIRE_SPIRE") == "1" {
			t.Fatal("BAP_REQUIRE_SPIRE=1 but no socket and two launch SVIDs were provided")
		}
		t.Skip("no SPIRE; run perf/spire/run.sh")
	}
	const id = "spiffe://spire.test/ns/ci/sa/payments-worker"
	t.Setenv("BAP_SPIRE_AGENTS", `{"`+id+`":"billing"}`)
	s := durableFixture(t, t.TempDir())
	if err := s.refreshSPIREBundles(context.Background(), socket); err != nil {
		t.Fatal(err)
	}
	if w := exchangeSVID(t, s, svids[0]); w.Code != http.StatusForbidden {
		t.Fatalf("an unlisted SPIFFE ID got %d: %s", w.Code, w.Body.String())
	}
	t.Setenv("BAP_SPIFFE_GRANT_IDS", id)
	approveFederated(t, s, id)
	if w := exchangeSVID(t, s, svids[0]); w.Code != http.StatusOK {
		t.Fatalf("a listed SPIFFE ID got %d: %s", w.Code, w.Body.String())
	}
	// Two launches in a row are both attested: neither got the other's cached SVID.
	for i, token := range svids {
		got, err := s.attestedBy(token, "billing")
		if err != nil || got != id {
			t.Fatalf("launch %d: %q %v", i+1, got, err)
		}
	}
}

func TestSPIFFEGrantAllowlist(t *testing.T) {
	sign, key := workloadKey(t)
	const listed, unlisted = "spiffe://corp.test/listed", "spiffe://corp.test/unlisted"
	key.Use = svid.KeyUse

	for name, c := range map[string]struct {
		static, live bool
		list         string
		sub          string
		want         bool
	}{
		"static, no list":      {static: true, sub: unlisted},
		"static, listed":       {static: true, list: listed, sub: listed, want: true},
		"static, unlisted":     {static: true, list: listed, sub: unlisted},
		"from SPIRE, no list":  {live: true, sub: listed},
		"from SPIRE, listed":   {live: true, list: "spiffe://x/y, " + listed, sub: listed, want: true},
		"from SPIRE, unlisted": {live: true, list: listed, sub: unlisted},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("BAP_SPIFFE_GRANT_IDS", c.list)
			s := durableFixture(t, t.TempDir())
			bundles := map[string]jose.JWKS{"corp.test": {Keys: []jose.JWK{key}}}
			if c.static {
				s.SetFederatedBundles(bundles)
			}
			if c.live {
				s.liveBundles, s.liveAt = bundles, time.Now()
			}
			approveFederated(t, s, c.sub) // so a refusal here is the list's
			w := exchangeSVID(t, s, sign(c.sub, s.minter.Issuer()))
			if got := w.Code == http.StatusOK; got != c.want {
				t.Fatalf("status %d: %s", w.Code, w.Body.String())
			}
		})
	}
}
