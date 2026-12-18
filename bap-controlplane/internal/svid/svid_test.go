package svid

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/spiffeid"
	"bap-controlplane/pkg/jose"
)

const (
	td  = "bap.internal"
	aud = "https://gateway.example"
)

var now = time.Unix(1_800_000_000, 0)

func subject() string { return spiffeid.Workstation(td, "wkstn-1") }

func newIssuer(t *testing.T, secret string) *Issuer {
	t.Helper()
	i, err := NewIssuer(secret)
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// Every algorithm the issuer offers yields a token that verifies against the published bundle.
func TestEveryAlgorithmIssuesATokenThatVerifies(t *testing.T) {
	i := newIssuer(t, "secret-one")
	algs := i.Algorithms()
	if len(algs) < 2 || algs[0] != jose.AlgES256 || algs[1] != jose.AlgEdDSA {
		t.Fatalf("ES256 and EdDSA must always be offered, got %v", algs)
	}
	for _, alg := range algs {
		tok, c, err := i.Issue(subject(), []string{aud}, alg, now)
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		got, err := Verify(tok, i.Bundle(), aud, td, now.Add(time.Second))
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if got.Sub != subject() || got.Jti == "" || got.Jti != c.Jti {
			t.Fatalf("%s: wrong claims %+v", alg, got)
		}
		jws, _ := jose.Parse(tok)
		if jws.HeaderString("alg") != alg || jws.HeaderString("typ") != "JWT" {
			t.Fatalf("%s: header %v", alg, jws.Header)
		}
	}
}

func TestTheDefaultAlgorithmIsES256(t *testing.T) {
	i := newIssuer(t, "s")
	tok, _, err := i.Issue(subject(), []string{aud}, "", now)
	if err != nil {
		t.Fatal(err)
	}
	if jws, _ := jose.Parse(tok); jws.HeaderString("alg") != jose.AlgES256 {
		t.Fatalf("alg %q", jws.HeaderString("alg"))
	}
}

func TestRefusals(t *testing.T) {
	i := newIssuer(t, "secret-one")
	other := newIssuer(t, "secret-two")
	tok, _, _ := i.Issue(subject(), []string{aud, "https://other.example"}, "ES256", now)
	ok := func(token string, bundle jose.JWKS, audience, domain string, at time.Time) error {
		_, err := Verify(token, bundle, audience, domain, at)
		return err
	}

	if err := ok(tok, i.Bundle(), aud, td, now); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	if err := ok(tok, i.Bundle(), "https://other.example", td, now); err != nil {
		t.Fatalf("a token may name several audiences: %v", err)
	}
	cases := []struct {
		name string
		err  error
	}{
		{"wrong audience", ok(tok, i.Bundle(), "https://elsewhere.example", td, now)},
		{"expired", ok(tok, i.Bundle(), aud, td, now.Add(TTL))},
		{"issued in the future", ok(tok, i.Bundle(), aud, td, now.Add(-time.Hour))},
		{"another issuer's keys", ok(tok, other.Bundle(), aud, td, now)},
		{"another trust domain", ok(tok, i.Bundle(), aud, "other.example", now)},
		{"no audience asked", ok(tok, i.Bundle(), "", td, now)},
		{"not a token", ok("garbage", i.Bundle(), aud, td, now)},
	}
	for _, c := range cases {
		if c.err == nil {
			t.Errorf("%s was accepted", c.name)
		}
	}
}

func TestATamperedTokenIsRefused(t *testing.T) {
	i := newIssuer(t, "s")
	for _, alg := range i.Algorithms() {
		tok, _, _ := i.Issue(subject(), []string{aud}, alg, now)
		parts := strings.Split(tok, ".")
		var claims map[string]any
		raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
		_ = json.Unmarshal(raw, &claims)
		claims["sub"] = spiffeid.Workstation(td, "someone-else")
		forged, _ := json.Marshal(claims)
		parts[1] = base64.RawURLEncoding.EncodeToString(forged)
		if _, err := Verify(strings.Join(parts, "."), i.Bundle(), aud, td, now); err == nil {
			t.Errorf("%s: a token with a changed subject was accepted", alg)
		}
	}
}

// A token cannot pick a weaker algorithm than its key implies, nor "none".
func TestAlgorithmConfusionIsRefused(t *testing.T) {
	i := newIssuer(t, "s")
	tok, _, _ := i.Issue(subject(), []string{aud}, "ES256", now)
	parts := strings.Split(tok, ".")
	for _, alg := range []string{"none", "HS256", "EdDSA"} {
		h, _ := base64.RawURLEncoding.DecodeString(parts[0])
		var hdr map[string]any
		_ = json.Unmarshal(h, &hdr)
		hdr["alg"] = alg
		nh, _ := json.Marshal(hdr)
		forged := base64.RawURLEncoding.EncodeToString(nh) + "." + parts[1] + "." + parts[2]
		if _, err := Verify(forged, i.Bundle(), aud, td, now); err == nil {
			t.Errorf("alg %q was accepted for an ES256 key", alg)
		}
	}
}

// A key in the set that is not marked as an SVID key must never verify an SVID, even with a valid
// signature: that is what keeps grant keys and SVID keys apart.
func TestOnlyKeysMarkedAsSVIDKeysVerify(t *testing.T) {
	i := newIssuer(t, "s")
	tok, _, _ := i.Issue(subject(), []string{aud}, "EdDSA", now)
	set := i.Bundle()
	for k := range set.Keys {
		set.Keys[k].Use = "sig"
	}
	if _, err := Verify(tok, set, aud, td, now); err == nil {
		t.Fatal("a key not marked jwt-svid verified an SVID")
	}
}

// A token signed by a key that is not in the bundle, even by a valid SPIFFE-looking issuer, has no kid match.
func TestATokenFromAForeignKeyIsRefused(t *testing.T) {
	i := newIssuer(t, "s")
	_, priv, _ := ed25519.GenerateKey(nil)
	jwk, _ := jose.PublicJWK(priv.Public())
	tok, _ := jose.SignJSON(priv, map[string]any{"typ": "JWT", "kid": jwk.Kid},
		Claims{Sub: subject(), Aud: []string{aud}, Iat: now.Unix(), Exp: now.Add(TTL).Unix()})
	if _, err := Verify(tok, i.Bundle(), aud, td, now); err == nil {
		t.Fatal("a foreign key's token was accepted")
	}
}

func TestLifetimeAndSubjectLimits(t *testing.T) {
	i := newIssuer(t, "s")
	sign := func(c Claims) string {
		tok, _ := jose.SignJSON(i.keys[jose.AlgES256].signer, map[string]any{"typ": "JWT", "kid": i.keys[jose.AlgES256].jwk.Kid}, c)
		return tok
	}
	long := sign(Claims{Sub: subject(), Aud: []string{aud}, Iat: now.Unix(), Exp: now.Add(48 * time.Hour).Unix()})
	if _, err := Verify(long, i.Bundle(), aud, td, now); err == nil {
		t.Error("a two-day token was accepted")
	}
	noExp := sign(Claims{Sub: subject(), Aud: []string{aud}})
	if _, err := Verify(noExp, i.Bundle(), aud, td, now); err == nil {
		t.Error("a token with no expiry was accepted")
	}
	notID := sign(Claims{Sub: "alice", Aud: []string{aud}, Iat: now.Unix(), Exp: now.Add(TTL).Unix()})
	if _, err := Verify(notID, i.Bundle(), aud, td, now); err == nil {
		t.Error("a subject that is not a SPIFFE ID was accepted")
	}
}

func TestIssueRefusesBadInput(t *testing.T) {
	i := newIssuer(t, "s")
	if _, _, err := i.Issue("not-an-id", []string{aud}, "", now); err == nil {
		t.Error("a subject that is not a SPIFFE ID was signed")
	}
	if _, _, err := i.Issue(subject(), nil, "", now); err == nil {
		t.Error("a token with no audience was signed")
	}
	if _, _, err := i.Issue(subject(), []string{""}, "", now); err == nil {
		t.Error("an empty audience was signed")
	}
	if _, _, err := i.Issue(subject(), make([]string, 9), "", now); err == nil {
		t.Error("nine audiences were signed")
	}
	if _, _, err := i.Issue(subject(), []string{aud}, "HS256", now); err == nil {
		t.Error("an unknown algorithm was accepted")
	}
	if _, err := NewIssuer(""); err == nil {
		t.Error("an issuer was made from no secret")
	}
}

// Keys come from the secret and from nothing else, so a restart or a second replica agrees.
func TestKeysAreDeterministicAndSeparate(t *testing.T) {
	a, b, c := newIssuer(t, "same"), newIssuer(t, "same"), newIssuer(t, "different")
	if len(a.Bundle().Keys) != len(b.Bundle().Keys) {
		t.Fatal("key counts differ")
	}
	seen := map[string]bool{}
	for k, key := range a.Bundle().Keys {
		if key.Kid != b.Bundle().Keys[k].Kid {
			t.Errorf("%s: the same secret gave different keys", key.Alg)
		}
		if key.Kid == c.Bundle().Keys[k].Kid {
			t.Errorf("%s: different secrets gave the same key", key.Alg)
		}
		if seen[key.Kid] || key.Use != KeyUse {
			t.Errorf("%s: kid reused or use wrong (%q)", key.Alg, key.Use)
		}
		seen[key.Kid] = true
	}
}

func BenchmarkIssueAndVerify(b *testing.B) {
	i, err := NewIssuer("benchmark-secret")
	if err != nil {
		b.Fatal(err)
	}
	bundle := i.Bundle()
	for _, alg := range i.Algorithms() {
		b.Run("issue/"+alg, func(b *testing.B) {
			b.ReportAllocs()
			for n := 0; n < b.N; n++ {
				if _, _, err := i.Issue(subject(), []string{aud}, alg, now); err != nil {
					b.Fatal(err)
				}
			}
		})
		tok, _, _ := i.Issue(subject(), []string{aud}, alg, now)
		b.Run("verify/"+alg, func(b *testing.B) {
			b.ReportAllocs()
			for n := 0; n < b.N; n++ {
				if _, err := Verify(tok, bundle, aud, td, now); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
