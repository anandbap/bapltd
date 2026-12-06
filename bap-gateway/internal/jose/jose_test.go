package jose

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// RFC 8037 Appendix A test key.
func rfc8037Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	d, err := base64.RawURLEncoding.DecodeString("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A")
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.NewKeyFromSeed(d)
}

func TestRFC8037Vectors(t *testing.T) {
	key := rfc8037Key(t)
	jwk, err := PublicJWK(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	if jwk.X != "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo" {
		t.Fatalf("x = %s", jwk.X)
	}
	// RFC 8037 A.3
	if jwk.Kid != "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k" {
		t.Fatalf("thumbprint = %s", jwk.Kid)
	}
	// RFC 8037 A.4
	got, err := Sign(key, nil, []byte("Example of Ed25519 signing"))
	if err != nil {
		t.Fatal(err)
	}
	want := "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc.hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
	if got != want {
		t.Fatalf("JWS = %s", got)
	}
	j, err := Parse(got)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Verify(key.Public()); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRejectsAlgorithmSwitch(t *testing.T) {
	key := rfc8037Key(t)
	tok, _ := Sign(key, nil, []byte("x"))
	parts := strings.Split(tok, ".")
	for _, alg := range []string{"none", "HS256", "ES256"} {
		h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"` + alg + `"}`))
		j, err := Parse(h + "." + parts[1] + "." + parts[2])
		if err != nil {
			t.Fatal(err)
		}
		if err := j.Verify(key.Public()); err == nil {
			t.Fatalf("alg %s accepted", alg)
		}
	}
}

func TestES256RoundTripAndThumbprint(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tok, err := SignJSON(key, map[string]any{"typ": TypAccessToken}, map[string]string{"a": "b"})
	if err != nil {
		t.Fatal(err)
	}
	j, _ := Parse(tok)
	if err := j.Verify(&key.PublicKey); err != nil {
		t.Fatal(err)
	}
	jwk, _ := PublicJWK(&key.PublicKey)
	pub, err := jwk.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if !key.PublicKey.Equal(pub) {
		t.Fatal("EC JWK round trip changed the key")
	}
	if _, err := j.VerifyWithSet(JWKS{Keys: []JWK{jwk}}); err == nil {
		t.Fatal("token without kid verified against a set")
	}
}

func TestDPoP(t *testing.T) {
	key := rfc8037Key(t)
	now := time.Now()
	token := "access-token"
	jwk, _ := PublicJWK(key.Public())
	proof, err := NewDPoP(key, "post", "HTTPS://GW.example.com:443/api/x?y=1#f", token, now)
	if err != nil {
		t.Fatal(err)
	}
	r, err := VerifyDPoP(proof, "POST", "https://gw.example.com/api/x", token, jwk.Kid, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if r.JKT != jwk.Kid || r.Claims.Htu != "https://gw.example.com/api/x" {
		t.Fatalf("unexpected result %+v", r)
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	otherJWK, _ := PublicJWK(other.Public())
	cases := map[string]func() error{
		"method": func() error {
			_, e := VerifyDPoP(proof, "GET", "https://gw.example.com/api/x", token, jwk.Kid, now, time.Minute)
			return e
		},
		"url": func() error {
			_, e := VerifyDPoP(proof, "POST", "https://gw.example.com/api/z", token, jwk.Kid, now, time.Minute)
			return e
		},
		"token": func() error {
			_, e := VerifyDPoP(proof, "POST", "https://gw.example.com/api/x", "other", jwk.Kid, now, time.Minute)
			return e
		},
		"jkt": func() error {
			_, e := VerifyDPoP(proof, "POST", "https://gw.example.com/api/x", token, otherJWK.Kid, now, time.Minute)
			return e
		},
		"stale": func() error {
			_, e := VerifyDPoP(proof, "POST", "https://gw.example.com/api/x", token, jwk.Kid, now.Add(2*time.Minute), time.Minute)
			return e
		},
		"empty": func() error {
			_, e := VerifyDPoP("", "POST", "https://gw.example.com/api/x", token, jwk.Kid, now, time.Minute)
			return e
		},
	}
	for name, fn := range cases {
		if fn() == nil {
			t.Errorf("%s: mismatching proof accepted", name)
		}
	}
	// A proof signed by another key but carrying this key's jwk must fail.
	forged, _ := NewDPoP(other, "POST", "https://gw.example.com/api/x", token, now)
	j, _ := Parse(forged)
	j.Header["jwk"] = map[string]string{"kty": "OKP", "crv": "Ed25519", "x": jwk.X}
	hj, _ := json.Marshal(j.Header)
	p := strings.Split(forged, ".")
	if _, err := VerifyDPoP(base64.RawURLEncoding.EncodeToString(hj)+"."+p[1]+"."+p[2], "POST", "https://gw.example.com/api/x", token, jwk.Kid, now, time.Minute); err == nil {
		t.Fatal("proof with a swapped jwk accepted")
	}
}

// Pinned vector: every copy of this package must produce exactly this
// signature base and signature (Ed25519 is deterministic).
func TestMessageSignatureVector(t *testing.T) {
	key := rfc8037Key(t)
	h := http.Header{}
	body := []byte(`{"amount":10}`)
	h.Set("Content-Digest", ContentDigest(body))
	h.Set("Authorization", "DPoP tok")
	components := []string{"@method", "@target-uri", "authorization", "content-digest"}
	created := time.Unix(1796000000, 0)
	input, sig, err := SignRequest(key, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", "post", "https://gw.example.com/api/v1/core-banking/transfer?x=1", h, components, created)
	if err != nil {
		t.Fatal(err)
	}
	wantInput := `sig1=("@method" "@target-uri" "authorization" "content-digest");created=1796000000;keyid="kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";alg="ed25519"`
	if input != wantInput {
		t.Fatalf("Signature-Input = %s", input)
	}
	wantDigest := "sha-256=:qLiLgv6QoWBI64hR/jgkBTlc05Xa+qfKm+kOwA+Cpys=:"
	if h.Get("Content-Digest") != wantDigest {
		t.Fatalf("Content-Digest = %s", h.Get("Content-Digest"))
	}
	if sig != "sig1=:xp1bVivizVkJsuwcjBo3LfHnsTFBtRsz3FWVIriGcAu8P8YmdUcA1Jgfh0Eg3rwjaYKOd3MKr/RVo7Ue+V85Ag==:" {
		t.Fatalf("Signature = %s", sig)
	}
	h.Set("Signature-Input", input)
	h.Set("Signature", sig)
	if _, err := VerifyRequest(key.Public(), "POST", "https://gw.example.com/api/v1/core-banking/transfer?x=1", h, []string{"@method", "content-digest"}, created, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := CheckContentDigest(h.Get("Content-Digest"), body); err != nil {
		t.Fatal(err)
	}
	if err := CheckContentDigest(h.Get("Content-Digest"), []byte(`{"amount":99}`)); err == nil {
		t.Fatal("changed body accepted")
	}
	if _, err := VerifyRequest(key.Public(), "POST", "https://gw.example.com/api/v1/core-banking/other", h, nil, created, time.Minute); err == nil {
		t.Fatal("signature accepted for another target")
	}
	if _, err := VerifyRequest(key.Public(), "POST", "https://gw.example.com/api/v1/core-banking/transfer?x=1", h, []string{"x-bap-target-url"}, created, time.Minute); err == nil {
		t.Fatal("missing required component accepted")
	}
	h2 := h.Clone()
	h2.Set("Authorization", "DPoP other")
	if _, err := VerifyRequest(key.Public(), "POST", "https://gw.example.com/api/v1/core-banking/transfer?x=1", h2, nil, created, time.Minute); err == nil {
		t.Fatal("changed covered header accepted")
	}
	if !bytes.Contains([]byte(sig), []byte("sig1=:")) {
		t.Fatal("bad signature label")
	}
}
