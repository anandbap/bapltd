package jose

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"strings"
	"testing"
	"time"
)

// RFC 9964 Appendix A.1: the ML-DSA-65 key of the all-zero seed.
func rfc9964Key(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, mldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestRFC9964Key(t *testing.T) {
	jwk, err := PublicJWK(rfc9964Key(t).Public())
	if err != nil {
		t.Fatal(err)
	}
	if jwk.Kty != "AKP" || jwk.Alg != AlgMLDSA65 || jwk.Crv != "" || jwk.X != "" {
		t.Fatalf("jwk = %+v", jwk)
	}
	if !strings.HasPrefix(jwk.Pub, "QksvJn5Y1bO0TXGs_Gpla7JpUNV8YdsciAvPof6rRD8JQquL2619cIq7w1YH") ||
		!strings.HasSuffix(jwk.Pub, "JlcFKLUr5AU_kxMULeUysWWtSGJ9mpxBvsyW1Juo") {
		t.Fatalf("pub does not match the RFC: %s", jwk.Pub)
	}
	if jwk.Kid != "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM" {
		t.Fatalf("thumbprint = %s", jwk.Kid)
	}
}

func TestMLDSASignAndVerify(t *testing.T) {
	key := rfc9964Key(t)
	jwk, err := PublicJWK(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	token, err := Sign(key, map[string]any{"kid": jwk.Kid}, []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	j, err := Parse(token)
	if err != nil {
		t.Fatal(err)
	}
	if j.HeaderString("alg") != AlgMLDSA65 {
		t.Fatalf("alg = %s", j.HeaderString("alg"))
	}
	if _, err := j.VerifyWithSet(JWKS{Keys: []JWK{jwk}}); err != nil {
		t.Fatal(err)
	}
	// The context string is empty, as RFC 9964 section 5 requires.
	if err := mldsa.Verify(key.PublicKey(), j.signingInput, j.signature, nil); err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	other, err := Parse(parts[0] + "." + b64.EncodeToString([]byte(`{"a":2}`)) + "." + parts[2])
	if err != nil {
		t.Fatal(err)
	}
	if other.Verify(key.Public()) == nil {
		t.Fatal("changed payload accepted")
	}
}

// The trusted key decides the algorithm, in both directions.
func TestMLDSAAlgorithmConfusion(t *testing.T) {
	pq, ed := rfc9964Key(t), rfc8037Key(t)
	pqToken, err := Sign(pq, nil, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	edToken, err := Sign(ed, nil, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	j, _ := Parse(pqToken)
	if j.Verify(ed.Public().(ed25519.PublicKey)) == nil {
		t.Fatal("ML-DSA token accepted by an Ed25519 key")
	}
	j, _ = Parse(edToken)
	if j.Verify(pq.Public()) == nil {
		t.Fatal("Ed25519 token accepted by an ML-DSA key")
	}
}

func TestMLDSARefusals(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA87()} {
		key, err := mldsa.GenerateKey(params)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := PublicJWK(key.Public()); err == nil {
			t.Errorf("%s: PublicJWK accepted", params)
		}
		if _, err := Sign(key, nil, []byte(`{}`)); err == nil {
			t.Errorf("%s: Sign accepted", params)
		}
	}
	jwk, err := PublicJWK(rfc9964Key(t).Public())
	if err != nil {
		t.Fatal(err)
	}
	noAlg := jwk
	noAlg.Alg = ""
	if _, err := noAlg.PublicKey(); err == nil {
		t.Error("AKP key without alg accepted")
	}
	short := jwk
	short.Pub = jwk.Pub[:100]
	if _, err := short.Thumbprint(); err == nil {
		t.Error("truncated AKP key accepted")
	}
}

// No algorithm name is registered for ML-DSA in HTTP message signatures.
func TestMessageSignatureRefusesMLDSA(t *testing.T) {
	key := rfc9964Key(t)
	now := time.Unix(1796000000, 0)
	if _, _, err := SignRequest(key, "k", "POST", "https://gw.example.com/api/x", nil, []string{"@method"}, now); err == nil {
		t.Fatal("SignRequest accepted an ML-DSA key")
	}
	if _, err := SigAlg(key.Public()); err == nil {
		t.Fatal("SigAlg named an ML-DSA algorithm")
	}
}

// DPoP proof keys stay classical until the workstation key moves.
func TestDPoPRefusesMLDSA(t *testing.T) {
	key := rfc9964Key(t)
	now := time.Unix(1796000000, 0)
	const uri = "https://gw.example.com/api/x"
	if _, err := NewDPoP(key, "POST", uri, "", now); err == nil {
		t.Fatal("NewDPoP made an ML-DSA proof")
	}
	jwk, err := PublicJWK(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	proof, err := SignJSON(key, map[string]any{"typ": TypDPoP, "jwk": jwk},
		DPoPClaims{Jti: "0123456789abcdef", Htm: "POST", Htu: uri, Iat: now.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyDPoP(proof, "POST", uri, "", "", now, time.Minute); err == nil || !strings.Contains(err.Error(), "ML-DSA") {
		t.Fatalf("ML-DSA proof: %v", err)
	}
}
