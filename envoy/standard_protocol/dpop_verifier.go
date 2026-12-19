// Standalone Envoy ext_authz verifier for BAP DPoP proofs (RFC 9449 + RFC 7638).
// Zero BAP imports: uses only the Go standard library.
//
// Envoy's built-in jwt_authn filter already verified the RFC 9068 grant JWT signature,
// iss, aud, exp, and nbf via /.well-known/jwks.json and forwarded the claims JSON in
// x-bap-grant-payload. This service verifies the DPoP proof against cnf.jkt.
package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type grantPayload struct {
	Sub string `json:"sub"`
	Jti string `json:"jti"`
	Cnf *struct {
		JKT string `json:"jkt"`
	} `json:"cnf"`
	Scope string `json:"scope"`
}

type dpopHeader struct {
	Typ string          `json:"typ"`
	Alg string          `json:"alg"`
	JWK json.RawMessage `json:"jwk"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type dpopClaims struct {
	Jti string `json:"jti"`
	Htm string `json:"htm"`
	Htu string `json:"htu"`
	Iat int64  `json:"iat"`
	Ath string `json:"ath"`
}

var (
	seenMu sync.Mutex
	seen   = map[string]int64{}
)

func b64uDecode(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }
func b64uEncode(b []byte) string          { return base64.RawURLEncoding.EncodeToString(b) }

// jwkThumbprint computes the RFC 7638 SHA-256 thumbprint for OKP (Ed25519) or EC (P-256).
func jwkThumbprint(k jwkKey) (string, error) {
	var canonical string
	switch k.Kty {
	case "OKP":
		canonical = fmt.Sprintf(`{"crv":%q,"kty":"OKP","x":%q}`, k.Crv, k.X)
	case "EC":
		canonical = fmt.Sprintf(`{"crv":%q,"kty":"EC","x":%q,"y":%q}`, k.Crv, k.X, k.Y)
	default:
		return "", fmt.Errorf("unsupported jwk kty %q", k.Kty)
	}
	h := sha256.Sum256([]byte(canonical))
	return b64uEncode(h[:]), nil
}

func verifySig(alg string, k jwkKey, signingInput, sig []byte) error {
	switch alg {
	case "EdDSA":
		if k.Kty != "OKP" || k.Crv != "Ed25519" {
			return errors.New("EdDSA requires OKP Ed25519 key")
		}
		pub, err := b64uDecode(k.X)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return errors.New("invalid Ed25519 public key")
		}
		if !ed25519.Verify(ed25519.PublicKey(pub), signingInput, sig) {
			return errors.New("invalid EdDSA signature")
		}
		return nil
	case "ES256":
		if k.Kty != "EC" || k.Crv != "P-256" || len(sig) != 64 {
			return errors.New("ES256 requires EC P-256 key and 64-byte signature")
		}
		xb, err1 := b64uDecode(k.X)
		yb, err2 := b64uDecode(k.Y)
		if err1 != nil || err2 != nil {
			return errors.New("invalid EC coordinates")
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
		digest := sha256.Sum256(signingInput)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(pub, digest[:], r, s) {
			return errors.New("invalid ES256 signature")
		}
		return nil
	default:
		return fmt.Errorf("unsupported DPoP alg %q", alg)
	}
}

func verifyDPoP(r *http.Request, grant grantPayload, accessToken string) error {
	if grant.Cnf == nil || grant.Cnf.JKT == "" {
		return errors.New("grant missing cnf.jkt")
	}
	proof := strings.TrimSpace(r.Header.Get("DPoP"))
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return errors.New("missing or malformed DPoP header")
	}
	hdrBytes, err := b64uDecode(parts[0])
	if err != nil {
		return err
	}
	var hdr dpopHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Typ != "dpop+jwt" {
		return errors.New("DPoP typ must be dpop+jwt")
	}
	var key jwkKey
	if err := json.Unmarshal(hdr.JWK, &key); err != nil {
		return errors.New("invalid DPoP jwk")
	}
	jkt, err := jwkThumbprint(key)
	if err != nil || jkt != grant.Cnf.JKT {
		return errors.New("DPoP key does not match grant cnf.jkt")
	}
	sig, err := b64uDecode(parts[2])
	if err != nil {
		return err
	}
	if err := verifySig(hdr.Alg, key, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		return err
	}
	payloadBytes, err := b64uDecode(parts[1])
	if err != nil {
		return err
	}
	var claims dpopClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return err
	}
	if !strings.EqualFold(claims.Htm, r.Method) {
		return fmt.Errorf("DPoP htm %q != %q", claims.Htm, r.Method)
	}
	scheme := r.Header.Get("X-Forwarded-Proto")
	if scheme == "" {
		scheme = "http"
	}
	reqPath := strings.TrimPrefix(r.URL.Path, "/verify")
	if r.URL.RawQuery != "" {
		reqPath += "?" + r.URL.RawQuery
	}
	expectedHTU := scheme + "://" + r.Host + reqPath
	u1, err1 := url.Parse(claims.Htu)
	u2, err2 := url.Parse(expectedHTU)
	if err1 != nil || err2 != nil || u1.Scheme != u2.Scheme || u1.Host != u2.Host || u1.Path != u2.Path {
		return fmt.Errorf("DPoP htu %q != %q", claims.Htu, expectedHTU)
	}
	now := time.Now().Unix()
	if claims.Iat > now+5 || now-claims.Iat > 60 {
		return errors.New("DPoP proof expired")
	}
	tokHash := sha256.Sum256([]byte(accessToken))
	if claims.Ath != b64uEncode(tokHash[:]) {
		return errors.New("DPoP ath does not match access token")
	}
	if claims.Jti == "" {
		return errors.New("DPoP missing jti")
	}
	seenMu.Lock()
	defer seenMu.Unlock()
	if exp, dup := seen[jkt+":"+claims.Jti]; dup && exp > now {
		return errors.New("DPoP replay detected")
	}
	seen[jkt+":"+claims.Jti] = now + 70
	return nil
}

func main() {
	addr := ":9091"
	if v := os.Getenv("PORT"); v != "" {
		addr = ":" + v
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		rawPayload := r.Header.Get("x-bap-grant-payload")
		payloadBytes, err := b64uDecode(rawPayload)
		if err != nil {
			http.Error(w, "missing x-bap-grant-payload from jwt_authn", http.StatusUnauthorized)
			return
		}
		var grant grantPayload
		if err := json.Unmarshal(payloadBytes, &grant); err != nil {
			http.Error(w, "invalid grant payload", http.StatusUnauthorized)
			return
		}
		auth := strings.TrimSpace(r.Header.Get("Authorization"))
		token := ""
		if len(auth) > 5 && strings.EqualFold(auth[:5], "DPoP ") {
			token = strings.TrimSpace(auth[5:])
		}
		if err := verifyDPoP(r, grant, token); err != nil {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`DPoP error="invalid_dpop_proof", error_description=%q`, err.Error()))
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		w.Header().Set("x-bap-agent", grant.Sub)
		w.Header().Set("x-bap-grant-id", grant.Jti)
		w.WriteHeader(http.StatusOK)
	})
	log.Printf("BAP DPoP ext_authz verifier listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}
