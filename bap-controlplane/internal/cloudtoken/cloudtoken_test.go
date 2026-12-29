package cloudtoken

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var seed = sha256.Sum256([]byte("cloudtoken-test"))

func part(t *testing.T, token string, i int) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[i])
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestIssuerURLRules(t *testing.T) {
	for _, bad := range []string{"", "http://a.example/cloud", "https://a.example:8443/cloud", "https://a.example",
		"https://a.example/cloud?x=1", "https://u@a.example/cloud"} {
		if _, err := New(seed[:], bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestIssuedToken(t *testing.T) {
	const url, sub = "https://bap.example/cloud", "spiffe://bap.internal/role/reader"
	iss, err := New(seed[:], url)
	if err != nil {
		t.Fatal(err)
	}
	first, _, err := iss.Issue(sub, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	second, _, _ := iss.Issue(sub, time.Now())
	head, claims := part(t, first, 0), part(t, first, 1)
	if head["alg"] != "ES256" || head["kid"] != iss.JWKS().Keys[0].Kid {
		t.Errorf("header %v", head)
	}
	if claims["iss"] != url || claims["sub"] != sub || claims["aud"] != Audience {
		t.Errorf("claims %v", claims)
	}
	if claims["exp"].(float64)-claims["iat"].(float64) != 300 {
		t.Errorf("lifetime %v", claims)
	}
	if claims["jti"] == part(t, second, 1)["jti"] {
		t.Error("jti repeated")
	}
}
