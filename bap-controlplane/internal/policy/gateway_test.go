package policy

import "testing"

func TestSignedGateway(t *testing.T) {
	// A localhost control plane may name a localhost gateway.
	s, sg := dangerStore(t, "http://127.0.0.1:8080")
	g := s.SignedGateway("asset-1", " http://127.0.0.1:8081/ ")
	if g == nil || g.URL != "http://127.0.0.1:8081" || !VerifyEd25519(sg.PublicKeyB64(), GatewayPayload("asset-1", g.URL), g.Signature) {
		t.Fatalf("gateway = %+v", g)
	}
	for name, args := range map[string][2]string{
		"none set":   {"asset-1", ""},
		"no machine": {"", "https://gateway.example.com"},
		"two lines":  {"asset-1", "https://a.example.com\nurl=https://b.example.com"},
	} {
		if got := s.SignedGateway(args[0], args[1]); got != nil {
			t.Errorf("%s: signed %+v", name, got)
		}
	}
}
