package api

// SPIRE as evidence at registration (ADR-014, option A): a workload on an enrolled host shows a
// JWT-SVID while registering its instance key, and the instance is then "attested". BAP's identity,
// grants and revocation stay its own.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"bap-controlplane/internal/instances"
	"bap-controlplane/internal/svid"
)

// attestedBy verifies a SPIRE JWT-SVID shown when registering an instance of definition, and returns
// its SPIFFE ID. Which SPIRE identity may register which agent is set by the operator in
// BAP_SPIRE_AGENTS, a JSON object such as {"spiffe://example.org/ns/prod/sa/billing": "billing"}.
// The trust bundles are those of BAP_FEDERATED_SPIFFE_BUNDLES.
//
// A JWT-SVID is not bound to a key, so it is accepted once: whoever presents it first gets the
// attested instance, and it cannot then be replayed for another key.
func (s *Server) attestedBy(token, definition string) (string, error) {
	var allowed map[string]string
	raw := strings.TrimSpace(os.Getenv("BAP_SPIRE_AGENTS"))
	if raw == "" || json.Unmarshal([]byte(raw), &allowed) != nil {
		return "", errors.New("this control plane accepts no SPIRE identities (BAP_SPIRE_AGENTS)")
	}
	if s.durable == nil {
		return "", errors.New("SPIRE evidence needs a database (--durable)")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("not a JWT-SVID")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	var unverified struct {
		Sub string `json:"sub"`
	}
	if err != nil || json.Unmarshal(payload, &unverified) != nil {
		return "", errors.New("not a JWT-SVID")
	}
	trustDomain, _, _ := strings.Cut(strings.TrimPrefix(unverified.Sub, "spiffe://"), "/")
	bundle, ok := s.federatedBundleFor(trustDomain)
	if !ok {
		return "", errors.New("the SPIRE trust domain is not trusted here")
	}
	claims, err := svid.VerifyFederated(token, bundle, s.minter.Issuer(), trustDomain, time.Now())
	if err != nil {
		return "", err
	}
	if want, listed := allowed[claims.Sub]; !listed || instances.Definition(want) != instances.Definition(definition) {
		return "", errors.New("this SPIRE identity may not register that agent")
	}
	// Hash what was signed: an ECDSA signature can be re-encoded without breaking it.
	used := sha256.Sum256([]byte("bap/spire-evidence\x00" + parts[0] + "." + parts[1]))
	fresh, err := s.recordProof(used[:], time.Now().Add(24*time.Hour))
	if err != nil {
		return "", err
	}
	if !fresh {
		return "", errors.New("this JWT-SVID has already been used; fetch a new one")
	}
	return claims.Sub, nil
}
