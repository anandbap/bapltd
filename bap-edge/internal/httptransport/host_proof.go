package httptransport

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"bap-edge/internal/jose"
	"bap-edge/internal/proofkey"
)

// HostProofHeader carries proof that this machine holds the key its workstation credential is
// bound to (cnf.jkt). The control plane refuses a bound credential without it.
const HostProofHeader = "X-BAP-Host-Proof"

// boundJKT returns the key thumbprint a token is bound to, or "". The token is not verified: the
// value only decides whether this machine has anything to prove.
func boundJKT(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Cnf struct {
			JKT string `json:"jkt"`
		} `json:"cnf"`
	}
	if json.Unmarshal(raw, &claims) != nil {
		return ""
	}
	return claims.Cnf.JKT
}

// SetHostProof adds the proof for a credential bound to this machine's proof key. It does nothing
// for any other value, including a credential bound to a key this machine does not hold.
func SetHostProof(h http.Header, method, uri, token string) error {
	jkt := boundJKT(token)
	if jkt == "" {
		return nil
	}
	key, err := proofkey.Load()
	if err != nil || proofkey.JKT(key) != jkt {
		return nil
	}
	proof, err := jose.NewDPoP(key, method, uri, token, time.Now())
	if err != nil {
		return err
	}
	h.Set(HostProofHeader, proof)
	return nil
}

// ProveStoredCredential returns the proof header for one request that carries the stored workstation
// credential, for clients that cannot sign. The caller must already hold that credential: it is
// never handed out here. Proofs are signed only for the enrolled control plane and only for
// reporting and grant requests, never for registering an agent instance.
func ProveStoredCredential(method, rawURL, token string) (map[string]string, error) {
	target, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	creds := currentCredential()
	base, err := url.Parse(creds.ServerURL)
	if err != nil || creds.Token == "" {
		return nil, errors.New("no workstation credential: run `bapedge login` or `bapedge register` first")
	}
	if base.Scheme != target.Scheme || base.Host != target.Host {
		return nil, errors.New("the URL is not on the enrolled control plane")
	}
	if !lifecyclePath(target.Path) && target.Path != "/api/v1/grants/acquire" {
		return nil, errors.New("no host proof is signed for " + target.Path)
	}
	if token != creds.Token {
		return nil, errors.New("that is not this machine's workstation credential")
	}
	h := http.Header{}
	if err := SetHostProof(h, strings.ToUpper(method), rawURL, token); err != nil {
		return nil, err
	}
	proof := h.Get(HostProofHeader)
	if proof == "" {
		return nil, errors.New("this machine does not hold the key the credential is bound to")
	}
	return map[string]string{HostProofHeader: proof}, nil
}
