package api

import (
	"net/http"
	"strings"
	"time"

	"bap-controlplane/internal/authz"
	"bap-controlplane/pkg/jose"
)

// hostProofHeader carries proof that the caller holds the key its workstation credential is bound
// to (cnf.jkt). It has the form of an RFC 9449 proof. It is not the DPoP header, which on the
// instance and token endpoints already carries the proof of an agent instance's key.
const hostProofHeader = "X-BAP-Host-Proof"

// authorizationToken returns the token in the Authorization header whatever its scheme, because
// some handlers accept the value with no scheme at all.
func authorizationToken(r *http.Request) string {
	fields := strings.Fields(r.Header.Get("Authorization"))
	if len(fields) == 0 {
		return ""
	}
	return fields[len(fields)-1]
}

// checkHostProof refuses a workstation credential that is bound to a key unless the request proves
// possession of that key. Other values pass: the handler decides what they are worth. A credential
// with no binding, from an enrollment that sent no public key, stays a bearer credential.
func (s *Server) checkHostProof(r *http.Request, token string) error {
	if token == "" || s.minter == nil {
		return nil
	}
	claims, err := s.minter.Verify(token)
	if err != nil || !authz.IsWorkstationCredential(claims) {
		return nil
	}
	if claims.CnfJKT == "" {
		if s.IsProductionMode() {
			return errWorkstationProof
		}
		return nil
	}
	uri := requestURI(r)
	if proto, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ","); strings.EqualFold(strings.TrimSpace(proto), "https") {
		uri = "https://" + strings.TrimPrefix(uri, "http://")
	}
	res, err := jose.VerifyDPoP(r.Header.Get(hostProofHeader), r.Method, uri, token, claims.CnfJKT, time.Now(), authz.DPoPWindow)
	if err != nil {
		return err
	}
	return s.minter.MarkDPoPUsed(res.JKT, res.Claims.Jti, res.Claims.Iat)
}

// requireHostProof applies checkHostProof to the Authorization header of every request, so that no
// route can accept a copied credential by forgetting to check. It reports whether to go on.
func (s *Server) requireHostProof(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodOptions {
		return true
	}
	err := s.checkHostProof(r, authorizationToken(r))
	if err == nil {
		return true
	}
	// The revocation list answers anyone. A workstation must not lose sight of revocations, so it is
	// answered as an anonymous caller.
	if r.Method == http.MethodGet && r.URL.Path == "/api/v1/control/revocations" {
		r.Header.Del("Authorization")
		return true
	}
	w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
	writeError(w, http.StatusUnauthorized, "This workstation credential is bound to a key; prove possession with an "+hostProofHeader+" header: "+err.Error())
	return false
}
