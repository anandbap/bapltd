package api

import (
	"errors"
	"net/http"
	"time"

	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/instances"
	"bap-controlplane/pkg/jose"
	"bap-controlplane/pkg/types"
)

var (
	errInstanceRevoked = errors.New("instance, or an ancestor of it, is revoked")
	errWorkstationKey  = errors.New("grants bound to the workstation key are not issued: request one as a registered agent instance")
)

// instanceForProof identifies which agent instance is asking for a grant at the token endpoint. The
// DPoP proof on the request must be signed by the key that a live instance of this host registered,
// so the host credential alone, or the shared workstation key, buys nothing.
func (s *Server) instanceForProof(r *http.Request, host *types.RegisteredAgent) (*instances.Instance, error) {
	res, err := jose.VerifyDPoP(r.Header.Get("DPoP"), http.MethodPost, s.minter.Issuer()+"/oauth2/token", "", "", time.Now(), authz.DPoPWindow)
	if err != nil {
		return nil, err
	}
	for _, in := range s.instances.List(host.AgentID) {
		if in.JKT != res.JKT {
			continue
		}
		if !s.instances.Usable(in.ID) {
			return nil, errInstanceRevoked
		}
		if err := s.minter.MarkDPoPUsed(res.JKT, res.Claims.Jti, res.Claims.Iat); err != nil {
			return nil, err
		}
		found := in
		return &found, nil
	}
	if res.JKT == authz.PresenterJKT(host.PublicKey) {
		return nil, errWorkstationKey
	}
	return nil, errors.New("DPoP key is not registered to an agent instance of this host")
}
