package main

// An agent that holds no grant sends an identity token. The gateway checks it as it checks a grant,
// then asks the control plane whether that instance may make this one request. Anything but a clear
// yes refuses.

import (
	"errors"
	"net/url"

	"bap-gateway/internal/jose"
)

const identityUse = "identity"

func isIdentityToken(token string) bool {
	j, err := jose.Parse(token)
	return err == nil && j.HeaderString("typ") == jose.TypIdentity
}

// pullDecision asks the control plane about a request that passed every local check. The grant it
// answers with was made and spent for this request alone.
func pullDecision(cfg GatewayConfig, token string, v *verifiedGrant, method, action, resource, sessionID, requestDigest string) (*TokenClaims, error) {
	form := url.Values{
		"token": {token}, "dpop": {v.DPoP}, "htm": {method}, "htu": {v.HTU},
		"action": {action}, "resource": {resource}, "session_id": {sessionID},
	}
	if requestDigest != "" {
		form.Set("request_digest", requestDigest)
	}
	if cfg.CallFields != "" {
		form.Set("fields", cfg.CallFields)
	}
	claims, err := askControlPlane(cfg, "/api/v1/gateway/decide", form)
	if err != nil {
		return nil, err
	}
	if claims.CnfJKT != v.Claims.CnfJKT || claims.Instance != v.Claims.Instance {
		return nil, errors.New("the control plane answered for another instance; access denied")
	}
	return claims, nil
}
