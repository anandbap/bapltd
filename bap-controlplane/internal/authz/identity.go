package authz

import "time"

func IsWorkstationCredential(claims *GrantClaims) bool {
	return isWorkstationCredentialAt(claims, time.Now())
}

func isWorkstationCredentialAt(claims *GrantClaims, now time.Time) bool {
	legacy := now.Before(time.Date(2027, time.January, 31, 0, 0, 0, 0, time.UTC)) && claims.TokenUse == "" && claims.Iat > 0 && claims.Exp-claims.Iat >= 300*24*60*60
	return (claims.TokenUse == "workstation" || legacy) && claims.SessionID == "" && claims.Action == "" && claims.Resource == ""
}
