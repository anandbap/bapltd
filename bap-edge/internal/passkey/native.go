package passkey

import (
	"encoding/base64"
	"encoding/json"
	"errors"
)

// ErrNoNativeAuthenticator means this machine or session cannot show a passkey prompt of its own.
var ErrNoNativeAuthenticator = errors.New("no Windows Hello or security key prompt can be shown here " +
	"(SSH and some remote sessions have none)")

// assertionClientData is the client data a "webauthn.get" for this challenge signs.
func assertionClientData(origin string, challenge []byte) ([]byte, error) {
	return json.Marshal(struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}{"webauthn.get", base64.RawURLEncoding.EncodeToString(challenge), origin})
}
