package passkey

// The WebAuthn checks themselves are go-webauthn's. What is BAP's own is which request was signed
// and by whose passkey.

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

// algorithms are the two BAP enrolls, in the order it asks for them: ES256 and RS256.
var algorithms = []protocol.CredentialParameter{
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
	{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgRS256},
}

// The library's zero values are its strictest choices.
var (
	signaturePolicy   protocol.SignaturePolicy
	attestationPolicy protocol.AttestationPolicy
)

// Registration is what a verified enrollment yields.
type Registration struct {
	CredentialID   []byte
	PublicKey      []byte // COSE_Key
	SignCount      uint32
	BackupEligible bool
	BackedUp       bool
}

// Assertion is what a verified answer says about the passkey.
type Assertion struct {
	SignCount      uint32
	BackupEligible bool
	BackedUp       bool
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalidRecord}, args...)...)
}

func publicKeyCredential(id []byte) protocol.PublicKeyCredential {
	return protocol.PublicKeyCredential{
		Credential: protocol.Credential{ID: base64.RawURLEncoding.EncodeToString(id), Type: string(protocol.PublicKeyCredentialType)},
		RawID:      id,
	}
}

// VerifyRegistration checks a "webauthn.create" answer to challenge, with a present and verified
// person, and takes the new public key from the attestation object. No attestation is required.
func VerifyRegistration(rpID, origin string, challenge, credentialID, clientDataJSON, attestationObject []byte) (Registration, error) {
	if len(challenge) == 0 {
		return Registration{}, invalid("no challenge")
	}
	parsed, err := protocol.CredentialCreationResponse{
		PublicKeyCredential: publicKeyCredential(credentialID),
		AttestationResponse: protocol.AuthenticatorAttestationResponse{
			AuthenticatorResponse: protocol.AuthenticatorResponse{ClientDataJSON: clientDataJSON},
			AttestationObject:     attestationObject,
		},
	}.Parse()
	if err != nil {
		return Registration{}, invalid("%v", err)
	}
	if _, err := parsed.Verify(base64.RawURLEncoding.EncodeToString(challenge), rpID, []string{origin}, nil, nil,
		protocol.TopOriginExplicitVerificationMode, false, true, true, nil, algorithms, attestationPolicy, signaturePolicy); err != nil {
		return Registration{}, invalid("%v", err)
	}
	data := parsed.Response.AttestationObject.AuthData
	return Registration{
		CredentialID:   bytes.Clone(data.AttData.CredentialID),
		PublicKey:      bytes.Clone(data.AttData.CredentialPublicKey),
		SignCount:      data.Counter,
		BackupEligible: data.Flags&protocol.FlagBackupEligible != 0,
		BackedUp:       data.Flags&protocol.FlagBackupState != 0,
	}, nil
}

// CheckPublicKey reports whether a stored COSE key can be read.
func CheckPublicKey(cose []byte) error {
	if _, err := webauthncose.ParsePublicKey(cose); err != nil {
		return invalid("unreadable public key")
	}
	return nil
}

// VerifyAssertion checks one "webauthn.get" answer against a key and the challenge it was given.
func VerifyAssertion(key Key, challenge, authData, clientDataJSON, signature []byte) (Assertion, error) {
	if len(challenge) == 0 {
		return Assertion{}, invalid("no challenge")
	}
	parsed, err := protocol.CredentialAssertionResponse{
		PublicKeyCredential: publicKeyCredential(key.CredentialID),
		AssertionResponse: protocol.AuthenticatorAssertionResponse{
			AuthenticatorResponse: protocol.AuthenticatorResponse{ClientDataJSON: clientDataJSON},
			AuthenticatorData:     authData,
			Signature:             signature,
		},
	}.Parse()
	if err != nil {
		return Assertion{}, invalid("%v", err)
	}
	if err := parsed.Verify(base64.RawURLEncoding.EncodeToString(challenge), key.RPID, "", []string{key.Origin}, nil, nil,
		protocol.TopOriginExplicitVerificationMode, false, true, true, key.PublicKey, signaturePolicy); err != nil {
		return Assertion{}, invalid("%v", err)
	}
	data := parsed.Response.AuthenticatorData
	return Assertion{
		SignCount:      data.Counter,
		BackupEligible: data.Flags&protocol.FlagBackupEligible != 0,
		BackedUp:       data.Flags&protocol.FlagBackupState != 0,
	}, nil
}

// Verify checks that one of the person's keys signed exactly this request. It does not check
// expiry: see Expired.
func Verify(rec Record, keys []Key) error {
	_, err := verifyRecord(rec, keys)
	return err
}

func verifyRecord(rec Record, keys []Key) (Assertion, error) {
	if rec.Request.Version != 1 {
		return Assertion{}, invalid("unknown request version %d", rec.Request.Version)
	}
	challenge, err := Challenge(rec.Request, rec.Nonce)
	if err != nil {
		return Assertion{}, err
	}
	for _, key := range keys {
		if len(rec.CredentialID) == 0 || !bytes.Equal(key.CredentialID, rec.CredentialID) {
			continue
		}
		if rec.Request.User == "" || !strings.EqualFold(key.User, rec.Request.User) {
			return Assertion{}, invalid("the passkey belongs to another person")
		}
		return VerifyAssertion(key, challenge, rec.AuthenticatorData, rec.ClientDataJSON, rec.Signature)
	}
	return Assertion{}, invalid("unknown passkey")
}
