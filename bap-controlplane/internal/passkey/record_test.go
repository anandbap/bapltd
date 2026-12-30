package passkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
)

const (
	testRPID   = "cp.example.test"
	testOrigin = "https://cp.example.test"

	userPresent  = 0x01
	userVerified = 0x04
	attestedData = 0x40
	verified     = userPresent | userVerified
)

func testRequest() Request {
	return Request{
		Version: 1, RequestID: "req-1", Workstation: "wkstn-1", User: "dev@example.test", Agent: "claude-code",
		Project: "C:\\work", Session: "s1", Scope: "once", Actions: []string{"git:push"}, Resources: []string{"workspace://current"},
		Command: "echo \"é <&> \u2028\"\n", CreatedAt: "2026-12-29T10:00:00Z", ExpiresAt: "2026-12-29T10:05:00Z",
	}
}

// Both modules carry this test: it pins the bytes each of them signs over.
func TestChallengeMatchesVector(t *testing.T) {
	want := `{"actions":["git:push"],"agent":"claude-code","command":"echo \"é <&> ` + "\u2028" + `\"\n",` +
		`"created_at":"2026-12-29T10:00:00Z","expires_at":"2026-12-29T10:05:00Z","project":"C:\\work",` +
		`"request_id":"req-1","resources":["workspace://current"],"scope":"once","session":"s1",` +
		`"user":"dev@example.test","version":1,"workstation":"wkstn-1"}`
	got, err := Canonical(testRequest())
	if err != nil || string(got) != want {
		t.Fatalf("canonical = %s (%v)\nwant       %s", got, err, want)
	}
	nonce := bytes.Repeat([]byte{7}, 32)
	sum := sha256.Sum256(append(append([]byte("bap-approval-v1\n"), nonce...), want...))
	challenge, err := Challenge(testRequest(), nonce)
	if err != nil || !bytes.Equal(challenge, sum[:]) {
		t.Fatalf("challenge = %x (%v), want %x", challenge, err, sum)
	}
}

// coseKey writes a P-256 public key as an authenticator does: the CBOR map
// {1: EC2, 3: ES256, -1: P-256, -2: x, -3: y}.
func coseKey(t *testing.T, private *ecdsa.PrivateKey) []byte {
	t.Helper()
	point, err := private.PublicKey.Bytes() // 0x04 || x || y
	if err != nil {
		t.Fatal(err)
	}
	out := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, point[1:33]...)
	return append(append(out, 0x22, 0x58, 0x20), point[33:]...)
}

func clientData(ceremony string, challenge []byte, origin string) []byte {
	return []byte(`{"type":"` + ceremony + `","challenge":"` + base64.RawURLEncoding.EncodeToString(challenge) + `","origin":"` + origin + `"}`)
}

// sign answers a request as an authenticator would.
func sign(t *testing.T, private *ecdsa.PrivateKey, r Request, flags byte, rpID, origin, ceremony string) Record {
	t.Helper()
	nonce := bytes.Repeat([]byte{7}, 32)
	challenge, err := Challenge(r, nonce)
	if err != nil {
		t.Fatal(err)
	}
	client := clientData(ceremony, challenge, origin)
	rpHash := sha256.Sum256([]byte(rpID))
	authData := append(rpHash[:], flags, 0, 0, 0, 1)
	clientHash := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, authData...), clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return Record{Request: r, Nonce: nonce, CredentialID: []byte("cred-1"), AuthenticatorData: authData, ClientDataJSON: client, Signature: signature}
}

func testKey(t *testing.T) (*ecdsa.PrivateKey, Key) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return private, Key{User: "Dev@example.test", CredentialID: []byte("cred-1"), PublicKey: coseKey(t, private), RPID: testRPID, Origin: testOrigin}
}

func TestVerifyAcceptsSoftwareAuthenticator(t *testing.T) {
	private, key := testKey(t)
	rec := sign(t, private, testRequest(), verified, testRPID, testOrigin, "webauthn.get")
	if err := Verify(rec, []Key{key}); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRefuses(t *testing.T) {
	private, key := testKey(t)
	good := func() Record { return sign(t, private, testRequest(), verified, testRPID, testOrigin, "webauthn.get") }
	changed := func(change func(*Record)) Record {
		rec := good()
		change(&rec)
		return rec
	}
	other := key
	other.User = "someone@example.test"
	cases := map[string]struct {
		rec  Record
		keys []Key
	}{
		"command":    {changed(func(r *Record) { r.Request.Command = "rm -rf /" }), []Key{key}},
		"resource":   {changed(func(r *Record) { r.Request.Resources = []string{"workspace://other"} }), []Key{key}},
		"nonce":      {changed(func(r *Record) { r.Nonce = bytes.Repeat([]byte{8}, 32) }), []Key{key}},
		"no UV":      {sign(t, private, testRequest(), userPresent, testRPID, testOrigin, "webauthn.get"), []Key{key}},
		"no UP":      {sign(t, private, testRequest(), userVerified, testRPID, testOrigin, "webauthn.get"), []Key{key}},
		"RP ID":      {sign(t, private, testRequest(), verified, "evil.test", testOrigin, "webauthn.get"), []Key{key}},
		"origin":     {sign(t, private, testRequest(), verified, testRPID, "https://evil.test", "webauthn.get"), []Key{key}},
		"ceremony":   {sign(t, private, testRequest(), verified, testRPID, testOrigin, "webauthn.create"), []Key{key}},
		"credential": {changed(func(r *Record) { r.CredentialID = []byte("cred-2") }), []Key{key}},
		"other user": {good(), []Key{other}},
		"signature":  {changed(func(r *Record) { r.Signature[len(r.Signature)-1] ^= 1 }), []Key{key}},
		"no keys":    {good(), nil},
	}
	for name, c := range cases {
		if err := Verify(c.rec, c.keys); !errors.Is(err, ErrInvalidRecord) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// attestation is a "none" attestation object: {"fmt":"none","attStmt":{},"authData":bytes}.
func attestation(authData []byte) []byte {
	out := []byte("\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x59")
	out = append(out, byte(len(authData)>>8), byte(len(authData)))
	return append(out, authData...)
}

func TestVerifyRegistrationTakesTheKeyFromTheAttestation(t *testing.T) {
	private, key := testKey(t)
	challenge := bytes.Repeat([]byte{3}, 32)
	rpHash := sha256.Sum256([]byte(testRPID))
	register := func(flags byte) (Registration, error) {
		authData := append(append([]byte{}, rpHash[:]...), flags, 0, 0, 0, 0)
		authData = append(authData, make([]byte, 16)...) // AAGUID
		authData = append(append(authData, 0, byte(len(key.CredentialID))), key.CredentialID...)
		authData = append(authData, coseKey(t, private)...)
		return VerifyRegistration(testRPID, testOrigin, challenge, key.CredentialID,
			clientData("webauthn.create", challenge, testOrigin), attestation(authData))
	}
	got, err := register(verified | attestedData)
	if err != nil || !bytes.Equal(got.PublicKey, key.PublicKey) || !bytes.Equal(got.CredentialID, key.CredentialID) {
		t.Fatalf("registration: %+v (%v)", got, err)
	}
	if _, err := register(userPresent | attestedData); !errors.Is(err, ErrInvalidRecord) {
		t.Fatalf("without user verification: %v", err)
	}
}
