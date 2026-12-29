package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const passkeyOrigin = "https://cp.example.test"

var b64u = base64.RawURLEncoding.EncodeToString

// softKey stands in for a person's authenticator.
type softKey struct {
	id      []byte
	private *ecdsa.PrivateKey
	public  []byte
}

func newSoftKey(t *testing.T, id string) softKey {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := private.PublicKey.Bytes() // 0x04 || x || y
	if err != nil {
		t.Fatal(err)
	}
	// The COSE_Key map {1: EC2, 3: ES256, -1: P-256, -2: x, -3: y}.
	public := append([]byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}, point[1:33]...)
	public = append(append(public, 0x22, 0x58, 0x20), point[33:]...)
	return softKey{id: []byte(id), private: private, public: public}
}

// attestation is what the authenticator hands back when it makes this key.
func (k softKey) attestation() []byte {
	attested := append(append([]byte{}, k.id...), k.public...)
	data := softAuthData(softVerified | 0x40)
	data = append(data, make([]byte, 16)...) // AAGUID
	data = append(append(data, 0, byte(len(k.id))), attested...)
	out := []byte("\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x59")
	return append(append(out, byte(len(data)>>8), byte(len(data))), data...)
}

func softClientData(ceremony string, challenge []byte) []byte {
	return []byte(`{"type":"` + ceremony + `","challenge":"` + b64u(challenge) + `","origin":"` + passkeyOrigin + `"}`)
}

const softVerified = 0x01 | 0x04 // user present and verified

func softAuthData(flags byte) []byte {
	rp := sha256.Sum256([]byte("cp.example.test"))
	return append(append([]byte{}, rp[:]...), flags, 0, 0, 0, 0)
}

func (k softKey) assert(t *testing.T, challenge []byte) map[string]any {
	t.Helper()
	client := softClientData("webauthn.get", challenge)
	authData := softAuthData(softVerified)
	hash := sha256.Sum256(client)
	digest := sha256.Sum256(append(append([]byte{}, authData...), hash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, k.private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{"credential_id": b64u(k.id), "client_data_json": b64u(client), "authenticator_data": b64u(authData), "signature": b64u(signature)}
}

func passkeyServer(t *testing.T) *Server {
	t.Helper()
	s := durableFixture(t, t.TempDir())
	s.minter.SetIssuer(passkeyOrigin)
	return s
}

func personCookie(s *Server, email string) *http.Cookie {
	return &http.Cookie{Name: myCookie, Value: s.seal("my-history", mySession{Email: email, Exp: time.Now().Add(myTime).Unix()})}
}

// browser is a request as the control plane's own page sends it.
func browser(s *Server, method, path string, body any, cookie *http.Cookie, origin string) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest(method, path, bytes.NewReader(raw))
	r.Host = "cp.example.test"
	r.RemoteAddr = "127.0.0.1:40000"
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

// enrollKey runs the two enrollment requests, confirming with existing when given.
func enrollKey(t *testing.T, s *Server, email string, key softKey, existing *softKey) *httptest.ResponseRecorder {
	t.Helper()
	cookie := personCookie(s, email)
	w := browser(s, "POST", "/my/passkeys/register/begin", nil, cookie, passkeyOrigin)
	if w.Code != 200 {
		return w
	}
	var start struct{ State, Challenge string }
	if err := json.Unmarshal(w.Body.Bytes(), &start); err != nil {
		t.Fatal(err)
	}
	challenge, err := base64.RawURLEncoding.DecodeString(start.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"state": start.State, "credential_id": b64u(key.id),
		"client_data_json":   b64u(softClientData("webauthn.create", challenge)),
		"attestation_object": b64u(key.attestation())}
	if existing != nil {
		body["existing"] = existing.assert(t, addKeyChallenge(challenge, key.attestation()))
	}
	return browser(s, "POST", "/my/passkeys/register/finish", body, cookie, passkeyOrigin)
}

func TestEnrollNeedsNamedSignIn(t *testing.T) {
	s := passkeyServer(t)
	if w := browser(s, "POST", "/my/passkeys/register/begin", nil, nil, passkeyOrigin); w.Code != 401 {
		t.Fatalf("no sign-in: %d", w.Code)
	}
	if w := settingsCall(s, "POST", "/my/passkeys/register/begin", nil, true); w.Code != 401 {
		t.Fatalf("the administrator token: %d", w.Code)
	}
}

func TestEnrollStoresKeyUnderSignedInEmail(t *testing.T) {
	s := passkeyServer(t)
	if w := enrollKey(t, s, "Dev@Example.Test", newSoftKey(t, "one"), nil); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	list := s.passkeys.List()
	if len(list) != 1 || list[0].User != "dev@example.test" || list[0].Origin != passkeyOrigin || list[0].RPID != "cp.example.test" {
		t.Fatalf("%+v", list)
	}
}

func TestSecondKeyNeedsExistingPasskey(t *testing.T) {
	s := passkeyServer(t)
	first, second := newSoftKey(t, "one"), newSoftKey(t, "two")
	enrollKey(t, s, "dev@example.test", first, nil)
	if w := enrollKey(t, s, "dev@example.test", second, nil); w.Code != 403 {
		t.Fatalf("a sign-in alone added a second key: %d", w.Code)
	}
	stranger := newSoftKey(t, "one")
	if w := enrollKey(t, s, "dev@example.test", second, &stranger); w.Code != 403 {
		t.Fatalf("another private key admitted a second key: %d", w.Code)
	}
	if w := enrollKey(t, s, "dev@example.test", second, &first); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestRPRefusesIPAddress(t *testing.T) {
	s := passkeyServer(t)
	for _, issuer := range []string{"https://10.0.0.5", "http://cp.example.test"} {
		s.minter.SetIssuer(issuer)
		if _, _, err := s.passkeyRP(); err == nil {
			t.Errorf("%s was accepted", issuer)
		}
	}
	s.minter.SetIssuer("http://localhost:8080")
	if rp, origin, err := s.passkeyRP(); err != nil || rp != "localhost" || origin != "http://localhost:8080" {
		t.Fatal(rp, origin, err)
	}
}

func TestEnrollMatchesWorkstationEmailIgnoringCase(t *testing.T) {
	s := passkeyServer(t)
	enrollKey(t, s, "DEV@company.internal", newSoftKey(t, "one"), nil)
	if len(s.passkeys.KeysFor("dev@Company.Internal")) != 1 {
		t.Fatal("not found")
	}
}

func TestAdminRevokeAndResetAreAudited(t *testing.T) {
	s := passkeyServer(t)
	enrollKey(t, s, "dev@example.test", newSoftKey(t, "one"), nil)
	if w := settingsCall(s, "GET", "/api/v1/admin/passkeys", nil, false); w.Code == 200 {
		t.Fatal("listed without a credential")
	}
	if w := settingsCall(s, "POST", "/api/v1/admin/passkeys/revoke", map[string]any{"credential_id": []byte("one")}, true); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	enrollKey(t, s, "dev@example.test", newSoftKey(t, "two"), nil)
	if w := settingsCall(s, "POST", "/api/v1/admin/passkeys/reset", map[string]any{"user": "Dev@example.test"}, true); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if len(s.passkeys.KeysFor("dev@example.test")) != 0 {
		t.Fatal("a key survived the reset")
	}
	var seen []string
	for _, e := range s.auditStore.List(1000) {
		if e.Source == "passkey" {
			seen = append(seen, e.Executable)
		}
	}
	for _, want := range []string{"passkey.enroll", "passkey.revoke", "passkey.reset"} {
		if !strings.Contains(strings.Join(seen, " "), want) {
			t.Errorf("no audit record for %s: %v", want, seen)
		}
	}
}

func TestEnrollNeedsSameOrigin(t *testing.T) {
	s := passkeyServer(t)
	cookie := personCookie(s, "dev@example.test")
	for _, origin := range []string{"", "https://evil.test", "http://cp.example.test"} {
		if w := browser(s, "POST", "/my/passkeys/register/begin", nil, cookie, origin); w.Code != 403 {
			t.Errorf("origin %q: %d", origin, w.Code)
		}
	}
}

func TestPasskeysAreCheckpointed(t *testing.T) {
	s := passkeyServer(t)
	if s.checkpointStores()["passkeys"] == nil || !addedStores["passkeys"] {
		t.Fatal("passkeys must be checkpointed, and an older checkpoint without them must load")
	}
}
