package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// enrollLink asks for a link as the workstation does and returns its path.
func enrollLink(t *testing.T, s *Server, token string) string {
	t.Helper()
	w := call(s, "POST", passkeyLinkPath, nil, map[string]string{"Authorization": "Bearer " + token})
	var out struct{ URL string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !strings.HasPrefix(out.URL, passkeyOrigin+passkeyEnrollPage+"?ticket=") {
		t.Fatal(w.Code, w.Body.String())
	}
	return strings.TrimPrefix(out.URL, passkeyOrigin)
}

func openLink(t *testing.T, s *Server, path string) *http.Cookie {
	t.Helper()
	w := browser(s, "GET", path, nil, nil, "")
	for _, c := range w.Result().Cookies() {
		if c.Name == enrollCookie {
			return c
		}
	}
	t.Fatalf("no enrollment cookie: %d %s", w.Code, w.Body.String())
	return nil
}

func enrollByLink(t *testing.T, s *Server, cookie *http.Cookie, key softKey) string {
	t.Helper()
	w := browser(s, "POST", "/my/passkeys/register/begin", nil, cookie, passkeyOrigin)
	var start struct{ State, Challenge string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &start) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	challenge, err := base64.RawURLEncoding.DecodeString(start.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	w = browser(s, "POST", "/my/passkeys/register/finish", map[string]any{"state": start.State, "credential_id": b64u(key.id),
		"client_data_json":   b64u(softClientData("webauthn.create", challenge)),
		"attestation_object": b64u(key.attestation())}, cookie, passkeyOrigin)
	var done struct{ Status, Fingerprint string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &done) != nil || done.Fingerprint != passkeyFingerprint(key.id) {
		t.Fatal(w.Code, w.Body.String())
	}
	return done.Status
}

func TestLinkPasskeyWaitsForAdministrator(t *testing.T) {
	s := passkeyServer(t)
	token, _ := enroll(t, s, "dev", "wkstn-1", "asset-1")
	key := newSoftKey(t, "one")
	cookie := openLink(t, s, enrollLink(t, s, token))
	if got := enrollByLink(t, s, cookie, key); got != "waiting" {
		t.Fatal(got)
	}
	if len(s.passkeys.KeysFor(approveUser)) != 0 {
		t.Fatal("a waiting passkey counts")
	}
	body := map[string]any{"credential_id": key.id}
	if w := settingsCall(s, "POST", "/api/v1/admin/passkeys/confirm", body, false); w.Code == 200 {
		t.Fatal("confirmed without the administrator")
	}
	if w := call(s, "POST", "/api/v1/admin/passkeys/confirm", body, map[string]string{"Authorization": "Bearer " + token}); w.Code == 200 {
		t.Fatal("the workstation confirmed its own passkey")
	}
	if w := settingsCall(s, "POST", "/api/v1/admin/passkeys/confirm", body, true); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if len(s.passkeys.KeysFor(approveUser)) != 1 {
		t.Fatal("not active after confirmation")
	}
}

func TestEnrollLinkWorksOnceAndOpensNothingElse(t *testing.T) {
	s := passkeyServer(t)
	token, _ := enroll(t, s, "dev", "wkstn-1", "asset-1")
	path := enrollLink(t, s, token)
	cookie := openLink(t, s, path)
	if w := browser(s, "GET", path, nil, nil, ""); w.Code != http.StatusForbidden {
		t.Fatal("the link worked twice:", w.Code)
	}
	if _, ok := s.personSignedIn(requestWith(cookie)); ok {
		t.Fatal("the enrollment pass signs the person in")
	}
	// Moved into the history cookie's place it is still not a sign-in.
	if _, ok := s.personSignedIn(requestWith(&http.Cookie{Name: myCookie, Value: cookie.Value})); ok {
		t.Fatal("the enrollment pass was accepted as a sign-in")
	}
	if w := call(s, "POST", passkeyLinkPath, nil, nil); w.Code != http.StatusUnauthorized {
		t.Fatal("a link without a credential:", w.Code)
	}
}

func requestWith(c *http.Cookie) *http.Request {
	r, _ := http.NewRequest("GET", passkeyOrigin+"/", nil)
	r.AddCookie(c)
	return r
}
