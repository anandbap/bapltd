package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"html"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/passkey"
)

const approveUser = "dev@company.internal" // the owner of the workstation enrolled below

var challengeAttr = regexp.MustCompile(`data-challenge="([A-Za-z0-9_-]+)"`)

// approvalFixture is a server with a workstation, its user's passkey and one filed request.
func approvalFixture(t *testing.T, command string) (*Server, string, softKey) {
	t.Helper()
	s := passkeyServer(t)
	token, _ := enroll(t, s, "dev", "wkstn-1", "asset-1")
	key := newSoftKey(t, "one")
	if w := enrollKey(t, s, approveUser, key, nil); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	now := time.Now().UTC()
	body := passkey.Request{RequestID: "req-1", Scope: "once", Command: command, Actions: []string{"git:push"},
		Workstation: "someone-else", User: "someone@else.test",
		CreatedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(5 * time.Minute).Format(time.RFC3339)}
	w := call(s, "POST", passkeyRequestsPath, body, map[string]string{"Authorization": "Bearer " + token})
	if w.Code != 200 || !strings.Contains(w.Body.String(), passkeyOrigin+"/approve/req-1") {
		t.Fatal(w.Code, w.Body.String())
	}
	return s, token, key
}

// approve reads the page's challenge and answers it with key.
func approve(t *testing.T, s *Server, email string, key softKey) int {
	t.Helper()
	cookie := personCookie(s, approveUser)
	page := browser(s, "GET", "/approve/req-1", nil, cookie, "")
	found := challengeAttr.FindStringSubmatch(page.Body.String())
	if found == nil {
		t.Fatalf("no challenge on the page: %d %s", page.Code, page.Body.String())
	}
	challenge, err := base64.RawURLEncoding.DecodeString(found[1])
	if err != nil {
		t.Fatal(err)
	}
	return browser(s, "POST", "/approve/req-1/finish", key.assert(t, challenge), personCookie(s, email), passkeyOrigin).Code
}

func TestCreateTakesWorkstationAndUserFromCredential(t *testing.T) {
	s, _, _ := approvalFixture(t, "git push")
	p, ok := s.passkeys.Get("req-1")
	if !ok || p.Request.Workstation != "wkstn-1" || p.Request.User != approveUser {
		t.Fatalf("%+v", p.Request)
	}
	if w := call(s, "POST", passkeyRequestsPath, p.Request, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("without a credential: %d", w.Code)
	}
}

func TestOtherWorkstationCannotRead(t *testing.T) {
	s, token, _ := approvalFixture(t, "git push")
	other, _ := enroll(t, s, "other", "wkstn-2", "asset-2")
	read := func(bearer string) int {
		return call(s, "GET", passkeyRequestsPath+"/req-1", nil, map[string]string{"Authorization": "Bearer " + bearer}).Code
	}
	if got := read(other); got != http.StatusNotFound {
		t.Fatalf("another workstation: %d", got)
	}
	if got := read(token); got != 200 {
		t.Fatalf("the requester: %d", got)
	}
}

func TestOnlyTheRequestUserCanApprove(t *testing.T) {
	s, _, key := approvalFixture(t, "git push")
	if got := approve(t, s, "boss@company.internal", key); got != http.StatusForbidden {
		t.Fatalf("someone else approved: %d", got)
	}
	page := browser(s, "GET", "/approve/req-1", nil, personCookie(s, "boss@company.internal"), "")
	if page.Code != http.StatusForbidden || strings.Contains(page.Body.String(), "git push") {
		t.Fatalf("someone else read the command: %d", page.Code)
	}
}

func TestPageShowsExactCommand(t *testing.T) {
	const command = "echo <script>alert(1)</script> && rm \u202etxt.exe"
	s, _, _ := approvalFixture(t, command)
	page := browser(s, "GET", "/approve/req-1", nil, personCookie(s, approveUser), "").Body.String()
	if strings.Contains(page, "<script>alert") || !strings.Contains(html.UnescapeString(page), `echo <script>alert(1)</script> && rm \u{202e}txt.exe`) {
		t.Fatal(page)
	}
}

func TestApprovalReturnsVerifiableRecord(t *testing.T) {
	s, token, key := approvalFixture(t, "git push")
	if got := approve(t, s, approveUser, key); got != 200 {
		t.Fatalf("approve: %d", got)
	}
	w := call(s, "GET", passkeyRequestsPath+"/req-1", nil, map[string]string{"Authorization": "Bearer " + token})
	var got struct {
		Status string
		Record *passkey.Record
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got.Status != "approved" || got.Record == nil {
		t.Fatal(w.Code, w.Body.String())
	}
	if err := passkey.Verify(*got.Record, s.passkeys.KeysFor(approveUser)); err != nil {
		t.Fatal(err)
	}
}

func TestDenyNeedsNoPasskey(t *testing.T) {
	s, _, _ := approvalFixture(t, "git push")
	if w := browser(s, "POST", "/approve/req-1/deny", nil, personCookie(s, approveUser), passkeyOrigin); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if p, _ := s.passkeys.Get("req-1"); p.Status != passkey.StatusDenied {
		t.Fatalf("status %q", p.Status)
	}
}

func TestSyncSendsTheWorkstationUsersKeys(t *testing.T) {
	s, token, key := approvalFixture(t, "git push")
	if w := settingsCall(s, http.MethodPost, "/api/v1/admin/policy/settings", map[string]any{"approval_mode": "passkey"}, true); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	b, code := syncAs(t, s, token, "asset-1")
	if code != 200 || b.ApprovalMode != "passkey" || len(b.ApproverKeys) != 1 || !bytes.Equal(b.ApproverKeys[0].CredentialID, key.id) {
		t.Fatalf("%d %q %+v", code, b.ApprovalMode, b.ApproverKeys)
	}
}

func TestRevokedKeyCannotApprove(t *testing.T) {
	s, _, key := approvalFixture(t, "git push")
	page := browser(s, "GET", "/approve/req-1", nil, personCookie(s, approveUser), "")
	found := challengeAttr.FindStringSubmatch(page.Body.String())
	if found == nil {
		t.Fatal(page.Body.String())
	}
	challenge, err := base64.RawURLEncoding.DecodeString(found[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := s.passkeys.Revoke(key.id, "admin"); err != nil {
		t.Fatal(err)
	}
	w := browser(s, "POST", "/approve/req-1/finish", key.assert(t, challenge), personCookie(s, approveUser), passkeyOrigin)
	if w.Code != http.StatusForbidden {
		t.Fatalf("a revoked key approved: %d", w.Code)
	}
}
