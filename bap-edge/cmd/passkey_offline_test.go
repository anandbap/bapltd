package cmd

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bap-edge/internal/authz"
	"bap-edge/internal/passkey"
)

// helloPrompt stands in for the Windows prompt.
type helloPrompt struct {
	asked  int
	shown  bytes.Buffer
	before string // what was on screen when the prompt opened
	fail   error
}

// useHello is usePasskeyApproval with a native prompt the test answers.
func useHello(t *testing.T) (*approvalPage, *authz.PendingApproval, *helloPrompt) {
	t.Helper()
	page, p := usePasskeyApproval(t)
	hello := &helloPrompt{}
	previousAssert, previousOut, previousAllowed := nativeAssert, offlinePrompt, offlineAllowed
	t.Cleanup(func() { nativeAssert, offlinePrompt, offlineAllowed = previousAssert, previousOut, previousAllowed })
	nativeAssert = func(_, _ string, challenge []byte, _ [][]byte, _ time.Duration) (passkey.Record, error) {
		hello.asked++
		hello.before = hello.shown.String()
		if hello.fail != nil {
			return passkey.Record{}, hello.fail
		}
		return page.assert(challenge), nil
	}
	offlinePrompt = &hello.shown
	offlineAllowed = func() error { return nil }
	return page, p, hello
}

// controlPlaneAnswers points approvals at a server that only returns status.
func controlPlaneAnswers(t *testing.T, status int) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	t.Cleanup(srv.Close)
	approvalServerURL = func() string { return srv.URL }
}

func controlPlaneStops(t *testing.T) {
	t.Helper()
	srv := httptest.NewServer(http.NotFoundHandler())
	address := srv.URL
	srv.Close()
	approvalServerURL = func() string { return address }
}

func TestServerDownUsesHello(t *testing.T) {
	page, p, hello := useHello(t)
	controlPlaneStops(t)
	if err := decide(p.ID); err != nil {
		t.Fatal(err)
	}
	if hello.asked != 1 || statusOf(t, page.dir, p.ID) != "approved" {
		t.Fatalf("asked %d, status %q", hello.asked, statusOf(t, page.dir, p.ID))
	}
}

func Test5xxUsesHello(t *testing.T) {
	page, p, hello := useHello(t)
	controlPlaneAnswers(t, http.StatusServiceUnavailable)
	if err := decide(p.ID); err != nil {
		t.Fatal(err)
	}
	if hello.asked != 1 || statusOf(t, page.dir, p.ID) != "approved" {
		t.Fatalf("asked %d, status %q", hello.asked, statusOf(t, page.dir, p.ID))
	}
}

func Test401And403AndDenyDoNotUseHello(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		page, p, hello := useHello(t)
		controlPlaneAnswers(t, status)
		if decide(p.ID) == nil || hello.asked != 0 || statusOf(t, page.dir, p.ID) != "pending" {
			t.Fatalf("%d: asked %d, status %q", status, hello.asked, statusOf(t, page.dir, p.ID))
		}
	}
	page, p, hello := useHello(t)
	page.answer = "denied"
	if err := decide(p.ID); err != nil {
		t.Fatal(err)
	}
	if hello.asked != 0 || statusOf(t, page.dir, p.ID) != "denied" {
		t.Fatalf("asked %d, status %q", hello.asked, statusOf(t, page.dir, p.ID))
	}
}

func TestOfflineRecordIsMarkedAndVerified(t *testing.T) {
	page, p, _ := useHello(t)
	controlPlaneStops(t)
	if err := decide(p.ID); err != nil {
		t.Fatal(err)
	}
	approved, err := authz.GetPendingApproval(page.dir, p.ID)
	if err != nil || approved.Approval == nil {
		t.Fatalf("no record kept: %v", err)
	}
	if !strings.Contains(approved.Approval.Request.RequestID, offlineApprovalMark) {
		t.Fatal(approved.Approval.Request.RequestID)
	}
	if err := passkey.Verify(*approved.Approval, []passkey.Key{page.key}); err != nil {
		t.Fatal(err)
	}
}

func TestOfflineBadSignatureLeavesRequestPending(t *testing.T) {
	page, p, _ := useHello(t)
	controlPlaneStops(t)
	answer := nativeAssert
	nativeAssert = func(rp, origin string, _ []byte, ids [][]byte, wait time.Duration) (passkey.Record, error) {
		return answer(rp, origin, []byte("some other challenge"), ids, wait)
	}
	if decide(p.ID) == nil || statusOf(t, page.dir, p.ID) != "pending" {
		t.Fatal("approved on a signature over something else")
	}
}

func TestActionPrintedBeforePrompt(t *testing.T) {
	_, p, hello := useHello(t)
	controlPlaneStops(t)
	if err := decide(p.ID); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"git push"`, `"git:push"`, `"s1"`} {
		if !strings.Contains(hello.before, want) {
			t.Fatalf("%s was not shown before the prompt:\n%s", want, hello.before)
		}
	}
}

func TestNoAuthenticatorLeavesRequestPending(t *testing.T) {
	page, p, hello := useHello(t)
	controlPlaneStops(t)
	hello.fail = passkey.ErrNoNativeAuthenticator
	err := decide(p.ID)
	if !errors.Is(err, passkey.ErrNoNativeAuthenticator) || !strings.Contains(err.Error(), "SSH") ||
		!strings.Contains(err.Error(), "remote") {
		t.Fatal(err)
	}
	if got := statusOf(t, page.dir, p.ID); got != "pending" {
		t.Fatal(got)
	}
}

func TestExpiredLeaseRefusesHello(t *testing.T) {
	page, p, hello := useHello(t)
	controlPlaneStops(t)
	offlineAllowed = func() error { return errors.New("signed policy offline budget expired") }
	if decide(p.ID) == nil || hello.asked != 0 || statusOf(t, page.dir, p.ID) != "pending" {
		t.Fatalf("asked %d, status %q", hello.asked, statusOf(t, page.dir, p.ID))
	}
}

func TestOfflineRefusesAutoApproveRememberAndSessionScopes(t *testing.T) {
	_, _, hello := useHello(t)
	controlPlaneStops(t)
	for _, scope := range []string{"session", "remember", "autoapprove"} {
		if _, _, err := obtainOfflineApproval(passkey.Request{RequestID: "req-1_ab", Scope: scope}); err == nil {
			t.Fatal(scope + " was approved offline")
		}
	}
	// Opening a window is online only.
	end := time.Now().UTC().Add(time.Hour)
	if _, err := confirmStatement("autoapprove:on", "workstation", authz.AutoApproveStatement(end)); err == nil {
		t.Fatal("a window was opened offline")
	}
	if hello.asked != 0 {
		t.Fatalf("the prompt opened %d times", hello.asked)
	}
}
