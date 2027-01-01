package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bap-controlplane/internal/authz"
	"bap-controlplane/internal/writeapproval"
)

const refundRules = `{"rules":[{"action":"orders.refund","resource":"/orders/*/refund","fields":{
	"amount":{"type":"number","max":100},"currency":{"type":"string","allowed":["USD"]},"account":{"type":"string","allowed":["acct-1"]}}}]}`

const goodRefund = `{"amount":100,"currency":"USD","account":"acct-1"}`

func setCallRules(t *testing.T, rules string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(path, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BAP_CALL_RULES_FILE", path)
}

func refuseFields(t *testing.T, fields, want string) {
	t.Helper()
	setCallRules(t, refundRules)
	rules, err := setupTestServer().matchingCallRules("orders.refund", "/orders/7/refund")
	if err != nil || len(rules) != 1 {
		t.Fatalf("rules: %v %d", err, len(rules))
	}
	_, err = checkCallFields(rules, fields)
	if want == "" {
		if err != nil {
			t.Fatalf("refused: %v", err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: got %v, want %q", fields, err, want)
	}
}

func TestAmountAtLimitAllowed(t *testing.T) { refuseFields(t, goodRefund, "") }

func TestAmountOverLimitRefused(t *testing.T) {
	refuseFields(t, strings.Replace(goodRefund, "100", "100.01", 1), "over the limit")
}

func TestMissingAmountRefused(t *testing.T) {
	refuseFields(t, `{"currency":"USD","account":"acct-1"}`, "is required")
}

func TestNegativeAndHugeAmountRefused(t *testing.T) {
	refuseFields(t, strings.Replace(goodRefund, "100", "-1", 1), "not negative")
	refuseFields(t, strings.Replace(goodRefund, "100", "1e999999999", 1), "not negative")
	refuseFields(t, strings.Replace(goodRefund, "100", "999999999999999999999", 1), "not negative")
}

func TestOtherCurrencyRefused(t *testing.T) {
	refuseFields(t, strings.Replace(goodRefund, "USD", "EUR", 1), "does not allow")
}

func TestRecordNotInRuleRefused(t *testing.T) {
	refuseFields(t, strings.Replace(goodRefund, "acct-1", "acct-2", 1), "does not allow")
}

// markedCall runs the gate for one refund by a verified grant.
func markedCall(t *testing.T, s *Server, token, fields, digest string) (int, func(string)) {
	t.Helper()
	w := httptest.NewRecorder()
	done, ok := s.gateCall(w, token, "orders.refund", "/orders/7/refund", digest, fields)
	if ok {
		return http.StatusOK, done
	}
	return w.Code, nil
}

func markedFixture(t *testing.T, otherPerson string) (*Server, string) {
	t.Helper()
	s, agent, _ := oauthFixture(t)
	setCallRules(t, `{"rules":[{"action":"orders.refund","approve_each_time":true`+otherPerson+`,"fields":{"amount":{"type":"number","max":100}}}]}`)
	pub, _ := testPresenterKey(t)
	in := testInstance(t, s, agent, pub, "")
	scoped := *agent
	scoped.PublicKey, scoped.PermittedScopes = pub, []string{"*", "resource:*"}
	token, _, _, err := s.minter.MintGrant(&scoped, "hash", nil, "sess-refund", "orders.refund", "/orders/7/refund", nil, "v1", "",
		authz.ForInstance(in.ID, in.Parent, in.Assurance))
	if err != nil {
		t.Fatal(err)
	}
	return s, token
}

var refundDigest = "sha256:" + strings.Repeat("a", 64)

func approveOnly(t *testing.T, s *Server, lifetime time.Duration) writeapproval.Request {
	t.Helper()
	all := s.writeApprovals.List()
	if len(all) != 1 {
		t.Fatalf("requests: %d", len(all))
	}
	if _, err := s.writeApprovals.Decide(all[0].ID, true, "boss@corp.test", lifetime); err != nil {
		t.Fatal(err)
	}
	return all[0]
}

func TestMarkedCallWaitsForPerson(t *testing.T) {
	s, token := markedFixture(t, "")
	if code, _ := markedCall(t, s, token, `{"amount":50}`, refundDigest); code != http.StatusForbidden {
		t.Fatalf("unapproved: %d", code)
	}
	asked := approveOnly(t, s, 0)
	if op := asked.Operation; op.Detail != "amount=50" || op.Action != "orders.refund" || op.Subject == "" {
		t.Fatalf("the approver is not shown the call: %+v", op)
	}
}

func TestApprovalRefusedForChangedBody(t *testing.T) {
	s, token := markedFixture(t, "")
	markedCall(t, s, token, `{"amount":50}`, refundDigest)
	approveOnly(t, s, 0)
	if code, _ := markedCall(t, s, token, `{"amount":60}`, "sha256:"+strings.Repeat("b", 64)); code != http.StatusForbidden {
		t.Fatalf("changed body: %d", code)
	}
}

func TestApprovalWorksOnce(t *testing.T) {
	s, token := markedFixture(t, "")
	markedCall(t, s, token, `{"amount":50}`, refundDigest)
	approveOnly(t, s, 0)

	// A grant use that fails leaves the approval in place.
	code, done := markedCall(t, s, token, `{"amount":50}`, refundDigest)
	if code != http.StatusOK {
		t.Fatalf("approved: %d", code)
	}
	done("")
	code, done = markedCall(t, s, token, `{"amount":50}`, refundDigest)
	if code != http.StatusOK {
		t.Fatalf("after a failed use: %d", code)
	}
	done("grant-1")
	if code, _ = markedCall(t, s, token, `{"amount":50}`, refundDigest); code != http.StatusForbidden {
		t.Fatalf("second use: %d", code)
	}
}

func TestApprovalExpires(t *testing.T) {
	s, token := markedFixture(t, "")
	markedCall(t, s, token, `{"amount":50}`, refundDigest)
	approveOnly(t, s, time.Nanosecond)
	time.Sleep(time.Millisecond)
	if code, _ := markedCall(t, s, token, `{"amount":50}`, refundDigest); code != http.StatusForbidden {
		t.Fatalf("expired approval: %d", code)
	}
}

func TestRequesterCannotApproveOwnWhenOtherPersonRequired(t *testing.T) {
	s, token := markedFixture(t, `,"other_person":true`)
	markedCall(t, s, token, `{"amount":50}`, refundDigest)
	asked := s.writeApprovals.List()[0]
	if !asked.Operation.OtherPerson || asked.Operation.UserEmail != "alice@corp.test" {
		t.Fatalf("request: %+v", asked.Operation)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/write-approvals/"+asked.ID+"/decide", strings.NewReader(`{"approve":true}`))
	now := time.Now()
	r.AddCookie(&http.Cookie{Name: approverCookieName, Value: s.signApproverCookie(approverSession{
		Email: "alice@corp.test", AuthTime: now.Unix(), IssuedAt: now.Unix(), Exp: now.Add(time.Minute).Unix()})})
	w := httptest.NewRecorder()
	s.handleWriteApprovalDecision(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("own approval: %d %s", w.Code, w.Body.String())
	}
}
