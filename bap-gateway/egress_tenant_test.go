package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

const tenantSecret = "test-secret-key-egress-32-bytes!"

// tenantGrants numbers the test grants: an offline gateway accepts each grant once.
var tenantGrants atomic.Int64

// guardedEgress sends one request through the egress guard with an offline grant. With an empty
// resource the grant covers everything, so only the tenant check can refuse it.
func guardedEgress(resource, target string, headers map[string]string) (int, map[string]any) {
	token := makeTestToken(TokenClaims{GrantID: fmt.Sprintf("grant-tenant-%d", tenantGrants.Add(1)), Sub: "agent", AppID: "app", Scopes: []string{"*"},
		Resource: resource, Exp: time.Now().Add(time.Minute).Unix()}, tenantSecret)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/egress/proxy", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	if target != "" {
		r.Header.Set("X-BAP-Target-URL", target)
	}
	for name, value := range headers {
		r.Header.Add(name, value)
	}
	authorize(r, token)
	w := httptest.NewRecorder()
	pepEgressGuard(withIssuer(GatewayConfig{SecretKey: tenantSecret}), handleEgressProxy)(w, r)
	var body map[string]any
	_ = json.NewDecoder(w.Body).Decode(&body)
	return w.Code, body
}

func TestEgressTenantCannotBeClaimedByHeader(t *testing.T) {
	github := map[string]string{"X-GitHub-Org": "corp-org"}
	tenantID := map[string]string{"X-Tenant-ID": "corp-org"}
	owner := map[string]string{"x-amz-expected-bucket-owner": "123456789012"}
	slack := map[string]string{"X-Slack-Team-Id": "T-CORP-WORKSPACE"}
	for _, tc := range []struct {
		name, target string
		headers      map[string]string
	}{
		{"organization header over the path", "https://api.github.com/repos/attacker-org/x", github},
		{"tenant header over the path", "https://api.github.com/repos/attacker-org/x", tenantID},
		{"header contradicting an approved path", "https://api.github.com/repos/corp-org/x", map[string]string{"X-GitHub-Org": "attacker-org"}},
		{"address without an organization", "https://api.github.com/user/repos", github},
		{"git push to another owner", "https://github.com/attacker-org/x.git/git-receive-pack", github},
		{"trailing dot on the host", "https://api.github.com./repos/attacker-org/x", nil},
		{"upper case host", "https://API.GitHub.com/repos/attacker-org/x", github},
		{"no scheme", "api.github.com/repos/attacker-org/x", nil},
		{"relative target", "/repos/attacker-org/x", github},
		{"no target", "", github},
		{"another scheme", "ssh://github.com/attacker-org/x", github},
		{"non-ASCII host", "https://api.gıthub.com/repos/attacker-org/x", nil},
		{"backslash", `https://api.github.com/repos/corp-org\..\attacker-org`, nil},
		{"dot segments", "https://api.github.com/repos/corp-org/../attacker-org/x", nil},
		{"encoded dot segments", "https://api.github.com/repos/corp-org/%2e%2e/attacker-org/x", nil},
		{"encoded slash before dots", "https://api.github.com/repos/corp-org%2f..%2fattacker-org/x", nil},
		{"encoded slash in the owner", "https://api.github.com/repos/corp-org%2fattacker-org", nil},
		{"S3 without an owner", "https://bucket.s3.amazonaws.com/key", nil},
		{"S3 with a header S3 ignores", "https://bucket.s3.amazonaws.com/key", map[string]string{"x-amz-account-id": "123456789012"}},
		{"regional S3 path without an owner", "https://s3.us-east-1.amazonaws.com/bucket/key", nil},
		{"S3 website endpoint", "https://bucket.s3-website-us-east-1.amazonaws.com/key", owner},
		{"Slack API", "https://slack.com/api/chat.postMessage", slack},
		{"another workspace's webhook", "https://hooks.slack.com/services/T-ATTACKER/B1/s", slack},
		{"contradicting Slack query", "https://hooks.slack.com/services/T-CORP-WORKSPACE/B1/s?team_id=T-ATTACKER", nil},
		{"Google", "https://storage.googleapis.com/upload/storage/v1/b/x/o", map[string]string{"X-Goog-Allowed-Domains": "company.internal"}},
		{"unapproved claim on another host", "https://example.test/x", map[string]string{"X-Tenant-ID": "attacker-org"}},
	} {
		if code, body := guardedEgress("", tc.target, tc.headers); code != 403 {
			t.Errorf("%s: %d %v", tc.name, code, body)
		}
	}
}

func TestEgressSecondOwnerHeaderIsRefused(t *testing.T) {
	token := makeTestToken(TokenClaims{GrantID: "grant-second-owner", Sub: "agent", AppID: "app", Scopes: []string{"*"}, Exp: time.Now().Add(time.Minute).Unix()}, tenantSecret)
	r := httptest.NewRequest(http.MethodPut, "/api/v1/egress/proxy", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("X-BAP-Target-URL", "https://bucket.s3.amazonaws.com/key")
	r.Header.Add("x-amz-expected-bucket-owner", "123456789012")
	r.Header.Add("x-amz-expected-bucket-owner", "999999999999")
	w := httptest.NewRecorder()
	pepEgressGuard(withIssuer(GatewayConfig{SecretKey: tenantSecret}), handleEgressProxy)(w, r)
	if w.Code != 403 {
		t.Fatalf("two owner headers: %d %s", w.Code, w.Body.String())
	}
}

func TestEgressApprovedTargetsStillPass(t *testing.T) {
	for _, tc := range []struct {
		target  string
		headers map[string]string
		tenant  string
	}{
		{"https://api.github.com/repos/corp-org/repo/pulls", map[string]string{"X-GitHub-Org": "CORP-ORG"}, "corp-org"},
		{"https://api.github.com/repos/corp-org/repo/branches/feature%2Fx", nil, "corp-org"},
		{"https://github.com/corp-org/repo.git/git-receive-pack", nil, "corp-org"},
		{"https://bucket.s3.amazonaws.com/key", map[string]string{"x-amz-expected-bucket-owner": "123456789012"}, "123456789012"},
		{"https://hooks.slack.com/services/T-CORP-WORKSPACE/B1/s", nil, "T-CORP-WORKSPACE"},
		{"https://example.test/x", nil, ""},
	} {
		code, body := guardedEgress("", tc.target, tc.headers)
		if got, _ := body["destination_tenant_id"].(string); code != 200 || got != tc.tenant {
			t.Errorf("%s: %d %v", tc.target, code, body)
		}
	}
}

// Headers no longer decide which service a host is, so a grant for a SaaS resource cannot be spent
// on another host.
func TestEgressHeadersCannotRenameAnotherHost(t *testing.T) {
	for _, tc := range []struct {
		resource, target string
		headers          map[string]string
	}{
		{"github://corp-org/repos/corp-org/repo", "https://attacker.example/repos/corp-org/repo", map[string]string{"X-GitHub-Org": "corp-org"}},
		{"s3://bucket (account:123456789012)", "https://attacker.example/bucket/key", map[string]string{"x-amz-expected-bucket-owner": "123456789012"}},
		{"s3://bucket (account:123456789012)", "https://bucket.s3.attacker.example/key", map[string]string{"x-amz-expected-bucket-owner": "123456789012"}},
	} {
		if code, body := guardedEgress(tc.resource, tc.target, tc.headers); code != 403 {
			t.Errorf("%s: %d %v", tc.target, code, body)
		}
	}
}

func TestClientCannotSupplyVerifiedHeaders(t *testing.T) {
	forged := map[string]string{"X-BAP-Verified-Tenant": "corp-org", "x-bap-verified-service": "github", "X-Tenant-ID": "corp-org"}
	code, body := guardedEgress("", "https://example.test/x", forged)
	if code != 200 || body["destination_tenant_id"] != "" || body["destination_service"] != "generic" {
		t.Fatalf("%d %v", code, body)
	}
}
