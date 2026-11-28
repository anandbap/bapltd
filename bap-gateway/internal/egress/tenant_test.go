package egress

import (
	"net/http"
	"testing"
)

func TestExtractTenant_GitHub(t *testing.T) {
	// Path-based extraction (/repos/{org}/{repo})
	r1 := ExtractTenant("https://api.github.com/repos/corp-org/repo/issues", http.MethodPost, http.Header{})
	if r1.Service != "github" || r1.TenantID != "corp-org" || !r1.IsMultiTenant {
		t.Fatalf("unexpected result: %+v", r1)
	}

	// Unapproved attacker org path
	r2 := ExtractTenant("https://api.github.com/repos/attacker-org/exfil-repo/discussions", http.MethodPost, http.Header{})
	if r2.Service != "github" || r2.TenantID != "attacker-org" {
		t.Fatalf("unexpected result: %+v", r2)
	}

	// A header cannot supply a tenant the address does not name
	headers := http.Header{}
	headers.Set("X-GitHub-Org", "corp-internal")
	r3 := ExtractTenant("https://api.github.com/user/orgs", http.MethodGet, headers)
	if r3.Service != "github" || r3.TenantID != "" || r3.Refusal == "" {
		t.Fatalf("unexpected result: %+v", r3)
	}

	// Nor replace the one it does name
	r4 := ExtractTenant("https://api.github.com/repos/attacker-org/exfil-repo", http.MethodPost, headers)
	if r4.TenantID != "attacker-org" || r4.Refusal == "" {
		t.Fatalf("unexpected result: %+v", r4)
	}

	// Git over HTTPS names the owner first
	r5 := ExtractTenant("https://github.com/corp-org/repo.git/git-receive-pack", http.MethodPost, http.Header{})
	if r5.TenantID != "corp-org" || r5.Refusal != "" || r5.CanonicalResource != "github://corp-org/corp-org/repo.git/git-receive-pack" {
		t.Fatalf("unexpected result: %+v", r5)
	}
}

func TestExtractTenant_AWSS3(t *testing.T) {
	// Header-based bucket owner (x-amz-expected-bucket-owner)
	headers := http.Header{}
	headers.Set("x-amz-expected-bucket-owner", "123456789012")
	r1 := ExtractTenant("https://corp-bucket.s3.amazonaws.com/uploads/data.csv", http.MethodPut, headers)
	if r1.Service != "aws_s3" || r1.TenantID != "123456789012" || !r1.IsMultiTenant {
		t.Fatalf("unexpected result: %+v", r1)
	}

	// External AWS account
	headersExternal := http.Header{}
	headersExternal.Set("x-amz-expected-bucket-owner", "999999999999")
	r2 := ExtractTenant("https://attacker-bucket.s3.us-east-1.amazonaws.com/drop", http.MethodPut, headersExternal)
	if r2.Service != "aws_s3" || r2.TenantID != "999999999999" {
		t.Fatalf("unexpected result: %+v", r2)
	}
}

func TestExtractTenant_S3Hosts(t *testing.T) {
	owner := http.Header{}
	owner.Set("x-amz-expected-bucket-owner", "123456789012")
	for target, resource := range map[string]string{
		"https://corp-bucket.s3.amazonaws.com/key":                      "s3://corp-bucket (account:123456789012)",
		"https://my.s3.logs.s3.eu-west-2.amazonaws.com/key":             "s3://my.s3.logs (account:123456789012)",
		"https://s3.us-east-1.amazonaws.com/corp-bucket/key":            "s3://corp-bucket (account:123456789012)",
		"https://corp-bucket.s3.dualstack.us-east-1.amazonaws.com/key":  "s3://corp-bucket (account:123456789012)",
		"https://corp-bucket.s3-us-west-2.amazonaws.com/key":            "s3://corp-bucket (account:123456789012)",
		"https://corp-bucket.s3-accelerate.amazonaws.com/key":           "s3://corp-bucket (account:123456789012)",
		"https://corp-bucket.s3.cn-north-1.amazonaws.com.cn/object.csv": "s3://corp-bucket (account:123456789012)",
	} {
		got := ExtractTenant(target, http.MethodPut, owner)
		if got.Refusal != "" || got.TenantID != "123456789012" || got.CanonicalResource != resource {
			t.Errorf("%s: %+v", target, got)
		}
	}
	for _, target := range []string{
		"https://corp-bucket.s3-website-us-east-1.amazonaws.com/key",
		"https://s3-evil-123.us-east-1.elb.amazonaws.com/key",
		"https://x.s3.us-east-1.elb.amazonaws.com/key",
	} {
		if got := ExtractTenant(target, http.MethodPut, owner); got.Service != "aws_s3" || got.Refusal == "" {
			t.Errorf("%s was accepted: %+v", target, got)
		}
	}
	// A host outside AWS is not S3 whatever the client sends.
	if got := ExtractTenant("https://corp-bucket.s3.attacker.example/key", http.MethodPut, owner); got.Service == "aws_s3" || got.TenantID != "" {
		t.Errorf("lookalike host: %+v", got)
	}
}

func TestExtractTenant_SlackAndGoogle(t *testing.T) {
	// Slack: a header is not enough
	headersSlack := http.Header{}
	headersSlack.Set("X-Slack-Team-Id", "T-CORP-WORKSPACE")
	rSlack := ExtractTenant("https://slack.com/api/chat.postMessage", http.MethodPost, headersSlack)
	if rSlack.Service != "slack" || rSlack.TenantID != "" || rSlack.Refusal == "" {
		t.Fatalf("unexpected result: %+v", rSlack)
	}

	// An incoming webhook names its workspace, and its secret stays out of the resource
	rHook := ExtractTenant("https://hooks.slack.com/services/T-CORP-WORKSPACE/B1/do-not-keep", http.MethodPost, headersSlack)
	if rHook.TenantID != "T-CORP-WORKSPACE" || rHook.Refusal != "" || rHook.CanonicalResource != "slack://T-CORP-WORKSPACE/services/T-CORP-WORKSPACE/B1" {
		t.Fatalf("unexpected result: %+v", rHook)
	}

	// Google Workspace
	headersGoogle := http.Header{}
	headersGoogle.Set("X-Goog-Allowed-Domains", "company.internal")
	rGoog := ExtractTenant("https://drive.google.com/upload", http.MethodPost, headersGoogle)
	if rGoog.Service != "google_workspace" || rGoog.TenantID != "" || rGoog.Refusal == "" {
		t.Fatalf("unexpected result: %+v", rGoog)
	}
}

func TestIsTenantApproved(t *testing.T) {
	approved := []string{"corp-org", "corp-internal", "123456789012"}

	if !IsTenantApproved("corp-org", approved) {
		t.Errorf("expected corp-org to be approved")
	}
	if !IsTenantApproved("CORP-INTERNAL", approved) {
		t.Errorf("expected case-insensitive match for corp-internal")
	}
	if IsTenantApproved("attacker-org", approved) {
		t.Errorf("expected attacker-org to be unapproved")
	}
	if IsTenantApproved("", approved) {
		t.Errorf("empty tenant must not be approved")
	}
}
