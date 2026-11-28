package egress

import (
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"unicode"
)

// DefaultApprovedTenants lists the baseline approved enterprise tenant identifiers.
// Can be augmented or overridden via the BAP_APPROVED_TENANTS environment variable (comma-separated).
var DefaultApprovedTenants = []string{
	"corp-org",
	"corp-internal",
	"123456789012",
	"T-CORP-WORKSPACE",
	"company.internal",
}

// ExtractionResult captures the parsed SaaS service and tenant context for an egress request.
type ExtractionResult struct {
	Service           string // "github", "aws_s3", "slack", "google_workspace", "generic", "unknown"
	TenantID          string // Destination organization, workspace or account
	CanonicalResource string // Normalized destination target (e.g., "github://corp-org/repos/corp-org/repo")
	IsMultiTenant     bool   // True if destination is a multi-tenant cloud service requiring identity verification
	Claimed           bool   // True if TenantID is only what the client said
	Refusal           string // Why the request cannot be accepted, whichever tenants are approved
}

const (
	notAbsoluteTarget = "the target must be an absolute http or https address"
	awsRegion         = `[a-z]{2}(?:-gov)?-[a-z]+-[0-9]`
)

// s3APIHost matches the S3 API endpoints, where S3 itself checks x-amz-expected-bucket-owner. The
// first group is the bucket of a virtual-hosted address.
var s3APIHost = regexp.MustCompile(`^(?:(.+)\.)?(?:s3|s3-accelerate|s3-fips|s3-` + awsRegion + `)(?:\.dualstack)?(?:\.` + awsRegion + `)?\.amazonaws\.com(?:\.cn)?$`)

// ExtractTenant works out the destination service and tenant of an egress request. The service comes
// from the target's host and the tenant from the target address. A client header never supplies or
// replaces the tenant of a recognized service, with one exception: x-amz-expected-bucket-owner,
// which S3 checks if it receives it.
func ExtractTenant(rawURL, method string, headers http.Header) ExtractionResult {
	target, host, refusal := parseTarget(rawURL)
	if refusal != "" {
		return ExtractionResult{Service: "unknown", Refusal: refusal}
	}
	switch {
	case isGitHub(host):
		return gitHubTenant(target, host, headers)
	case isAWSS3(host):
		return s3Tenant(target, host, headers)
	case isSlack(host):
		return slackTenant(target, host, headers)
	case isGoogleWorkspace(host):
		return ExtractionResult{Service: "google_workspace", IsMultiTenant: true,
			CanonicalResource: "google://unknown" + target.Path,
			Refusal:           "a Google address does not show which organization owns the target"}
	}

	// Any other host is permitted or not by its grant. A tenant header can only get the request
	// refused, since leaving it out is allowed.
	res := ExtractionResult{Service: "unknown", CanonicalResource: host + target.Path}
	for _, name := range []string{"X-Tenant-ID", "X-Org-ID", "X-Account-ID"} {
		if claimed := headers.Get(name); claimed != "" {
			res.Service, res.TenantID, res.IsMultiTenant, res.Claimed = "generic", claimed, true, true
			break
		}
	}
	return res
}

// parseTarget accepts only targets whose host and path mean one thing.
func parseTarget(rawURL string) (*url.URL, string, string) {
	target, err := url.Parse(rawURL)
	if err != nil || strings.Contains(rawURL, `\`) || (target.Scheme != "http" && target.Scheme != "https") {
		return nil, "", notAbsoluteTarget
	}
	name := target.Hostname()
	// Checked before lowering the case, which turns some other characters into ASCII letters.
	if strings.IndexFunc(name, func(r rune) bool { return r > unicode.MaxASCII }) >= 0 {
		return nil, "", "the target host must be plain ASCII"
	}
	host := strings.TrimRight(strings.ToLower(name), ".")
	if host == "" {
		return nil, "", notAbsoluteTarget
	}
	for _, segment := range strings.FieldsFunc(target.Path, isPathSeparator) {
		if segment == "." || segment == ".." {
			return nil, "", "the target path must not contain . or .. segments"
		}
	}
	return target, host, ""
}

func isPathSeparator(r rune) bool { return r == '/' || r == '\\' }

// pathSegments splits the path as it was sent, so an encoded slash stays inside its segment.
func pathSegments(target *url.URL) []string {
	return strings.Split(strings.TrimPrefix(target.EscapedPath(), "/"), "/")
}

// namedSegment decodes one segment, and returns nothing if it is missing or hides a separator.
func namedSegment(segments []string, at int) string {
	if at >= len(segments) {
		return ""
	}
	name, err := url.PathUnescape(segments[at])
	if err != nil || strings.IndexFunc(name, isPathSeparator) >= 0 {
		return ""
	}
	return name
}

// contradicting reports whether any of the values names a tenant other than the one established.
func contradicting(tenant string, values ...[]string) bool {
	for _, group := range values {
		for _, value := range group {
			if !strings.EqualFold(strings.TrimSpace(value), tenant) {
				return true
			}
		}
	}
	return false
}

const contradiction = "a request header or parameter names a different tenant than the target"

func gitHubTenant(target *url.URL, host string, headers http.Header) ExtractionResult {
	segments := pathSegments(target)
	var owner string
	switch host {
	case "api.github.com", "uploads.github.com":
		if segments[0] == "repos" || segments[0] == "orgs" {
			owner = namedSegment(segments, 1)
		}
	case "github.com", "www.github.com":
		if segments[0] == "orgs" {
			owner = namedSegment(segments, 1)
		} else {
			owner = namedSegment(segments, 0)
		}
	}
	res := ExtractionResult{Service: "github", IsMultiTenant: true, TenantID: owner}
	if owner == "" {
		res.CanonicalResource = "github://unknown" + target.Path
		res.Refusal = "the GitHub address does not name an organization or owner"
		return res
	}
	res.CanonicalResource = "github://" + owner + target.Path
	if contradicting(owner, headers.Values("X-GitHub-Org"), headers.Values("X-Tenant-ID")) {
		res.Refusal = contradiction
	}
	return res
}

func s3Tenant(target *url.URL, host string, headers http.Header) ExtractionResult {
	res := ExtractionResult{Service: "aws_s3", IsMultiTenant: true}
	match := s3APIHost.FindStringSubmatch(host)
	if match == nil {
		res.CanonicalResource = host + target.Path
		res.Refusal = "this S3 endpoint is not one where the bucket owner is checked"
		return res
	}
	bucket := match[1]
	if bucket == "" {
		bucket = namedSegment(pathSegments(target), 0)
	}
	if bucket == "" {
		bucket = "unknown-bucket"
	}
	res.CanonicalResource = "s3://" + bucket
	owners := headers.Values("x-amz-expected-bucket-owner")
	if len(owners) != 1 || owners[0] == "" {
		res.Refusal = "S3 egress needs exactly one x-amz-expected-bucket-owner header"
		return res
	}
	res.TenantID = owners[0]
	res.CanonicalResource += " (account:" + res.TenantID + ")"
	if contradicting(res.TenantID, headers.Values("x-amz-account-id"), headers.Values("x-amz-bucket-owner"), headers.Values("X-Tenant-ID")) {
		res.Refusal = contradiction
	}
	return res
}

// slackTenant knows one address that names its workspace: an incoming webhook,
// hooks.slack.com/services/{workspace}/{app}/{secret}. The secret is left out of the resource.
func slackTenant(target *url.URL, host string, headers http.Header) ExtractionResult {
	res := ExtractionResult{Service: "slack", IsMultiTenant: true}
	segments := pathSegments(target)
	var team, app string
	if host == "hooks.slack.com" && segments[0] == "services" {
		team, app = namedSegment(segments, 1), namedSegment(segments, 2)
	}
	if team == "" || app == "" {
		res.CanonicalResource = "slack://unknown" + target.Path
		res.Refusal = "the Slack address does not name the workspace; only incoming webhooks do"
		return res
	}
	res.TenantID = team
	res.CanonicalResource = "slack://" + team + "/services/" + team + "/" + app
	if contradicting(team, headers.Values("X-Slack-Team-Id"), headers.Values("X-Slack-Workspace"), headers.Values("X-Tenant-ID"), target.Query()["team_id"]) {
		res.Refusal = contradiction
	}
	return res
}

// GetApprovedTenants returns the list of valid enterprise tenants configured or defaulted.
func GetApprovedTenants() []string {
	if envList := os.Getenv("BAP_APPROVED_TENANTS"); envList != "" {
		parts := strings.Split(envList, ",")
		var clean []string
		for _, p := range parts {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				clean = append(clean, trimmed)
			}
		}
		if len(clean) > 0 {
			return clean
		}
	}
	return DefaultApprovedTenants
}

// IsTenantApproved checks whether tenantID is member of the approved tenant set (case-insensitive).
func IsTenantApproved(tenantID string, approvedList []string) bool {
	if tenantID == "" {
		return false
	}
	norm := strings.TrimSpace(strings.ToLower(tenantID))
	for _, a := range approvedList {
		if strings.TrimSpace(strings.ToLower(a)) == norm {
			return true
		}
	}
	return false
}

func isGitHub(host string) bool {
	return host == "github.com" || strings.HasSuffix(host, ".github.com")
}

// isAWSS3 reports any S3 endpoint under the AWS domain. Which of them can be accepted is decided by
// s3APIHost.
func isAWSS3(host string) bool {
	if !strings.HasSuffix(host, ".amazonaws.com") && !strings.HasSuffix(host, ".amazonaws.com.cn") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "s3" || strings.HasPrefix(label, "s3-") {
			return true
		}
	}
	return false
}

func isSlack(host string) bool {
	return host == "slack.com" || strings.HasSuffix(host, ".slack.com")
}

func isGoogleWorkspace(host string) bool {
	return host == "googleapis.com" || strings.HasSuffix(host, ".googleapis.com") || host == "drive.google.com" || host == "docs.google.com"
}
