package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestClassifyS3(t *testing.T) {
	for _, c := range []struct{ method, target, want string }{
		{"GET", "/aws/s3/reports?list-type=2&prefix=a/", "aws.s3.list"},
		{"GET", "/aws/s3/reports/?list-type=2", "aws.s3.list"},
		{"GET", "/aws/s3/reports/a%20b.txt", "aws.s3.read"},
		{"HEAD", "/aws/s3/reports/dir/a.txt", "aws.s3.read"},
		{"GET", "/aws/s3/reports/a.txt?x-id=GetObject", "aws.s3.read"},
		{"PUT", "/aws/s3/reports/a.txt", ""},
		{"POST", "/aws/s3/reports/a.txt", ""},
		{"DELETE", "/aws/s3/reports/a.txt", ""},
		{"GET", "/aws/s3/reports", ""},
		{"GET", "/aws/s3/reports?acl", ""},
		{"GET", "/aws/s3/reports?list-type=2&versions", ""},
		{"GET", "/aws/s3/reports/a.txt?tagging", ""},
		{"GET", "/aws/s3/reports/a.txt?versionId=1", ""},
		{"GET", "/aws/s3/?list-type=2", ""},
		{"GET", "/aws/s3/Re_ports/a", ""},
		{"GET", "/aws/s3/reports/a/%2E%2E/b", ""},
		{"GET", "/aws/s3/reports/a//b", ""},
	} {
		u, err := url.Parse(c.target)
		if err != nil {
			t.Fatal(err)
		}
		action, _, ok := classifyS3(c.method, u.EscapedPath(), u.Query())
		if action != c.want || ok != (c.want != "") {
			t.Errorf("%s %s = %q %v, want %q", c.method, c.target, action, ok, c.want)
		}
	}
}

func awsFile(t *testing.T, content string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "aws.json")
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

const oneBucket = `{"name":"reports","role_arn":"arn:aws:iam::123456789012:role/build-reader","region":"us-east-1"}`

func TestLoadAWSRefuses(t *testing.T) {
	for name, content := range map[string]string{
		"no buckets":    `{"buckets":[]}`,
		"bad ARN":       `{"buckets":[{"name":"reports","role_arn":"x","region":"us-east-1"}]}`,
		"bad region":    `{"buckets":[{"name":"reports","role_arn":"arn:aws:iam::123456789012:role/r","region":"evil.example"}]}`,
		"duplicate":     `{"buckets":[` + oneBucket + `,` + oneBucket + `]}`,
		"unknown field": `{"buckets":[` + oneBucket + `],"extra":1}`,
	} {
		if _, err := loadAWS(awsFile(t, content)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	table, err := loadAWS(awsFile(t, `{"buckets":[`+oneBucket+`]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, resource, ok := table.operation("GET", "/aws/s3/reports/a", ""); !ok || resource != "aws://123456789012/s3/reports" {
		t.Fatal(resource, ok)
	}
	if _, _, _, ok := table.operation("GET", "/aws/s3/other/a", ""); ok {
		t.Fatal("a bucket that is not configured was named")
	}
}

// The worked example "GET Object" from AWS's Signature Version 4 documentation for S3.
func TestSignV4MatchesAWSExample(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	signV4(req, awsSecret{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
		"us-east-1", "s3", time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC))
	const want = "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got := req.Header.Get("Authorization"); !strings.HasSuffix(got, want) ||
		!strings.Contains(got, "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date") {
		t.Fatal(got)
	}
}

// fakeAWS stands in for the control plane's token route, STS and S3.
type fakeAWS struct {
	tokenStatus, stsStatus, s3Status int
	stsCalls                         int
	s3Request                        *http.Request
}

func newFakeAWS(t *testing.T) (*fakeAWS, *awsCreds) {
	t.Helper()
	f := &fakeAWS{tokenStatus: 200, stsStatus: 200, s3Status: 200}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/v1/cloud/token":
			w.WriteHeader(f.tokenStatus)
			_, _ = io.WriteString(w, `{"token":"role-token"}`)
		case r.URL.Path == "/sts":
			f.stsCalls++
			w.WriteHeader(f.stsStatus)
			_, _ = io.WriteString(w, `<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>`+
				`<AccessKeyId>ASIATEST</AccessKeyId><SecretAccessKey>sts-secret</SecretAccessKey><SessionToken>sts-session</SessionToken>`+
				`<Expiration>`+time.Now().Add(15*time.Minute).UTC().Format(time.RFC3339)+`</Expiration>`+
				`</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`)
		default:
			f.s3Request = r.Clone(r.Context())
			w.WriteHeader(f.s3Status)
			if f.s3Status >= 300 {
				_, _ = io.WriteString(w, "<Error><Code>SignatureDoesNotMatch</Code><CanonicalRequest>x-amz-security-token:sts-session</CanonicalRequest></Error>")
				return
			}
			_, _ = io.WriteString(w, "object-bytes")
		}
	}))
	t.Cleanup(srv.Close)
	creds := newAWSCreds(GatewayConfig{ControlPlane: srv.URL, GatewayToken: "gw"})
	creds.stsURL = func(string) string { return srv.URL + "/sts" }
	creds.s3URL = func(string) string { return srv.URL }
	return f, creds
}

var testBucket = awsBucket{Name: "reports", RoleARN: "arn:aws:iam::123456789012:role/build-reader", Region: "us-east-1", Account: "123456789012"}

func forward(creds *awsCreds, target, workload string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.Header.Set("Authorization", "DPoP grant")
	r.Header.Set("DPoP", "proof")
	r.Header.Set("X-BAP-Verified-Instance", workload)
	r.Header.Set("Range", "bytes=0-3")
	w := httptest.NewRecorder()
	creds.forward(w, r, testBucket)
	return w
}

func TestS3ReadIsSignedAndForwarded(t *testing.T) {
	f, creds := newFakeAWS(t)
	w := forward(creds, "/aws/s3/reports/a%20b%2Bc%C3%A9.txt", "spiffe://td/role/r/session/one")
	if w.Code != 200 || w.Body.String() != "object-bytes" {
		t.Fatal(w.Code, w.Body.String())
	}
	got := f.s3Request
	if got.URL.EscapedPath() != "/reports/a%20b%2Bc%C3%A9.txt" || got.Header.Get("Range") != "bytes=0-3" {
		t.Fatal(got.URL.EscapedPath(), got.Header)
	}
	if !strings.HasPrefix(got.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=ASIATEST/") ||
		got.Header.Get("X-Amz-Security-Token") != "sts-session" {
		t.Fatal(got.Header)
	}
	if got.Header.Get("DPoP") != "" || got.Header.Get("X-BAP-Verified-Instance") != "" {
		t.Fatal("BAP headers reached S3", got.Header)
	}
}

// The whole route: the grant guard, then the token, STS and S3.
func TestS3RouteIsGuardedByTheBucketGrant(t *testing.T) {
	var s3Path, s3Query, sessionSent, granted string
	srv := httptest.NewServer(issuerHandler(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oauth2/introspect":
			// As the control plane does: the gateway says what is being done, and the grant must match it.
			if r.FormValue("bap_action") != "aws.s3.list" || r.FormValue("bap_resource") != granted {
				writeJSON(w, http.StatusOK, map[string]any{"active": false, "bap_reason": "resource mismatch"})
				return
			}
			answer := activeFor("grant-aws", "agent-1", "app-1")
			answer["urn:bap:claims"] = map[string]any{"app_id": "app-1", "instance": "spiffe://bap.test/role/test/session/0"}
			writeJSON(w, http.StatusOK, answer)
		case "/api/v1/cloud/token":
			_, _ = io.WriteString(w, `{"token":"role-token"}`)
		case "/sts":
			sessionSent = r.FormValue("RoleSessionName")
			_, _ = io.WriteString(w, `<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIATEST</AccessKeyId>`+
				`<SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>`+
				`</Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`)
		case "/reports":
			s3Path, s3Query = r.URL.Path, r.URL.RawQuery
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	cfg := withIssuer(GatewayConfig{ControlPlane: srv.URL, GatewayToken: "gw", UseConsume: true})
	table, err := loadAWS(awsFile(t, `{"buckets":[`+oneBucket+`]}`))
	if err != nil {
		t.Fatal(err)
	}
	creds := newAWSCreds(cfg)
	creds.stsURL = func(string) string { return srv.URL + "/sts" }
	creds.s3URL = func(string) string { return srv.URL }
	mux := http.NewServeMux()
	table.mount(mux, cfg, creds)

	list := func(resource string) int {
		granted = resource
		r := httptest.NewRequest(http.MethodGet, "/aws/s3/reports?list-type=2&prefix=a%2F", nil)
		authorize(r, makeTestToken(TokenClaims{GrantID: "grant-aws", Sub: "agent-1", AppID: "app-1", Scopes: []string{"*"},
			Action: "aws.s3.list", Resource: resource}, tenantSecret))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w.Code
	}
	if code := list("aws://123456789012/s3/other"); code != http.StatusForbidden || s3Path != "" {
		t.Fatal("a grant for another bucket was accepted:", code)
	}
	if code := list("aws://123456789012/s3/reports"); code != http.StatusOK {
		t.Fatal(code)
	}
	if s3Path != "/reports" || s3Query != "list-type=2&prefix=a%2F" || sessionSent != "bap-0" {
		t.Fatal(s3Path, s3Query, sessionSent)
	}
}

func TestCredentialsAreCachedButPermissionIsNot(t *testing.T) {
	f, creds := newFakeAWS(t)
	forward(creds, "/aws/s3/reports/a", "spiffe://td/role/r/session/one")
	forward(creds, "/aws/s3/reports/a", "spiffe://td/role/r/session/one")
	if f.stsCalls != 1 {
		t.Fatal("STS calls:", f.stsCalls)
	}
	forward(creds, "/aws/s3/reports/a", "spiffe://td/role/r/session/two")
	if f.stsCalls != 2 {
		t.Fatal("another workload reused credentials:", f.stsCalls)
	}
	f.tokenStatus = 403
	if w := forward(creds, "/aws/s3/reports/a", "spiffe://td/role/r/session/one"); w.Code != 403 {
		t.Fatal("refused by the control plane but forwarded:", w.Code)
	}
}

func TestAWSRefusalLeaksNothing(t *testing.T) {
	f, creds := newFakeAWS(t)
	f.stsStatus = 403
	if w := forward(creds, "/aws/s3/reports/a", "w"); w.Code != 502 {
		t.Fatal(w.Code)
	}
	f.stsStatus, f.s3Status = 200, 403
	w := forward(creds, "/aws/s3/reports/a", "w")
	if w.Code != 403 || strings.Contains(w.Body.String(), "sts-session") || !strings.Contains(w.Body.String(), "SignatureDoesNotMatch") {
		t.Fatal(w.Code, w.Body.String())
	}
}
