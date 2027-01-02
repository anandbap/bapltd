package main

// Read-only S3 through token trust (ADR-018). The file given with --aws names the buckets:
//
//	{"buckets": [{"name": "reports", "role_arn": "arn:aws:iam::123456789012:role/build-reader", "region": "us-east-1"}]}
//
// Listing and reading objects is all there is. Any other method, path or query parameter is refused.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

type awsBucket struct {
	Name    string `json:"name"`
	RoleARN string `json:"role_arn"`
	Region  string `json:"region"`
	Account string `json:"-"`
}

type awsTable struct{ buckets map[string]awsBucket }

const s3Prefix = "/aws/s3/"

var (
	bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	awsRegion  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	awsRoleARN = regexp.MustCompile(`^arn:aws:iam::([0-9]{12}):role/[A-Za-z0-9+=,.@_/-]{1,128}$`)
	awsErrCode = regexp.MustCompile(`<Code>([A-Za-z0-9.]{1,64})</Code>`)

	s3ListParams = map[string]bool{"list-type": true, "prefix": true, "delimiter": true, "max-keys": true,
		"continuation-token": true, "start-after": true, "encoding-type": true, "fetch-owner": true}
)

func loadAWS(file string) (*awsTable, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("aws: %w", err)
	}
	var doc struct {
		Buckets []awsBucket `json:"buckets"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("aws: %s: %w", file, err)
	}
	if len(doc.Buckets) == 0 {
		return nil, fmt.Errorf("aws: %s names no buckets", file)
	}
	t := &awsTable{buckets: map[string]awsBucket{}}
	for _, b := range doc.Buckets {
		m := awsRoleARN.FindStringSubmatch(b.RoleARN)
		if !bucketName.MatchString(b.Name) || m == nil || !awsRegion.MatchString(b.Region) {
			return nil, fmt.Errorf("aws: bucket %q needs a valid name, IAM role_arn and region", b.Name)
		}
		if _, dup := t.buckets[b.Name]; dup {
			return nil, fmt.Errorf("aws: bucket %q is named twice", b.Name)
		}
		b.Account = m[1]
		t.buckets[b.Name] = b
	}
	return t, nil
}

// splitS3 reads /aws/s3/<bucket>[/<key>] and returns the key decoded.
func splitS3(escapedPath string) (bucket, key string, ok bool) {
	rest, ok := strings.CutPrefix(escapedPath, s3Prefix)
	if !ok {
		return "", "", false
	}
	bucket, rawKey, _ := strings.Cut(rest, "/")
	key, err := url.PathUnescape(rawKey)
	if err != nil || !bucketName.MatchString(bucket) {
		return "", "", false
	}
	if key != "" {
		// Paths that a server or proxy might rewrite are refused.
		for _, segment := range strings.Split(strings.TrimSuffix(key, "/"), "/") {
			if segment == "" || segment == "." || segment == ".." {
				return "", "", false
			}
		}
	}
	return bucket, key, true
}

// classifyS3 names the action of a request. ok is false for anything that is not a list or a read.
func classifyS3(method, escapedPath string, q url.Values) (action, bucket string, ok bool) {
	bucket, key, ok := splitS3(escapedPath)
	if !ok {
		return "", "", false
	}
	if key == "" {
		if method != http.MethodGet || q.Get("list-type") != "2" {
			return "", "", false
		}
		for name, values := range q {
			if !s3ListParams[name] || len(values) != 1 {
				return "", "", false
			}
		}
		return "aws.s3.list", bucket, true
	}
	if method != http.MethodGet && method != http.MethodHead {
		return "", "", false
	}
	for name, values := range q {
		if name != "x-id" || len(values) != 1 || (values[0] != "GetObject" && values[0] != "HeadObject") {
			return "", "", false
		}
	}
	return "aws.s3.read", bucket, true
}

// operation names a request: the action, the configured bucket and the resource grant rules use.
func (t *awsTable) operation(method, escapedPath, rawQuery string) (action string, b awsBucket, resource string, ok bool) {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", awsBucket{}, "", false
	}
	action, name, ok := classifyS3(method, escapedPath, q)
	if !ok {
		return "", awsBucket{}, "", false
	}
	b, ok = t.buckets[name]
	if !ok {
		return "", awsBucket{}, "", false
	}
	return action, b, "aws://" + b.Account + "/s3/" + b.Name, true
}

func (t *awsTable) mount(mux *http.ServeMux, cfg GatewayConfig, creds *awsCreds) {
	// Tells a client which grant a request will need. It decides nothing.
	mux.HandleFunc("/aws/.well-known/operation", func(w http.ResponseWriter, r *http.Request) {
		p, query, _ := strings.Cut(r.URL.Query().Get("path"), "?")
		action, _, resource, ok := t.operation(strings.ToUpper(r.URL.Query().Get("method")), p, query)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "no action is configured for this method and path"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"api": "aws-s3", "action": action, "resource": resource})
	})
	mux.HandleFunc(s3Prefix, func(w http.ResponseWriter, r *http.Request) {
		action, b, resource, ok := t.operation(r.Method, r.URL.EscapedPath(), r.URL.RawQuery)
		if !ok {
			emitGatewayAudit(cfg, "", "unknown", "unknown", r.URL.Path, r.Method, "deny", "BLOCKED: not a permitted S3 operation", 0, 403)
			writeS3Error(w, http.StatusForbidden, "AccessDenied")
			return
		}
		routed := cfg
		// Rules name the bucket; the key and query are covered by the request digest.
		routed.Derive = func(string, string) (string, string) { return action, resource }
		routed.ResourceExcludesQuery = true
		// The cloud credential is issued against the grant, which only a grant holder has.
		routed.GrantOnly = true
		pepGuard(routed, func(w http.ResponseWriter, r *http.Request) { creds.forward(w, r, b) })(w, r)
	})
}

// writeS3Error answers in S3's own error form. AWS's body is never passed on: a signature error echoes
// the signed request, session token included.
func writeS3Error(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "<Error><Code>"+code+"</Code><Message>BAP gateway: the request was refused</Message></Error>")
}

// forward signs the request with the role's temporary credentials and streams S3's answer back.
func (c *awsCreds) forward(w http.ResponseWriter, r *http.Request, b awsBucket) {
	// The instance carries the BAP session; the grant's subject is shared by every run on the host.
	workload, grant := r.Header.Get("X-BAP-Verified-Instance"), grantToken(r)
	_, key, _ := splitS3(r.URL.EscapedPath())
	creds, err := c.get(r.Context(), workload, grant, b)
	if err != nil {
		status := http.StatusBadGateway
		if err == errCloudRefused {
			status = http.StatusForbidden
		}
		logCloud("no credentials for bucket %s: %v", b.Name, err)
		writeS3Error(w, status, "AccessDenied")
		return
	}

	target, err := url.Parse(c.s3URL(b.Region))
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError")
		return
	}
	target.Path = "/" + b.Name
	if key != "" {
		target.Path += "/" + key
	}
	target.RawPath = awsEncode(target.Path, true)
	target.RawQuery = awsQuery(r.URL.Query())
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), nil)
	if err != nil {
		writeS3Error(w, http.StatusBadGateway, "InternalError")
		return
	}
	for _, h := range []string{"Range", "If-Match", "If-None-Match", "X-Amz-Checksum-Mode"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	signV4(req, creds, b.Region, "s3", time.Now())
	req.Header.Set("Accept-Encoding", "identity") // or Go would unpack a gzip object on the way through
	resp, err := c.client.Do(req)
	if err != nil {
		logCloud("S3 call failed for bucket %s: %v", b.Name, err)
		writeS3Error(w, http.StatusBadGateway, "InternalError")
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode != http.StatusNotModified {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		code := "AccessDenied"
		if m := awsErrCode.FindSubmatch(body); m != nil {
			code = string(m[1])
		}
		writeS3Error(w, resp.StatusCode, code)
		return
	}
	for name, values := range resp.Header {
		switch name {
		case "Connection", "Keep-Alive", "Transfer-Encoding", "Set-Cookie":
		default:
			w.Header()[name] = values
		}
	}
	// The server's short write timeout would cut a large object off.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(15 * time.Minute))
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
