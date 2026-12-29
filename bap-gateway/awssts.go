package main

// Temporary AWS credentials and request signing for ADR-018. Credentials live in this process's memory
// only: they are never logged, written or returned.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type awsSecret struct {
	AccessKeyID, SecretAccessKey, SessionToken string
	Expires                                    time.Time
}

var errCloudRefused = errors.New("the control plane refused cloud access")

type awsCreds struct {
	controlPlane, gatewayToken string
	client                     *http.Client
	stsURL, s3URL              func(region string) string

	mu    sync.Mutex
	cache map[string]awsSecret
}

func newAWSCreds(cfg GatewayConfig) *awsCreds {
	return &awsCreds{
		controlPlane: cfg.ControlPlane, gatewayToken: cfg.GatewayToken,
		client: &http.Client{Transport: backendTransport(),
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		stsURL: func(region string) string { return "https://sts." + region + ".amazonaws.com/" },
		s3URL:  func(region string) string { return "https://s3." + region + ".amazonaws.com" },
		cache:  map[string]awsSecret{},
	}
}

func logCloud(format string, args ...any) { log.Printf("[BAP-GATEWAY-AWS] "+format, args...) }

// get returns credentials for the bucket's role. The control plane is asked on every call, so that a
// removed rule or a kill switch stops the next request even while AWS credentials are still cached.
func (c *awsCreds) get(ctx context.Context, workload, grant string, b awsBucket) (awsSecret, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	token, err := c.cloudToken(ctx, grant, b.RoleARN)
	if err != nil {
		return awsSecret{}, err
	}
	key := workload + "|" + b.RoleARN + "|" + b.Region
	c.mu.Lock()
	have, ok := c.cache[key]
	c.mu.Unlock()
	if ok && time.Until(have.Expires) > time.Minute {
		return have, nil
	}
	got, err := c.assume(ctx, token, workload, b)
	if err != nil {
		return awsSecret{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range c.cache {
		if time.Now().After(v.Expires) {
			delete(c.cache, k)
		}
	}
	c.cache[key] = got
	return got, nil
}

func (c *awsCreds) cloudToken(ctx context.Context, grant, roleARN string) (string, error) {
	body, _ := json.Marshal(map[string]string{"grant": grant, "role_arn": roleARN})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.controlPlane+"/api/v1/cloud/token", strings.NewReader(string(body)))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-BAP-Gateway-Token", c.gatewayToken)
	resp, err := c.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("control plane unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		return "", errCloudRefused
	}
	var out struct {
		Token string `json:"token"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out) != nil || out.Token == "" {
		return "", fmt.Errorf("control plane returned HTTP %d for the cloud token", resp.StatusCode)
	}
	return out.Token, nil
}

var notSessionName = regexp.MustCompile(`[^A-Za-z0-9_+=,.@-]`)

// sessionName puts the BAP session into CloudTrail.
func sessionName(workload string) string {
	_, session, ok := strings.Cut(workload, "/session/")
	if !ok {
		session = workload
	}
	name := "bap-" + notSessionName.ReplaceAllString(session, "-")
	return name[:min(len(name), 64)]
}

// assume trades a role token for temporary credentials. The call carries no AWS signature.
func (c *awsCreds) assume(ctx context.Context, token, workload string, b awsBucket) (awsSecret, error) {
	form := url.Values{"Action": {"AssumeRoleWithWebIdentity"}, "Version": {"2011-06-15"}, "DurationSeconds": {"900"},
		"RoleArn": {b.RoleARN}, "RoleSessionName": {sessionName(workload)}, "WebIdentityToken": {token}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.stsURL(b.Region), strings.NewReader(form.Encode()))
	if err != nil {
		return awsSecret{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.client.Do(req)
	if err != nil {
		return awsSecret{}, fmt.Errorf("STS unreachable: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		code := "unknown"
		if m := awsErrCode.FindSubmatch(body); m != nil {
			code = string(m[1])
		}
		return awsSecret{}, fmt.Errorf("STS returned HTTP %d (%s)", resp.StatusCode, code)
	}
	var out struct {
		Credentials struct {
			AccessKeyID     string    `xml:"AccessKeyId"`
			SecretAccessKey string    `xml:"SecretAccessKey"`
			SessionToken    string    `xml:"SessionToken"`
			Expiration      time.Time `xml:"Expiration"`
		} `xml:"AssumeRoleWithWebIdentityResult>Credentials"`
	}
	if err := xml.Unmarshal(body, &out); err != nil || out.Credentials.AccessKeyID == "" {
		return awsSecret{}, errors.New("STS returned no credentials")
	}
	got := out.Credentials
	return awsSecret{got.AccessKeyID, got.SecretAccessKey, got.SessionToken, got.Expiration}, nil
}

// awsEncode percent-encodes as Signature Version 4 requires.
func awsEncode(s string, keepSlash bool) string {
	var out strings.Builder
	for _, c := range []byte(s) {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-_.~", c) >= 0 || (c == '/' && keepSlash) {
			out.WriteByte(c)
		} else {
			fmt.Fprintf(&out, "%%%02X", c)
		}
	}
	return out.String()
}

func awsQuery(q url.Values) string {
	var parts []string
	for name, values := range q {
		for _, v := range values {
			parts = append(parts, awsEncode(name, false)+"="+awsEncode(v, false))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "&")
}

const emptyBodySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// signV4 signs a request with no body. The URL's path and query must already be in AWS's encoding.
// Every header set on req is signed.
func signV4(req *http.Request, c awsSecret, region, service string, now time.Time) {
	stamp := now.UTC().Format("20060102T150405Z")
	req.Header.Set("X-Amz-Date", stamp)
	req.Header.Set("X-Amz-Content-Sha256", emptyBodySHA256)
	if c.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", c.SessionToken)
	}
	values := map[string]string{"host": req.URL.Host}
	for name := range req.Header {
		values[strings.ToLower(name)] = strings.TrimSpace(req.Header.Get(name))
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	var headers strings.Builder
	for _, name := range names {
		headers.WriteString(name + ":" + values[name] + "\n")
	}
	signed := strings.Join(names, ";")
	canonical := strings.Join([]string{req.Method, req.URL.EscapedPath(), req.URL.RawQuery, headers.String(), signed, emptyBodySHA256}, "\n")
	scope := stamp[:8] + "/" + region + "/" + service + "/aws4_request"
	digest := sha256.Sum256([]byte(canonical))
	key := []byte("AWS4" + c.SecretAccessKey)
	for _, part := range []string{stamp[:8], region, service, "aws4_request", "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hex.EncodeToString(digest[:])} {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(part))
		key = mac.Sum(nil)
	}
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.AccessKeyID+"/"+scope+
		",SignedHeaders="+signed+",Signature="+hex.EncodeToString(key))
}
