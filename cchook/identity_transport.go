package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type hookCredential struct {
	ServerURL string `json:"server_url"`
	Token     string `json:"session_token"`
}

var hookEnrollment = func() hookCredential {
	path := os.Getenv("BAP_CREDENTIALS")
	if path == "" {
		dir := hookStateDir()
		path = filepath.Join(dir, "credentials.json")
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if home, hErr := os.UserHomeDir(); hErr == nil && home != "" {
				legacy := filepath.Join(home, ".bapstate", "credentials.json")
				if _, lErr := os.Stat(legacy); lErr == nil {
					path = legacy
				}
			}
		}
	}
	var credential hookCredential
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &credential)
	}
	return credential
}

type hookIdentityTransport struct{ next http.RoundTripper }

func (t *hookIdentityTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var privacyErr error
	req, privacyErr = minimizeTelemetryRequest(req)
	if privacyErr != nil {
		return nil, privacyErr
	}
	if strings.HasPrefix(req.URL.Path, "/api/v1/sessions/") && req.Header.Get("Authorization") == "" {
		credential := hookEnrollment()
		origin, err := url.Parse(credential.ServerURL)
		if credential.Token != "" && (err != nil || origin.Scheme != req.URL.Scheme || origin.Host != req.URL.Host || strings.TrimRight(origin.Path, "/") != "") {
			return nil, fmt.Errorf("lifecycle destination conflicts with workstation enrollment")
		}
		if err == nil && credential.Token != "" && origin.Scheme == req.URL.Scheme && origin.Host == req.URL.Host && strings.TrimRight(origin.Path, "/") == "" {
			local := req.URL.Hostname() == "localhost" || req.URL.Hostname() == "127.0.0.1" || req.URL.Hostname() == "::1"
			if req.URL.Scheme != "https" && !local {
				return nil, fmt.Errorf("authenticated lifecycle requires HTTPS")
			}
			req = req.Clone(req.Context())
			req.Header.Set("Authorization", "Bearer "+credential.Token)
		}
	}
	// The revocation list answers anyone and says more to an enrolled workstation. The credential
	// goes along only where that is safe, and the read never fails for want of it.
	if req.URL.Path == "/api/v1/control/revocations" && req.Header.Get("Authorization") == "" {
		credential := hookEnrollment()
		origin, err := url.Parse(credential.ServerURL)
		local := req.URL.Hostname() == "localhost" || req.URL.Hostname() == "127.0.0.1" || req.URL.Hostname() == "::1"
		safe := local || (req.URL.Scheme == "https" && os.Getenv("BAP_INSECURE_SKIP_VERIFY") != "1")
		if safe && err == nil && credential.Token != "" && origin.Scheme == req.URL.Scheme && origin.Host == req.URL.Host && strings.TrimRight(origin.Path, "/") == "" {
			req = req.Clone(req.Context())
			req.Header.Set("Authorization", "Bearer "+credential.Token)
		}
	}
	if fields := strings.Fields(req.Header.Get("Authorization")); len(fields) > 0 {
		req = req.Clone(req.Context())
		if err := setHostProof(req.Header, req.Method, req.URL, fields[len(fields)-1]); err != nil {
			return nil, err
		}
	}
	return t.next.RoundTrip(req)
}

func hookIdentityRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("too many redirects")
	}
	if len(via) > 0 && via[0].Header.Get("Authorization") != "" && (via[0].URL.Scheme != req.URL.Scheme || via[0].URL.Host != req.URL.Host) {
		req.Header.Del("Authorization")
		req.Header.Del(hostProofHeader)
		return fmt.Errorf("authenticated cross-origin redirect refused")
	}
	return nil
}
