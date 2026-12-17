package cmd

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"bap-edge/internal/config"
	"bap-edge/internal/policystore"
)

// The few commands that enroll a workstation without a person signing in need the control plane's
// administrator token. It is read from the environment or a file, never from a command-line value,
// which shell history and other processes can show.
const adminTokenEnv = "BAP_ADMIN_TOKEN"

// readAdminToken takes the token from file, if one is named, and otherwise from the environment.
func readAdminToken(command, file string) (string, error) {
	token := os.Getenv(adminTokenEnv)
	if file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("%s: cannot read the administrator token file: %w", command, err)
		}
		token = string(data)
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", fmt.Errorf("%s needs the control plane's administrator token: set %s or pass --admin-token-file <path>", command, adminTokenEnv)
	}
	return token, nil
}

// requireInsecureTLSGrant refuses --insecure (skip certificate verification) against any control plane
// but this machine, unless the control plane has switched that danger-zone option on. Verification
// is already skipped for this machine alone, so nothing a developer does locally needs the grant;
// a machine that has no control plane yet can never skip verification toward a remote one (use
// --ca-cert for a private CA).
func requireInsecureTLSGrant(insecure bool, server string) error {
	if !insecure {
		return nil
	}
	if u, err := url.Parse(strings.TrimSpace(server)); err == nil && localHost(u.Hostname()) {
		return nil
	}
	ok, why := false, "no danger-zone gate is registered"
	if config.DangerGate != nil {
		ok, why = config.DangerGate(policystore.DangerInsecureTLS)
	}
	if ok {
		return nil
	}
	return fmt.Errorf("--insecure toward %s is a danger-zone option: %s. Use --ca-cert for a private certificate authority", server, why)
}

// localHost reports whether a host name is this machine (localhost, a *.localhost name or a loopback address).
func localHost(host string) bool {
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// checkAdminEndpoint accepts an address the token may be sent to: this machine, or HTTPS with the
// certificate checked.
func checkAdminEndpoint(endpoint string, insecureTLS bool) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("not a control plane address: %q", endpoint)
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback()) {
		return nil
	}
	if u.Scheme != "https" || insecureTLS {
		return fmt.Errorf("the administrator token is sent only over HTTPS with certificate checking, or to this machine; refusing %s://%s", u.Scheme, u.Host)
	}
	return nil
}

// postAsAdmin posts JSON with the administrator token. It follows no redirect, so the token goes
// nowhere but the checked address.
func postAsAdmin(client *http.Client, endpoint, token string, body []byte, insecureTLS bool) (*http.Response, error) {
	if err := checkAdminEndpoint(endpoint, insecureTLS); err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return direct.Do(req)
}
