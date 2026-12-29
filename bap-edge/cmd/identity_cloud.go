package cmd

// `bapedge identity cloud exec --gateway URL -- aws ...` runs one AWS command with its S3 calls sent
// through BAP (ADR-018). A loopback proxy, alive only for that command, swaps the SDK's placeholder
// signature for a grant and proof. No AWS key is on this machine.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"bap-edge/internal/config"
	"bap-edge/internal/httptransport"
	"bap-edge/internal/identityd"
)

const cloudUsage = "usage: bapedge identity cloud exec --gateway URL -- aws COMMAND [ARGS...]"

func identityCloud(args []string) error {
	if len(args) == 0 || args[0] != "exec" {
		return errors.New(cloudUsage)
	}
	fs := flag.NewFlagSet("identity cloud exec", flag.ContinueOnError)
	gateway := fs.String("gateway", os.Getenv("BAP_GATEWAY_URL"), "Base URL of the BAP gateway")
	addrFlag := fs.String("addr", "", "Identity service address")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	// Only the AWS CLI, found on PATH: this must not become a way to start other programs unchecked.
	command := fs.Args()
	if len(command) == 0 || command[0] != "aws" {
		return errors.New(cloudUsage)
	}
	*gateway = config.PermittedGatewayURL(*gateway)
	base, err := url.Parse(strings.TrimRight(*gateway, "/"))
	if err != nil || base.Host == "" || base.User != nil || base.Path != "" || (base.Scheme != "http" && base.Scheme != "https") {
		return errors.New("--gateway must be the gateway's origin, for example http://127.0.0.1:8081")
	}
	b := &bapRequester{
		addr: identityAddr(*addrFlag), gateway: base.String(),
		client: &http.Client{Timeout: 30 * time.Second, Transport: httptransport.Hybrid(nil),
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}

	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	accessKey := "BAP" + strings.ToUpper(hex.EncodeToString(raw))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	server := &http.Server{Handler: newCloudProxy(b, accessKey), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = server.Serve(listener) }()

	child := exec.Command(command[0], command[1:]...)
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	child.Env = cloudChildEnv(os.Environ(), "http://"+listener.Addr().String(), accessKey)
	err = child.Run()
	_ = server.Close()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		os.Exit(exit.ExitCode())
	}
	return err
}

// cloudChildEnv points the command's S3 calls at the proxy and removes anything that names a real key.
func cloudChildEnv(env []string, endpoint, accessKey string) []string {
	set := map[string]string{"AWS_ENDPOINT_URL_S3": endpoint, "AWS_ACCESS_KEY_ID": accessKey, "AWS_SECRET_ACCESS_KEY": "placeholder"}
	drop := map[string]bool{"AWS_SESSION_TOKEN": true, "AWS_SECURITY_TOKEN": true, "AWS_PROFILE": true, "AWS_DEFAULT_PROFILE": true}
	region, noProxy := false, "127.0.0.1"
	var out []string
	for _, entry := range env {
		name, value, _ := strings.Cut(entry, "=")
		upper := strings.ToUpper(name) // Windows variable names ignore case
		if _, replaced := set[upper]; replaced || drop[upper] {
			continue
		}
		if upper == "NO_PROXY" {
			if value != "" {
				noProxy = value + ",127.0.0.1"
			}
			continue
		}
		region = region || upper == "AWS_REGION" || upper == "AWS_DEFAULT_REGION"
		out = append(out, entry)
	}
	for name, value := range set {
		out = append(out, name+"="+value)
	}
	if !region {
		out = append(out, "AWS_REGION=us-east-1")
	}
	return append(out, "NO_PROXY="+noProxy)
}

// newCloudProxy serves only callers that sign with this run's key ID.
func newCloudProxy(b *bapRequester, accessKey string) http.Handler {
	// No total timeout: a large download takes as long as it takes.
	stream := &http.Client{Transport: b.client.Transport, CheckRedirect: b.client.CheckRedirect}
	refuse := func(w http.ResponseWriter, status int, message string) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, "<Error><Code>AccessDenied</Code><Message>")
		_ = xml.EscapeText(w, []byte("BAP: "+message))
		_, _ = io.WriteString(w, "</Message></Error>")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Authorization"), "Credential="+accessKey+"/") {
			refuse(w, http.StatusForbidden, "this proxy serves only the command it was started for")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			refuse(w, http.StatusForbidden, "only listing and reading objects is allowed")
			return
		}
		path := "/aws/s3" + r.URL.EscapedPath()
		if r.URL.RawQuery != "" {
			path += "?" + r.URL.RawQuery
		}
		action, resource, ok, err := b.operationAt("/aws/.well-known/operation", r.Method, path)
		if err != nil {
			refuse(w, http.StatusBadGateway, err.Error())
			return
		}
		if !ok {
			refuse(w, http.StatusForbidden, "the gateway does not allow this S3 call")
			return
		}
		target, err := url.Parse(b.gateway + path)
		if err != nil {
			refuse(w, http.StatusBadRequest, "unreadable path")
			return
		}
		headers, outcome, detail := b.sign(action, resource, identityd.PresentRequest{Method: r.Method, URL: target.String()})
		if outcome != "" {
			refuse(w, http.StatusForbidden, detail)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), nil)
		if err != nil {
			refuse(w, http.StatusBadGateway, err.Error())
			return
		}
		for _, h := range []string{"Range", "If-Match", "If-None-Match", "X-Amz-Checksum-Mode"} {
			if v := r.Header.Get(h); v != "" {
				req.Header.Set(h, v)
			}
		}
		req.Header.Set("Accept-Encoding", "identity") // or Go would unpack a gzip object on the way through
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := stream.Do(req)
		if err != nil {
			refuse(w, http.StatusBadGateway, "the gateway is not reachable")
			return
		}
		defer resp.Body.Close()
		for name, values := range resp.Header {
			w.Header()[name] = values
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})
}
