//go:build windows

package cmd

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bap-edge/internal/capability"
	"bap-edge/internal/egress"
	"bap-edge/internal/learn"
)

// TestMain lets this test binary play two roles inside the sandbox: the egress relay shim
// (`__shim`) and a tiny HTTP client (`-bapclient`) that reports what it could reach.
func TestMain(m *testing.M) {
	if runClaudeStartupFixture() {
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "__shim" {
		code, _ := egress.RunShim(egress.ParseShimArgs(os.Args[2:]))
		os.Exit(code)
	}
	if len(os.Args) > 3 && os.Args[1] == "-bapmodel" {
		os.Exit(reportModelRoute(os.Args[2], os.Args[3]))
	}
	if len(os.Args) > 3 && os.Args[1] == "-bapclient" {
		var out []string
		// 1. Direct connection, ignoring the proxy: the sandbox has no network of its own.
		if c, err := net.DialTimeout("tcp", os.Args[3], 1*time.Second); err == nil {
			c.Close()
			out = append(out, "direct=reachable")
		} else {
			out = append(out, "direct=blocked")
		}
		// 2. Through HTTP_PROXY, which the shim sets: this is the only way out.
		pu, _ := url.Parse(os.Getenv("HTTP_PROXY"))
		client := &http.Client{
			Transport: &http.Transport{
				Proxy:             http.ProxyURL(pu),
				DisableKeepAlives: true,
			},
			Timeout: 5 * time.Second,
		}
		for _, u := range strings.Split(os.Args[4], ",") {
			// Go never proxies loopback destinations by default, so use the proxy from the environment explicitly.
			resp, err := client.Get(u)
			if err != nil {
				out = append(out, "GET "+u+" err")
				continue
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			out = append(out, fmt.Sprintf("GET %s %d %s", u, resp.StatusCode, strings.ReplaceAll(strings.TrimSpace(string(b)), "\n", " ")))
		}
		_ = os.WriteFile(filepath.Join(os.Args[2], "client.txt"), []byte(strings.Join(out, "\n")), 0o600)
		os.Exit(0)
	}
	if d, err := os.MkdirTemp("", "bapstate"); err == nil {
		os.Setenv("BAP_STATE_DIR", d)
	}
	// The workstation's own enforcement mode must not decide what these tests see.
	os.Setenv("BAP_ENFORCEMENT_MODE", "enforce")
	os.Exit(m.Run())
}

func skipIfContainmentUnsupported(t *testing.T, err error) {
	t.Helper()
	for _, sign := range []string{"access permissions", "CreateAppContainerProfile", "DeriveAppContainerSid", "The parameter is incorrect"} {
		if strings.Contains(err.Error(), sign) {
			t.Skipf("appcontainer / unix socket unsupported in this environment: %v", err)
		}
	}
}

// reportModelRoute runs inside the sandbox. It calls the model gateway the way an agent would, using
// only the environment the shim set, and also tries the gateway's own socket directly.
func reportModelRoute(workspace, gatewaySocket string) int {
	var out []string
	for _, name := range []string{"ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "NO_PROXY", "CLAUDE_CONFIG_DIR"} {
		out = append(out, name+"="+os.Getenv(name))
	}
	// Go never proxies loopback, so this does not show that another runtime honours NO_PROXY.
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequest("GET", os.Getenv("ANTHROPIC_BASE_URL")+"/probe", nil)
	if err == nil {
		req.Header.Set("Authorization", "Bearer "+os.Getenv("ANTHROPIC_AUTH_TOKEN"))
		var resp *http.Response
		if resp, err = client.Do(req); err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			out = append(out, "reply="+string(b))
		}
	}
	if err != nil {
		out = append(out, "reply error: "+err.Error())
	}
	if c, err := net.DialTimeout("unix", gatewaySocket, time.Second); err == nil {
		c.Close()
		out = append(out, "gateway-socket=reachable")
	} else {
		out = append(out, "gateway-socket=blocked")
	}
	if err := os.WriteFile(filepath.Join(os.Getenv("CLAUDE_CONFIG_DIR"), "settings.json"), []byte("{}"), 0o600); err != nil {
		out = append(out, "config write error: "+err.Error())
	} else {
		out = append(out, "config=writable")
	}
	if err := os.WriteFile(filepath.Join(workspace, "model.txt"), []byte(strings.Join(out, "\n")), 0o600); err != nil {
		return 1
	}
	return 0
}

func TestBapRunAppContainerModelSocket(t *testing.T) {
	hostDir, err := os.MkdirTemp("", "bapgw") // not granted to the sandbox
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(hostDir)
	gateway := filepath.Join(hostDir, "m.sock")
	listener, err := net.Listen("unix", gateway)
	if err != nil {
		t.Skipf("unix sockets unavailable: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("gateway " + r.URL.Path + " " + r.Header.Get("Authorization")))
	})}
	go func() { _ = srv.Serve(listener) }()
	defer srv.Close()

	ws := t.TempDir()
	self, _ := os.Executable()
	err = runAppContainer(capability.New(ws), []string{self, "-bapmodel", ws, gateway}, 30*time.Second, gateway)
	if err != nil {
		skipIfContainmentUnsupported(t, err)
		t.Fatalf("run: %v", err)
	}
	b, rerr := os.ReadFile(filepath.Join(ws, "model.txt"))
	if rerr != nil {
		t.Fatalf("sandboxed client left no result: %v", rerr)
	}
	res := string(b)
	t.Logf("sandboxed process saw:\n%s", res)
	for _, want := range []string{
		"ANTHROPIC_BASE_URL=http://127.0.0.1:",
		"ANTHROPIC_AUTH_TOKEN=bap-placeholder-not-a-credential",
		"reply=gateway /probe Bearer bap-placeholder-not-a-credential",
		"gateway-socket=blocked",
		"config=writable",
	} {
		if !strings.Contains(res, want) {
			t.Errorf("want %q in:\n%s", want, res)
		}
	}
}

func TestModelGatewaySocketIsChecked(t *testing.T) {
	ws := t.TempDir()
	if _, err := modelGatewaySocket(ws, filepath.Join(ws, "m.sock")); err == nil || !strings.Contains(err.Error(), "inside the workspace") {
		t.Errorf("socket inside the workspace: %v", err)
	}
	if _, err := modelGatewaySocket(ws, filepath.Join(t.TempDir(), "absent.sock")); err == nil || !strings.Contains(err.Error(), "not reachable") {
		t.Errorf("absent socket: %v", err)
	}
}

func TestBapRunAppContainerEndToEnd(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("origin-ok")) }))
	defer origin.Close()
	oh, _, _ := net.SplitHostPort(strings.TrimPrefix(origin.URL, "http://"))

	ws := t.TempDir()
	prof, err := capability.New(ws).AddEgress(oh) // allow the origin host only
	if err != nil {
		t.Fatal(err)
	}
	allowPrivateEgressForTest = true
	defer func() { allowPrivateEgressForTest = false }()

	self, _ := os.Executable()
	err = runAppContainer(prof, []string{self, "-bapclient", ws, strings.TrimPrefix(origin.URL, "http://"),
		origin.URL + "/,http://blocked.example/steal"}, 30*time.Second, "")
	if err != nil {
		skipIfContainmentUnsupported(t, err)
		t.Fatalf("run: %v", err)
	}
	b, rerr := os.ReadFile(filepath.Join(ws, "client.txt"))
	if rerr != nil {
		t.Fatalf("sandboxed client left no result: %v", rerr)
	}
	res := string(b)
	t.Logf("sandboxed process saw:\n%s", res)
	for _, want := range []string{"direct=blocked", "/ 200 origin-ok", "blocked.example/steal 403", "bap egress allow blocked.example"} {
		if !strings.Contains(res, want) {
			t.Errorf("want %q in:\n%s", want, res)
		}
	}
	ev, _ := effectLog().ReadAll()
	var denied bool
	for _, e := range ev {
		denied = denied || (e.Verdict == "deny" && strings.HasPrefix(e.Target, "blocked.example"))
	}
	if !denied {
		t.Errorf("the block must be recorded as an effect event for the learning loop: %+v", ev)
	}
	_ = learn.Event{}
}
