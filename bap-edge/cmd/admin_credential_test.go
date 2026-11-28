package cmd

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestAdminTokenComesFromFileOrEnvironment(t *testing.T) {
	t.Setenv(adminTokenEnv, "")
	if _, err := readAdminToken("--verify-now", ""); err == nil || !strings.Contains(err.Error(), adminTokenEnv) {
		t.Fatalf("no token: %v", err)
	}
	t.Setenv(adminTokenEnv, " from-environment ")
	if got, err := readAdminToken("--verify-now", ""); err != nil || got != "from-environment" {
		t.Fatalf("environment: %q %v", got, err)
	}
	file := filepath.Join(t.TempDir(), "admin-token")
	if err := os.WriteFile(file, []byte("from-file\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := readAdminToken("--verify-now", file); err != nil || got != "from-file" {
		t.Fatalf("file: %q %v", got, err)
	}
	// A named file that cannot be used does not fall back to the environment.
	if _, err := readAdminToken("--verify-now", file+".missing"); err == nil {
		t.Fatal("missing file was ignored")
	}
}

func TestAdminTokenGoesOnlyToSafeAddresses(t *testing.T) {
	for _, tc := range []struct {
		endpoint string
		insecure bool
		allowed  bool
	}{
		{"http://localhost:8443/x", false, true},
		{"http://127.0.0.1:8443/x", false, true},
		{"http://[::1]:8443/x", false, true},
		{"https://localhost/x", true, true},
		{"https://control.example.test/x", false, true},
		{"https://control.example.test/x", true, false},
		{"http://control.example.test/x", false, false},
		{"http://127.0.0.1.example.test/x", false, false},
		{"http://localhost@control.example.test/x", false, false},
		{"ftp://localhost/x", false, false},
		{"localhost:8443", false, false},
	} {
		if err := checkAdminEndpoint(tc.endpoint, tc.insecure); (err == nil) != tc.allowed {
			t.Errorf("%s (insecure %v): %v", tc.endpoint, tc.insecure, err)
		}
	}
}

func TestAdminPostFollowsNoRedirect(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer first.Close()
	resp, err := postAsAdmin(&http.Client{}, first.URL, "token", []byte(`{}`), false)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || elsewhere.Load() != 0 {
		t.Fatalf("status %d, requests elsewhere %d", resp.StatusCode, elsewhere.Load())
	}
}

func TestVerifyNowWithoutTokenContactsNothing(t *testing.T) {
	t.Setenv(adminTokenEnv, "")
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1) }))
	defer server.Close()
	config := filepath.Join(t.TempDir(), "credentials.json")
	err := RunLogin([]string{"--server", server.URL, "--email", "someone@example.test", "--verify-now", "--config", config, "--force"})
	if err == nil || !strings.Contains(err.Error(), "administrator token") || requests.Load() != 0 {
		t.Fatalf("err %v, requests %d", err, requests.Load())
	}
	err = RunRegister([]string{"--server", server.URL, "--dev", "--config", config})
	if err == nil || !strings.Contains(err.Error(), "administrator token") || requests.Load() != 0 {
		t.Fatalf("register --dev: err %v, requests %d", err, requests.Load())
	}
}
