package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestPolicyCLIChangesGoToTheAdminEndpointWithTheToken(t *testing.T) {
	if os.Getenv("BAP_IN_BROKER") != "" {
		t.Skip("policy changes are refused inside an agent session (see TestPolicyCLIRefusesChangesInsideAnAgentSession)")
	}
	var auths, bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auths = append(auths, r.Header.Get("Authorization"))
		if r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			bodies = append(bodies, string(b))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version": 3, "permission_tiers": map[string]string{"git-push": "allow"},
			"permission_catalog": []map[string]string{{"ID": "git-push", "Description": "git push", "Default": "approve", "Risk": "high"}},
			"permission_presets": []map[string]string{{"ID": "balanced", "Description": "x"}},
		})
	}))
	defer srv.Close()
	t.Setenv("BAP_ADMIN_TOKEN", "")

	var out bytes.Buffer
	if err := policyCLI([]string{"set", "git-push", "allow", "--server", srv.URL}, &out); err == nil {
		t.Fatal("no administrator token must be refused")
	}
	for _, args := range [][]string{
		{"set", "git-push", "ALLOW", "--server", srv.URL, "--admin-token", "tok"},
		{"allow", "interpreters", "--server", srv.URL, "--admin-token", "tok"},
		{"preset", "push-only", "--server", srv.URL, "--admin-token", "tok"},
		{"reset", "--server", srv.URL, "--admin-token", "tok"},
		{"deny-command", "CertUtil", "--server", srv.URL, "--admin-token", "tok"},
		{"allow-command", "certutil", "--server", srv.URL, "--admin-token", "tok"},
	} {
		if err := policyCLI(args, &out); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	want := []string{`"permission_tier":{"id":"git-push","tier":"allow"}`, `"permission_tier":{"id":"interpreters","tier":"allow"}`, `"permission_preset":"push-only"`, `"permission_reset":true`,
		`"permission_tier":{"id":"cmd.certutil","tier":"deny"}`, `"permission_tier":{"id":"cmd.certutil","tier":"allow"}`}
	for i, w := range want {
		if i >= len(bodies) || !strings.Contains(bodies[i], w) {
			t.Errorf("request %d: want %s in %v", i, w, bodies)
		}
	}
	for _, a := range auths {
		if a != "Bearer tok" {
			t.Fatalf("admin token must be sent as bearer, got %q", a)
		}
	}
	out.Reset()
	if err := policyCLI([]string{"show", "--server", srv.URL, "--admin-token", "tok"}, &out); err != nil || !strings.Contains(out.String(), "git-push") || !strings.Contains(out.String(), "allow") {
		t.Fatalf("show: %v\n%s", err, out.String())
	}
	if err := policyCLI([]string{"set", "git-push", "--server", srv.URL, "--admin-token", "tok"}, &out); err == nil {
		t.Fatal("missing tier is a usage error")
	}
}

func TestPolicyCLIRefusesChangesInsideAnAgentSession(t *testing.T) {
	t.Setenv("BAP_IN_BROKER", "1")
	var out bytes.Buffer
	err := policyCLI([]string{"set", "git-push", "allow", "--server", "http://127.0.0.1:1", "--admin-token", "tok"}, &out)
	if err == nil || !strings.Contains(err.Error(), "human-operator") {
		t.Fatalf("an agent session must be refused, got %v", err)
	}
}
