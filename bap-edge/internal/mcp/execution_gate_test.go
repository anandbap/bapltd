package mcp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/internal/authz"
)

// gateFixture runs the tool handlers in a temporary workspace with temporary BAP state. Every command
// used here is harmless there even if a gate fails.
func gateFixture(t *testing.T) (*authz.Authorizer, ServerConfig, string) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) }))
	t.Cleanup(server.Close)
	ws := t.TempDir()
	for _, name := range []string{"policy.cedar", "schema.json"} {
		data, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ws, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for key, value := range map[string]string{
		"BAP_WORKSPACE_ROOT": ws, "BAP_STATE_DIR": filepath.Join(ws, "state"), "BAP_ZSP_DIR": filepath.Join(ws, "zsp"),
		"HOME": ws, "USERPROFILE": ws, "BAP_SERVER_URL": server.URL, "BAP_CONTROLPLANE_URL": server.URL,
		"BAP_DEV_OVERRIDE": "", "BAP_DEV_MODE": "", "BAP_ZSP_STRICT_READS": "",
	} {
		t.Setenv(key, value)
	}
	t.Chdir(ws)
	authorizer, err := authz.NewAuthorizer(filepath.Join(ws, "policy.cedar"))
	if err != nil {
		t.Fatal(err)
	}
	return authorizer, ServerConfig{ServerURL: server.URL, SessionID: "sess-mcp-gate", AuditLogPath: filepath.Join(ws, "audit.jsonl")}, ws
}

func TestExecuteRunsInspectionOnly(t *testing.T) {
	authorizer, cfg, ws := gateFixture(t)
	victim := filepath.Join(ws, "victim.txt")
	if err := os.WriteFile(victim, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		"git push bap-test-no-such-remote main", "git commit -m bap-test", "rm victim.txt", "del victim.txt",
		"bap-test-unknown-tool --run", "git status && del victim.txt",
	} {
		res := executeCommand(command, authorizer, cfg)
		if !res.IsError || !strings.Contains(res.Content[0].Text, "[DENIED]") {
			t.Errorf("%q: not refused: %s", command, res.Content[0].Text)
		}
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("a refused command touched the file: %v", err)
	}
	// A command the policy permits but that does more than inspect names the route that can run it.
	res := executeCommand("git commit -m bap-test", authorizer, cfg)
	if text := res.Content[0].Text; !strings.Contains(text, "inspect the workspace") || !strings.Contains(text, "bapedge exec") {
		t.Errorf("refusal does not say what to do: %s", text)
	}
	// Inspection still runs. The temporary folder is no repository, so git itself reports an error.
	if res := executeCommand("git status", authorizer, cfg); strings.Contains(res.Content[0].Text, "[DENIED]") {
		t.Errorf("inspection refused: %s", res.Content[0].Text)
	}
	// Without task grants (developer override) the broker would run it, and so does MCP.
	cfg.GrantsEnforced = func() bool { return false }
	if res := executeCommand("git commit -m bap-test", authorizer, cfg); strings.Contains(res.Content[0].Text, "[DENIED]") {
		t.Errorf("refused although grants do not apply: %s", res.Content[0].Text)
	}
}

func TestWriteToolsRefuseProtectedFiles(t *testing.T) {
	_, cfg, ws := gateFixture(t)
	settings := filepath.Join(ws, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settings), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte(`{"hooks":{}}`), 0600); err != nil {
		t.Fatal(err)
	}
	for path, existing := range map[string]string{"policy.cedar": "permit", ".claude/settings.json": "hooks"} {
		before, err := os.ReadFile(filepath.Join(ws, path))
		if err != nil {
			t.Fatal(err)
		}
		for name, res := range map[string]CallToolResult{
			"write": handleWriteFile(map[string]interface{}{"path": path, "content": "changed"}, cfg),
			"edit":  handleEditFile(map[string]interface{}{"path": path, "old_string": existing, "new_string": "changed"}, cfg),
		} {
			if !res.IsError || !strings.Contains(res.Content[0].Text, "protected asset") {
				t.Errorf("%s %s: %s", name, path, res.Content[0].Text)
			}
		}
		if after, err := os.ReadFile(filepath.Join(ws, path)); err != nil || string(after) != string(before) {
			t.Errorf("%s changed (error %v)", path, err)
		}
	}
	if res := handleWriteFile(map[string]interface{}{"path": "notes.txt", "content": "ok"}, cfg); res.IsError {
		t.Errorf("ordinary write refused: %s", res.Content[0].Text)
	}
}
