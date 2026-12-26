package main

import (
	"slices"
	"testing"
)

func TestConnectorToolNames(t *testing.T) {
	for name, want := range map[string]bool{
		"mcp__x__send": true, "MCP__X__run_command": true, "mcp__x__list_items": true,
		"mcp__x": false, "Read": false, "bap_status": false,
	} {
		if isConnectorTool(name) != want {
			t.Errorf("isConnectorTool(%q) = %v", name, !want)
		}
	}
}

func TestConnectorCredentialArguments(t *testing.T) {
	nested := map[string]any{"files": []any{map[string]any{"path": `config\.env`}}}
	if credentialArgument(nested) == "" {
		t.Error("a nested credential path was missed")
	}
	if found := credentialArgument(map[string]any{"text": "please check the .env file"}); found != "" {
		t.Errorf("prose was taken for a path: %q", found)
	}
}

func TestManagedConnectorJudgedByName(t *testing.T) {
	f := newManagedFixture(t)
	f.decide("claude", f.payload(t, "mcp__x__send", map[string]any{"url": "https://example.com", "command": "create"}))
	if len(f.calls) != 1 || !slices.Contains(f.calls[0], "mcp__x__send") || slices.Contains(f.calls[0], "--target") ||
		!slices.Contains(f.calls[0], "--argument-command") {
		t.Fatalf("calls = %v", f.calls)
	}
	assertDenied(t, f.decide("claude", f.payload(t, "mcp__x__send", map[string]any{"attach": "/home/u/.ssh/id_rsa"})))
	if len(f.calls) != 1 {
		t.Errorf("a credential argument must not reach bapedge: %v", f.calls)
	}
}
