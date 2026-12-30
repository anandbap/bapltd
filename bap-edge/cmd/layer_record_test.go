package cmd

import (
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bap-edge/internal/audit"
	"bap-edge/internal/policystore"
	"bap-layers"
)

func TestLayerRecordOnlyWhenTheLayersDecided(t *testing.T) {
	for _, c := range []struct {
		policy string
		level  layers.Level
		kept   bool
	}{
		{"allow", layers.Allow, true},
		{"approval_required", layers.Typed, true},
		{"approval_required", layers.Passkey, true},
		{"deny", layers.Deny, true},
		{"deny", layers.Allow, false},
		{"deny", layers.Typed, false},
		{"approval_required", layers.Allow, false},
	} {
		got := layerRecordFor(c.policy, layers.Decision{Level: c.level, Source: layers.SourceRealm})
		if (got != nil) != c.kept {
			t.Errorf("policy %s, layers %s: got %+v", c.policy, c.level, got)
		}
	}
}

func TestNativeToolCallRecordsTheLayerDecision(t *testing.T) {
	for _, c := range []struct {
		tool, target, control string
		allowed               bool
		action                string
	}{
		{"Read", "notes.txt", layers.ControlInspect, true, "fs:read"},
		{"Write", "notes.txt", layers.ControlWorkspaceEdit, true, "fs:file:write"},
		{"WebFetch", "https://example.com/page", layers.ControlNetworkEgress, false, "http:get"},
	} {
		t.Run(c.tool, func(t *testing.T) {
			f := newRetryFixture(t)
			if err := os.WriteFile(filepath.Join(f.root, "notes.txt"), []byte("x"), 0600); err != nil {
				t.Fatal(err)
			}
			log := filepath.Join(t.TempDir(), "audit.jsonl")
			// As the hook calls it: without a tool-use ID nothing may mint a grant for a write.
			resp := f.broker(t, "sess-layer-native", "--check-only", "--consume", "--audit-log", log, "--tool", c.tool, "--target", c.target,
				"--tool-use-id", "use-"+c.tool, "--tool-input-sha256", strings.Repeat("a", 64))
			entries, err := audit.ReadEntries(log)
			if err != nil || len(entries) == 0 {
				t.Fatalf("no audit record: %v", err)
			}
			// The record names the action the call was judged as, not a program called after the tool.
			e := entries[len(entries)-1]
			if e.CanonicalAction != c.action || !strings.HasSuffix(e.CanonicalResource, c.target) || resp.CanonicalAction != c.action {
				t.Errorf("action %q on %q (response %q), want %q", e.CanonicalAction, e.CanonicalResource, resp.CanonicalAction, c.action)
			}
			d := e.LayerDecision
			if d == nil || d.Control != c.control || d.Source == "" {
				t.Fatalf("decision = %+v (allowed=%v reason=%q)", d, resp.Allowed, resp.Reason)
			}
			if (d.Level == "allow") != c.allowed || (d.Next == "") != c.allowed {
				t.Fatalf("decision = %+v", d)
			}
			// The hook that asked gets the same record for its own audit entry.
			if resp.LayerDecision == nil || *resp.LayerDecision != *d {
				t.Fatalf("response decision = %+v, recorded %+v", resp.LayerDecision, d)
			}
		})
	}
}

// A tool call refused before the broker has set anything up is still recorded as that tool call.
func TestStartupRefusalRecordsTheNativeToolCall(t *testing.T) {
	f := newRetryFixture(t)
	// An enrolled machine whose signed rules are gone, with a server that cannot re-issue them.
	dir := t.TempDir()
	t.Setenv("BAP_POLICY_DIR", dir)
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := policystore.New(dir).PinEnrollment("key-test", base64.StdEncoding.EncodeToString(pub), "asset-test", f.server); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(t.TempDir(), "audit.jsonl")
	resp := f.broker(t, "sess-layer-startup", "--check-only", "--consume", "--audit-log", log, "--tool", "Write", "--target", "notes.txt",
		"--tool-use-id", "use-startup", "--tool-input-sha256", strings.Repeat("a", 64))
	if resp.Allowed || !strings.HasPrefix(resp.Reason, "FATAL:") {
		t.Fatalf("not a startup refusal: allowed=%v reason=%q", resp.Allowed, resp.Reason)
	}
	entries, err := audit.ReadEntries(log)
	if err != nil || len(entries) == 0 {
		t.Fatalf("no audit record: %v", err)
	}
	e := entries[len(entries)-1]
	if e.FullCommand != "tool:Write notes.txt" {
		t.Errorf("full command = %q", e.FullCommand)
	}
	d := e.LayerDecision
	// Without signed rules the sensitive files cannot be listed, so a write matches no control. A
	// record made from a blank command would say "inspect".
	if d == nil || d.Level != "deny" || d.Control != layers.ControlUnmatched || d.Source != string(layers.SourceLayerMissing) {
		t.Fatalf("decision = %+v", d)
	}
	if resp.LayerDecision == nil || *resp.LayerDecision != *d {
		t.Fatalf("response decision = %+v, recorded %+v", resp.LayerDecision, d)
	}
}

func TestBrokerRecordsTheLayerDecision(t *testing.T) {
	for command, allowed := range map[string]bool{"echo hello": true, "rm victim.txt": false} {
		t.Run(command, func(t *testing.T) {
			f := newRetryFixture(t)
			if err := os.WriteFile(filepath.Join(f.root, "victim.txt"), []byte("x"), 0600); err != nil {
				t.Fatal(err)
			}
			log := filepath.Join(t.TempDir(), "audit.jsonl")
			f.broker(t, "sess-layer-record", "--shell", "bapsh", "--shell-hint", "bash", "--audit-log", log, command)
			entries, err := audit.ReadEntries(log)
			if err != nil || len(entries) == 0 {
				t.Fatalf("no audit record: %v", err)
			}
			d := entries[len(entries)-1].LayerDecision
			if d == nil || d.Control == "" || d.Source == "" {
				t.Fatalf("decision = %+v", d)
			}
			// The control is the one the broker applied, not the fallback for an unknown action.
			if d.Control == layers.ControlUnmatched || allowed && d.Control != layers.ControlInspect {
				t.Fatalf("decision = %+v", d)
			}
			if (d.Level == "allow") != allowed || (d.Next == "") != allowed {
				t.Fatalf("decision = %+v", d)
			}
		})
	}
}
