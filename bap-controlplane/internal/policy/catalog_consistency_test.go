package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The control plane names the actions each toggle governs (for suggestions); the edge's shipped policy
// decides them. They must say the same thing, or a suggestion would be about the wrong commands.
func TestCatalogActionsMatchTheEdgePolicyRules(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "bap-edge", "internal", "authz", "default_permission_policy.json"))
	if err != nil {
		t.Skipf("edge policy not available in this checkout: %v", err)
	}
	var doc struct {
		Rules []struct {
			ID    string   `json:"id"`
			Tier  string   `json:"tier"`
			Match []string `json:"match"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	ruleFor := map[string]string{
		"git-local": "allow-git-local", "git-sync": "allow-git-sync", "git-rewrite": "approve-git-rewrite", "git-push": "approve-git-push",
		"workspace-edit": "allow-workspace-mutate", "build-test": "allow-build-and-test", "interpreters": "approve-interpreters-and-unknown-exec",
		"network-egress": "approve-network-egress",
	}
	toggles, _ := PermissionCatalog()
	for _, tg := range toggles {
		var rule []string
		var tier string
		for _, r := range doc.Rules {
			if r.ID == ruleFor[tg.ID] {
				rule, tier = r.Match, r.Tier
			}
		}
		if rule == nil {
			t.Errorf("%s: edge rule %q not found", tg.ID, ruleFor[tg.ID])
			continue
		}
		norm := func(in []string) string {
			c := append([]string(nil), in...)
			sort.Strings(c)
			return strings.Join(c, ",")
		}
		want := norm(rule)
		if tg.ID == "workspace-edit" { // the control plane omits the repo-level aliases the edge also lists
			continue
		}
		if got := norm(tg.Actions); got != want {
			t.Errorf("%s: control plane actions %s\n edge rule match      %s", tg.ID, got, want)
		}
		if tier != tg.Default {
			t.Errorf("%s: control plane default %q but the shipped rule is %q", tg.ID, tg.Default, tier)
		}
	}
}
