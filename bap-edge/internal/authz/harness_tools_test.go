package authz

import "testing"

func TestSedInPlaceFlagBelongsToSed(t *testing.T) {
	for command, want := range map[string]string{
		"sed -n 1,2p a.go; grep -i x b.go": "fs:file:read",
		"sed -i s/a/b/ a.go":               "fs:file:write",
		"sed -Ei s/a/b/ a.go":              "fs:file:write",
		"sed -ni 1p a.go":                  "fs:file:write",
		"/usr/bin/sed -i s/a/b/ a.go":      "fs:file:write",
	} {
		if got := Decompose("sed", command, "").CanonicalAction; got != want {
			t.Errorf("%q = %s, want %s", command, got, want)
		}
	}
}

func TestHarnessToolsNeedNoPermit(t *testing.T) {
	for _, tool := range []string{"Skill", "AskUserQuestion", "mcp__ccd_turn__update_plan"} {
		if !IsHarnessOnlyToolCall(tool, "") {
			t.Errorf("%s should need no permit", tool)
		}
		if IsHarnessOnlyToolCall(tool, "a.txt") {
			t.Errorf("%s with a file target must be checked", tool)
		}
	}
	// Reading what the developer already has on screen needs no permit. Typing into it does.
	for _, tool := range []string{"mcp__terminal__read_terminal", "mcp__terminal__list_terminal_tabs"} {
		if !IsHarnessOnlyToolCall(tool, "") {
			t.Errorf("%s should need no permit", tool)
		}
	}
	for _, tool := range []string{"Write", "Bash", "mcp__other__update_plan", "mcp__terminal__run_in_terminal", "mcp__other__read_terminal"} {
		if IsHarnessOnlyToolCall(tool, "") {
			t.Errorf("%s must be checked", tool)
		}
	}
}
