package cmd

import (
	"slices"
	"testing"

	"bap-edge/pkg/types"
)

func TestHookOperation(t *testing.T) {
	allowed := types.ExecResponse{Allowed: true}
	handoff := types.ExecResponse{Suggestion: "BAP HANDOFF: a person runs this."}
	for _, tc := range []struct {
		resp                      types.ExecResponse
		tool, command, file, want string
	}{
		{allowed, "Read", "", "a.txt", "Read a.txt"},
		{allowed, "Bash", `bapedge exec --shell bash "git status"`, "", "git status"},
		{allowed, "Bash", "ls", "", "ls"},
		{handoff, "Bash", "git push", "", ""},
	} {
		if got := hookOperation(tc.resp, "s", tc.tool, tc.command, tc.file); got != tc.want {
			t.Errorf("hookOperation(%s, %q) = %q, want %q", tc.tool, tc.command, got, tc.want)
		}
	}
}

func TestReviewArgsDropsTheWordSession(t *testing.T) {
	for _, in := range [][]string{{"session", "2"}, {"Sessions", "2"}, {"2"}} {
		if got := reviewArgs(in); !slices.Equal(got, []string{"2"}) {
			t.Errorf("reviewArgs(%q) = %q", in, got)
		}
	}
}
